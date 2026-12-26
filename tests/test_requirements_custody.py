"""Direct CPU proof for the managed retained requirements witness."""

import hashlib
import hmac
import json
import os
from concurrent.futures import ThreadPoolExecutor
import stat
import threading

import pytest

from runtime_protocol import requirements_custody as custody
from runtime_protocol.errors import ConflictError
from runtime_protocol.util import canonical_json

BINDING = {"home_id": "home-1", "home_epoch": 7, "realm_id": "realm-1",
           "issuer_policy": "issuer-policy-1"}
HEADER = "aa" * 32
LOOKUP = "bb" * 32
EVENT = "cc" * 32
OP = "11" * 16
OP2 = "22" * 16
OP3 = "33" * 16


def transition(*, event=EVENT, phase="admitted", terminal=False, publication=None):
    return {"event_sha256": event, "phase": phase, "publication_ref": publication,
            "terminal": terminal}


def provision(tmp_path):
    support = tmp_path / "support"
    support.mkdir(parents=True)
    receipt = custody.provision_witness(support, BINDING)
    return support, receipt


def reserve(support, operation_id=OP, *, header=HEADER, lookup=LOOKUP,
            request="request-1", resource="resource-1"):
    return custody.reserve_operation(
        support, BINDING, operation_id=operation_id, header_sha256=header,
        lookup_sha256=lookup, request_id=request, resource_key=resource)


def test_provisioning_is_explicit_fresh_and_authenticated(tmp_path):
    support = tmp_path / "support"
    with pytest.raises(ConflictError, match="support root is missing"):
        custody.read_witness(support, BINDING)
    assert not support.exists()

    support.mkdir()
    with pytest.raises(ConflictError, match="custody root is missing"):
        custody.read_witness(support, BINDING)
    assert list(support.iterdir()) == []

    receipt = custody.provision_witness(support, BINDING)
    assert receipt == {**BINDING, "key_id": custody._key_id(
        (support / custody.CUSTODY_DIR_NAME / custody.KEY_NAME).read_bytes()),
        "sequence": 0}
    assert receipt["key_id"].startswith("sha256:") and len(receipt["key_id"]) == 71
    root = support / custody.CUSTODY_DIR_NAME
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    for name in (custody.KEY_NAME, custody.LOCK_NAME, custody.LEDGER_NAME):
        assert stat.S_IMODE((root / name).stat().st_mode) == 0o600
    assert custody.read_witness(support, BINDING)["sequence"] == 0
    with pytest.raises(ConflictError, match="already provisioned"):
        custody.provision_witness(support, BINDING)


def test_monotone_authenticated_state_and_pending_transition(tmp_path):
    support, receipt = provision(tmp_path)
    reserved = reserve(support)
    assert reserved == {"operation_id": OP, "state": "reserved", "sequence": 1,
                        "event_sha256": HEADER, "phase": "reserved", "replay": False,
                        "key_id": receipt["key_id"]}
    state = custody.read_witness(support, BINDING, required_key_id=receipt["key_id"])
    assert state["sequence"] == 1 and state["pending"] == []
    assert state["operations"][OP]["state"] == "reserved"

    prepared = custody.prepare_transition(
        support, BINDING, operation_id=OP, transition=transition(),
        expected_sequence=1)
    assert prepared["sequence"] == 2 and prepared["replay"] is False
    state = custody.read_witness(support, BINDING)
    assert state["sequence"] == 1 and state["pending"] == [OP]
    assert state["operations"][OP]["prepared"]["sequence"] == 2

    committed = custody.finalize_transition(
        support, BINDING, operation_id=OP, transition=transition(),
        expected_sequence=2)
    assert committed["state"] == "active" and committed["sequence"] == 2
    assert committed["event_sha256"] == EVENT and committed["phase"] == "admitted"
    state = custody.read_witness(support, BINDING)
    assert state["sequence"] == 2 and state["pending"] == []
    assert state["operations"][OP]["committed_event_sha256"] == EVENT
    assert reserve(support, OP2, lookup="dd" * 32, request="request-2",
                   resource="resource-2")["sequence"] == 3


def test_exact_replay_returns_retained_receipt_without_advancing(tmp_path):
    support, receipt = provision(tmp_path)
    ledger = support / custody.CUSTODY_DIR_NAME / custody.LEDGER_NAME
    reserved = reserve(support)
    before = ledger.read_bytes()
    replayed = reserve(support)
    assert replayed == {**reserved, "replay": True}
    assert ledger.read_bytes() == before
    assert custody.read_witness(support, BINDING)["sequence"] == 1

    prepared = custody.prepare_transition(
        support, BINDING, operation_id=OP, transition=transition(), expected_sequence=1)
    before = ledger.read_bytes()
    replayed = custody.prepare_transition(
        support, BINDING, operation_id=OP, transition=transition(), expected_sequence=1)
    assert replayed == {**prepared, "replay": True}
    assert ledger.read_bytes() == before

    committed = custody.finalize_transition(
        support, BINDING, operation_id=OP, transition=transition(), expected_sequence=2)
    before = ledger.read_bytes()
    replayed = custody.finalize_transition(
        support, BINDING, operation_id=OP, transition=transition(), expected_sequence=2)
    assert replayed == {**committed, "replay": True}
    assert ledger.read_bytes() == before
    assert custody.read_witness(support, BINDING)["sequence"] == 2


def test_conflicting_replay_and_resource_claims_refuse(tmp_path):
    support, _ = provision(tmp_path)
    reserve(support)
    with pytest.raises(ConflictError, match="identity conflicts"):
        reserve(support, header="ee" * 32)
    with pytest.raises(ConflictError, match="lookup or request is already reserved"):
        reserve(support, OP2, lookup=LOOKUP, request="request-2", resource="resource-2")
    with pytest.raises(ConflictError, match="lookup or request is already reserved"):
        reserve(support, OP2, lookup="dd" * 32, request="request-1", resource="resource-2")
    with pytest.raises(ConflictError, match="resource is already reserved"):
        reserve(support, OP2, lookup="dd" * 32, request="request-2", resource="resource-1")

    prepared = custody.prepare_transition(
        support, BINDING, operation_id=OP, transition=transition(terminal=True),
        expected_sequence=1)
    custody.finalize_transition(
        support, BINDING, operation_id=OP, transition=transition(terminal=True),
        expected_sequence=prepared["sequence"])
    assert custody.read_witness(support, BINDING)["operations"][OP]["state"] == "terminal"
    with pytest.raises(ConflictError, match="lookup or request is already reserved"):
        reserve(support, OP2, lookup=LOOKUP, request="request-2", resource="resource-2")
    assert reserve(support, OP2, lookup="dd" * 32, request="request-2",
                   resource="resource-1")["sequence"] == 3


def test_concurrent_reservation_has_one_winner_and_exact_replays(tmp_path):
    support, _ = provision(tmp_path)
    barrier = threading.Barrier(6)

    def attempt():
        barrier.wait()
        return reserve(support)

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda _: attempt(), range(6)))
    assert sum(result["replay"] is False for result in results) == 1
    assert {result["sequence"] for result in results} == {1}
    state = custody.read_witness(support, BINDING)
    assert state["sequence"] == 1 and list(state["operations"]) == [OP]

    barrier = threading.Barrier(4)

    def competing(operation_id):
        barrier.wait()
        return reserve(support, operation_id, lookup=operation_id[0] * 64,
                       request="request-" + operation_id, resource="shared-resource")

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = []
        for future in [pool.submit(competing, operation_id)
                       for operation_id in (OP, OP2, OP3, "44" * 16)]:
            try:
                outcomes.append(future.result())
            except ConflictError as exc:
                outcomes.append(exc)
    assert sum(isinstance(result, dict) for result in outcomes) == 1
    assert all(isinstance(result, ConflictError) for result in outcomes
               if not isinstance(result, dict))


def test_concurrent_prepare_reserves_one_successor(tmp_path):
    support, _ = provision(tmp_path)
    reserve(support)
    barrier = threading.Barrier(3)

    def attempt(index):
        barrier.wait()
        return custody.prepare_transition(
            support, BINDING, operation_id=OP,
            transition=transition(event=("%02x" % index) * 32), expected_sequence=1)

    with ThreadPoolExecutor(max_workers=3) as pool:
        outcomes = []
        for future in [pool.submit(attempt, index) for index in range(3)]:
            try:
                outcomes.append(future.result())
            except ConflictError as exc:
                outcomes.append(exc)
    assert sum(isinstance(result, dict) for result in outcomes) == 1
    assert sum(isinstance(result, ConflictError) for result in outcomes) == 2
    assert custody.read_witness(support, BINDING)["pending"] == [OP]


@pytest.mark.parametrize("missing", ["root", "key", "lock", "ledger"])
def test_missing_root_key_lock_or_ledger_fails_closed(tmp_path, missing):
    support, _ = provision(tmp_path)
    root = support / custody.CUSTODY_DIR_NAME
    if missing == "root":
        os.rename(root, tmp_path / "moved-custody")
    elif missing == "key":
        (root / custody.KEY_NAME).unlink()
    elif missing == "lock":
        (root / custody.LOCK_NAME).unlink()
    else:
        (root / custody.LEDGER_NAME).unlink()
    with pytest.raises(ConflictError):
        custody.read_witness(support, BINDING)
    with pytest.raises(ConflictError):
        reserve(support)
    if missing == "lock":
        assert not (root / custody.LOCK_NAME).exists()
    if missing == "root":
        os.rename(tmp_path / "moved-custody", root)


def test_tampered_ledger_key_and_index_commitment_refuse(tmp_path):
    support, receipt = provision(tmp_path)
    root = support / custody.CUSTODY_DIR_NAME
    ledger = root / custody.LEDGER_NAME
    reserve(support)

    envelope = json.loads(ledger.read_text())
    envelope["payload"]["sequence"] = 0
    ledger.write_text(canonical_json(envelope) + "\n")
    with pytest.raises(ConflictError, match="authentication failed"):
        custody.read_witness(support, BINDING)

    support, receipt = provision(tmp_path / "second")
    root = support / custody.CUSTODY_DIR_NAME
    ledger = root / custody.LEDGER_NAME
    key = (root / custody.KEY_NAME).read_bytes()
    (root / custody.KEY_NAME).write_bytes(os.urandom(32))
    with pytest.raises(ConflictError, match="authentication failed"):
        custody.read_witness(support, BINDING)

    (root / custody.KEY_NAME).write_bytes(key)
    envelope = json.loads(ledger.read_text())
    envelope["payload"]["index_sha256"] = "0" * 64
    envelope["hmac"] = hmac.new(key, canonical_json(envelope["payload"]).encode(),
                                hashlib.sha256).hexdigest()
    ledger.write_text(canonical_json(envelope) + "\n")
    with pytest.raises(ConflictError, match="index commitment"):
        custody.read_witness(support, BINDING)
    with pytest.raises(ConflictError, match="key identity changed"):
        custody.read_witness(support, BINDING, required_key_id="sha256:" + "0" * 64)


def test_symlink_and_lock_substitution_refuse(tmp_path):
    support, _ = provision(tmp_path)
    root = support / custody.CUSTODY_DIR_NAME
    for name in (custody.LEDGER_NAME, custody.KEY_NAME, custody.LOCK_NAME):
        original = (root / name).read_bytes()
        (tmp_path / ("copy-" + name)).write_bytes(original)
        (root / name).unlink()
        os.symlink(tmp_path / ("copy-" + name), root / name)
        with pytest.raises(ConflictError):
            custody.read_witness(support, BINDING)
        (root / name).unlink()
        (root / name).write_bytes(original)

    os.rename(root, tmp_path / "real-custody")
    os.symlink(tmp_path / "real-custody", root)
    with pytest.raises(ConflictError):
        custody.read_witness(support, BINDING)
    with pytest.raises(ConflictError):
        custody.provision_witness(support, BINDING)
    root.unlink()
    (tmp_path / "real-custody").rename(root)

    lock = root / custody.LOCK_NAME
    lock.unlink()
    lock.mkdir()
    with pytest.raises(ConflictError):
        custody.read_witness(support, BINDING)
    lock.rmdir()
    lock.write_bytes(b"")

    original_lock = custody.platform.lock_file

    def substituted(fd):
        lock.unlink()
        lock.write_bytes(b"substituted")
        original_lock(fd)

    custody.platform.lock_file = substituted
    try:
        with pytest.raises(ConflictError, match="substituted"):
            custody.read_witness(support, BINDING)
    finally:
        custody.platform.lock_file = original_lock


def test_required_sequence_and_binding_refuse_rollback_and_foreign_homes(tmp_path):
    support, receipt = provision(tmp_path)
    ledger = support / custody.CUSTODY_DIR_NAME / custody.LEDGER_NAME
    initial = ledger.read_bytes()
    reserve(support)
    with pytest.raises(ConflictError, match="older than the required sequence"):
        custody.read_witness(support, BINDING, required_sequence=2)
    ledger.write_bytes(initial)
    assert custody.read_witness(support, BINDING)["sequence"] == 0
    with pytest.raises(ConflictError, match="older than the required sequence"):
        custody.read_witness(support, BINDING, required_sequence=1)

    for field, value in (("home_id", "home-2"), ("home_epoch", 8),
                         ("realm_id", "realm-2"), ("issuer_policy", "policy-2")):
        with pytest.raises(ConflictError, match="different home"):
            custody.read_witness(support, {**BINDING, field: value})
    with pytest.raises(ConflictError, match="binding is invalid"):
        custody.read_witness(support, {**BINDING, "extra": "field"})


def test_crash_after_provision_key_leaves_fail_closed_witness(tmp_path, monkeypatch):
    support = tmp_path / "support"
    support.mkdir()

    def crash(*args, **kwargs):
        raise RuntimeError("crash before ledger")

    monkeypatch.setattr(custody, "_write_ledger", crash)
    with pytest.raises(RuntimeError, match="crash before ledger"):
        custody.provision_witness(support, BINDING)
    root = support / custody.CUSTODY_DIR_NAME
    assert (root / custody.KEY_NAME).exists() and (root / custody.LOCK_NAME).exists()
    assert not (root / custody.LEDGER_NAME).exists()
    with pytest.raises(ConflictError):
        custody.read_witness(support, BINDING)
    with pytest.raises(ConflictError, match="already provisioned or incomplete"):
        custody.provision_witness(support, BINDING)


def test_crash_after_prepare_keeps_pending_and_finalizes_exactly(tmp_path):
    support, _ = provision(tmp_path)
    reserve(support)
    prepared = custody.prepare_transition(
        support, BINDING, operation_id=OP, transition=transition(), expected_sequence=1)
    assert custody.read_witness(support, BINDING)["pending"] == [OP]
    with pytest.raises(ConflictError, match="different prepared transition"):
        custody.prepare_transition(
            support, BINDING, operation_id=OP,
            transition=transition(phase="other"), expected_sequence=1)
    assert custody.prepare_transition(
        support, BINDING, operation_id=OP, transition=transition(), expected_sequence=1
    )["replay"] is True
    committed = custody.finalize_transition(
        support, BINDING, operation_id=OP, transition=transition(),
        expected_sequence=prepared["sequence"])
    assert committed["sequence"] == 2 and committed["replay"] is False
    assert custody.read_witness(support, BINDING)["pending"] == []


def test_crash_before_prepare_refuses_finalize_and_torn_ledger_refuses(tmp_path):
    support, _ = provision(tmp_path)
    reserve(support)
    with pytest.raises(ConflictError, match="no prepared transition"):
        custody.finalize_transition(
            support, BINDING, operation_id=OP, transition=transition(), expected_sequence=2)
    ledger = support / custody.CUSTODY_DIR_NAME / custody.LEDGER_NAME
    ledger.write_bytes(b'{"payload":')
    with pytest.raises(ConflictError):
        custody.read_witness(support, BINDING)


def test_witness_read_refuses_lower_sequence_and_foreign_realm(tmp_path):
    support, receipt = provision(tmp_path)
    reserve(support)  # advances the witness sequence to 1
    assert custody.read_witness(support, BINDING, required_sequence=0)["sequence"] == 1
    with pytest.raises(ConflictError):
        custody.read_witness(support, BINDING, required_sequence=2)
    with pytest.raises(ConflictError):
        custody.read_witness(support, {**BINDING, "realm_id": "other"})
    with pytest.raises(ConflictError):
        custody.read_witness(support, BINDING, required_key_id="sha256:" + "0" * 64)
