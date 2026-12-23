"""Focused proof for the typed requirements-operation store (S35-4j).

Every test reads the actual persisted files: the retained witness under the
support root and the typed SQLite rows below the store root.  No assertion
claims that those two stores share one atomic transaction; the crash tests
assert the opposite, that an interrupted transition is frozen and recovered
exactly.
"""
import json
import sqlite3
import stat
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from runtime_protocol import requirements_custody as custody
from runtime_protocol import store as store_module
from runtime_protocol.canonical_schema import REQUIREMENTS_OPERATION_FORMAT_ID
from runtime_protocol.errors import ConflictError, ValidationError

BINDING = {"home_id": "home-1", "home_epoch": 7, "realm_id": "realm-1",
           "issuer_policy": "issuer-policy-1"}
OP = "11" * 16
OP2 = "22" * 16
OTHER = "99" * 16
PLAN_DIGEST = "aa" * 32


def action(index, *, dependencies=()):
    return {"action_ref": "action-%d" % index, "original_index": index,
            "requirement_id": "requirement-%d" % index, "kind": "model_download",
            "descriptor": {"destination": "models/%d.safetensors" % index},
            "dependencies": list(dependencies)}


def header(*, operation_id=OP, request_id="request-1", actions=2, plan=None, target=None,
           entry=None, **overrides):
    mapping = [action(index) for index in range(actions)]
    value = {
        "schema": store_module.REQUIREMENTS_OPERATION_ADMISSION_DOMAIN,
        "operation_id": operation_id,
        "request_id": request_id,
        "issuer_id": "issuer-1",
        "issuer_policy_version": BINDING["issuer_policy"],
        "producer_adapter_identity": "producer-adapter-1",
        "home_id": BINDING["home_id"],
        "home_epoch": BINDING["home_epoch"],
        "realm_id": BINDING["realm_id"],
        "actor_id": "actor-1",
        "original_plan": plan if plan is not None else {"actions": mapping, "digest": PLAN_DIGEST},
        "original_digest": PLAN_DIGEST,
        "source_capture": {"semantics": "vibecomfy.public-workflow-binding.v1",
                           "members": ["sha256:" + "bb" * 32]},
        "selected_target_binding": target if target is not None else {
            "installation": "install-1", "root": "/srv/comfy"},
        "expected_entry_binding": entry if entry is not None else {
            "entry": "new", "destination": "/srv/comfy/entries/example"},
        "authority_basis": {"origin": "p56", "code": "12ab34cd56ef"},
        "required_grant_bindings": [],
        "action_mapping": mapping,
    }
    value.update(overrides)
    if "lookup_binding" not in overrides:
        value["lookup_binding"] = store_module.requirements_operation_lookup_binding(value)
    return value


def witness_sequence(support):
    return custody.read_witness(support, BINDING)["sequence"]


def rows(instance, sql, parameters=()):
    connection = sqlite3.connect(str(instance.db_path))
    connection.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in connection.execute(sql, parameters).fetchall()]
    finally:
        connection.close()


@pytest.fixture
def instance(tmp_path):
    support = tmp_path / "support"
    support.mkdir()
    custody.provision_witness(support, BINDING)
    root = tmp_path / "operations"
    root.mkdir()
    store = store_module.RequirementsOperationStore.initialize(
        root, support_root=support, binding=BINDING)["store"]
    return store


def reopen(instance):
    return store_module.RequirementsOperationStore(
        instance.root, support_root=instance.support_root, binding=BINDING)


def test_provisioning_is_explicit_and_fails_closed(tmp_path):
    support = tmp_path / "support"
    support.mkdir()
    root = tmp_path / "operations"
    root.mkdir()
    with pytest.raises(ConflictError):
        store_module.RequirementsOperationStore.initialize(
            root, support_root=support, binding=BINDING)
    assert list(root.iterdir()) == []

    custody.provision_witness(support, BINDING)
    receipt = store_module.RequirementsOperationStore.initialize(
        root, support_root=support, binding=BINDING)
    instance = receipt["store"]
    assert receipt["format_id"] == REQUIREMENTS_OPERATION_FORMAT_ID
    assert receipt["key_id"] == instance.key_id
    assert instance.currentness() == {
        "home_id": "home-1", "home_epoch": 7, "realm_id": "realm-1",
        "issuer_policy": "issuer-policy-1", "key_id": instance.key_id,
        "witness_sequence": 0, "pending": [], "operations": {}}
    for name in (store_module.REQUIREMENTS_OPERATION_DB_NAME,
                 store_module.REQUIREMENTS_OPERATION_LOCK_NAME):
        assert stat.S_IMODE((root / name).stat().st_mode) == 0o600
    with pytest.raises(ConflictError, match="already provisioned"):
        store_module.RequirementsOperationStore.initialize(
            root, support_root=support, binding=BINDING)

    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / store_module.REQUIREMENTS_OPERATION_DB_NAME).write_bytes(b"")
    (broken / store_module.REQUIREMENTS_OPERATION_LOCK_NAME).write_bytes(b"")
    with pytest.raises(ConflictError):
        store_module.RequirementsOperationStore(
            broken, support_root=support, binding=BINDING)

    missing = tmp_path / "missing"
    missing.mkdir()
    with pytest.raises(ConflictError, match="missing"):
        store_module.RequirementsOperationStore(
            missing, support_root=support, binding=BINDING)

    foreign = tmp_path / "foreign"
    foreign.mkdir()
    with pytest.raises(ConflictError, match="different home"):
        store_module.RequirementsOperationStore.initialize(
            foreign, support_root=support, binding={**BINDING, "home_epoch": 8})


def test_admission_stores_record_event_chain_conflict_index_and_receipt(instance):
    value = header()
    receipt = instance.admit(value)
    assert receipt == {"operation_id": OP, "state": "active", "witness_sequence": 2,
                       "journal_sequence": 0, "event_sha256": receipt["event_sha256"],
                       "phase": "admitted", "publication_ref": None, "replay": False}
    assert witness_sequence(instance.support_root) == 2

    detail = instance.read(OP)
    record = detail["record"]
    assert record["envelope_json"] == store_module._requirements_canonical(
        value, field="admission envelope").decode("utf-8")
    assert record["envelope_bytes"] == len(record["envelope_json"].encode("utf-8"))
    assert record["header_sha256"] == store_module.requirements_operation_header_sha256(value)
    assert record["lookup_sha256"] == store_module.requirements_operation_lookup_sha256(value)
    assert record["request_id"] == "request-1" and record["actor_id"] == "actor-1"
    assert record["state"] == "active" and record["phase"] == "admitted"

    events = detail["events"]
    assert [event["sequence"] for event in events] == [0]
    body = json.loads(events[0]["body_json"])
    assert (body["kind"], body["sequence"], body["previous_event_sha256"],
            body["attempt"], body["action_ref"]) == ("admitted", 0, None, 1, None)
    assert store_module.requirements_operation_event_sha256(body) == events[0]["event_sha256"]
    assert events[0]["event_sha256"] == record["head_event_sha256"] == receipt["event_sha256"]
    assert events[0]["previous_event_sha256"] is None

    conflicts = {(row["kind"], row["key"]): row for row in rows(
        instance, "SELECT * FROM requirements_operation_conflicts")}
    assert set(conflicts) == set(store_module.requirements_operation_conflict_keys(value))
    assert all(row["operation_id"] == OP and row["resolved_at"] is None
               for row in conflicts.values())
    assert dict(store_module.requirements_operation_conflict_keys(value))["installation"] == (
        record["resource_key"])

    transitions = rows(instance, "SELECT * FROM requirements_operation_transitions")
    assert len(transitions) == 1
    saved = json.loads(transitions[0]["receipt_json"])
    assert saved == {"operation_id": OP, "event_sha256": receipt["event_sha256"],
                     "phase": "admitted", "publication_ref": None, "terminal": False,
                     "journal_sequence": 0, "witness_sequence": 2}
    assert instance.currentness()["operations"][OP] == [
        record["header_sha256"], 2, record["head_event_sha256"], "admitted", "active"]


def test_admission_replay_is_exact_and_a_changed_binding_refuses(instance):
    value = header()
    receipt = instance.admit(value)
    ledger = instance.support_root / custody.CUSTODY_DIR_NAME / custody.LEDGER_NAME
    before = ledger.read_bytes()
    assert instance.admit(value) == {**receipt, "replay": True}
    assert ledger.read_bytes() == before
    assert len(rows(instance, "SELECT * FROM requirements_operations")) == 1

    with pytest.raises(ConflictError, match="identity conflicts"):
        instance.admit(header(entry={"entry": "new", "destination": "/elsewhere"}))
    assert ledger.read_bytes() == before

    with pytest.raises(ConflictError, match="already reserved|conflicts"):
        instance.admit(header(operation_id=OTHER))
    assert ledger.read_bytes() == before
    assert witness_sequence(instance.support_root) == 2

    with pytest.raises(ConflictError, match="different home"):
        reopen(instance).admit(header(operation_id="44" * 16, request_id="request-4",
                                      home_id="home-2"))
    assert witness_sequence(instance.support_root) == 2


@pytest.mark.parametrize("mutation", [
    "unknown_field", "bad_operation_id", "boolean_epoch", "non_finite",
    "too_many_actions", "deep_nesting", "duplicate_action", "unknown_dependency",
    "stale_lookup", "oversized_plan", "oversized_envelope",
])
def test_bounds_and_shape_refuse_before_any_effect(instance, mutation):
    if mutation == "unknown_field":
        value, error = header(extra="x"), ValidationError
    elif mutation == "bad_operation_id":
        value, error = header(operation_id="zz" * 16), ValidationError
    elif mutation == "boolean_epoch":
        value, error = header(home_epoch=True), ValidationError
    elif mutation == "non_finite":
        value, error = header(authority_basis={"origin": "p56", "amount": float("nan")}), ValidationError
    elif mutation == "too_many_actions":
        value, error = header(actions=store_module.REQUIREMENTS_OPERATION_LIMITS["actions"] + 1), ValidationError
    elif mutation == "deep_nesting":
        nested = {}
        cursor = nested
        for _ in range(store_module.REQUIREMENTS_OPERATION_LIMITS["depth"]):
            cursor["child"] = {}
            cursor = cursor["child"]
        value, error = header(authority_basis=nested), ValidationError
    elif mutation == "duplicate_action":
        mapping = [action(0), action(0)]
        value, error = header(action_mapping=mapping, actions=0), ValidationError
    elif mutation == "unknown_dependency":
        mapping = [action(0), action(1, dependencies=("action-9",))]
        value, error = header(action_mapping=mapping, actions=0), ValidationError
    elif mutation == "stale_lookup":
        value = header()
        value["lookup_binding"] = dict(value["lookup_binding"], actor_id="actor-2")
        error = ValidationError
    elif mutation == "oversized_plan":
        limit = store_module.REQUIREMENTS_OPERATION_LIMITS["plan_bytes"]
        value, error = header(plan={"blob": "x" * (limit + 1)}), ValidationError
    else:
        limit = store_module.REQUIREMENTS_OPERATION_LIMITS["envelope_bytes"]
        value = header(plan={"blob": "x" * 900_000},
                       source_capture={"semantics": "v1", "members": ["y" * 4_000] * 300})
        assert len(store_module._requirements_canonical(
            value, field="probe")) > limit
        error = ValidationError

    with pytest.raises(error):
        instance.admit(value)
    assert witness_sequence(instance.support_root) == 0
    assert rows(instance, "SELECT * FROM requirements_operations") == []
    assert rows(instance, "SELECT * FROM requirements_operation_events") == []
    assert rows(instance, "SELECT * FROM requirements_operation_conflicts") == []


def test_event_chain_advances_only_through_legal_successors(instance):
    instance.admit(header())
    started = instance.append_event(OP, kind="action_started", action_ref="action-0", attempt=1)
    assert (started["journal_sequence"], started["witness_sequence"],
            started["phase"], started["state"]) == (1, 3, "action_started", "active")
    with pytest.raises(ConflictError, match="legal successor"):
        instance.append_event(OP, kind="restart_observed", action_ref="action-0")
    failed = instance.append_event(OP, kind="action_failed", action_ref="action-0",
                                   attempt=1, error_code="download_interrupted")
    assert failed["phase"] == "action_failed"
    retried = instance.append_event(OP, kind="action_started", action_ref="action-0", attempt=2)
    assert retried["journal_sequence"] == 3
    verified = instance.append_event(OP, kind="action_verified", action_ref="action-0", attempt=2)
    assert verified["phase"] == "action_verified"
    prepared = instance.append_event(OP, kind="publication_prepared", publication_ref="entry-r1")
    assert prepared["state"] == "active" and prepared["publication_ref"] == "entry-r1"
    observed = instance.append_event(OP, kind="publication_observed", publication_ref="entry-r1")
    assert observed["state"] == "terminal" and observed["witness_sequence"] == 8

    detail = instance.read(OP)
    chain = [event["event_sha256"] for event in detail["events"]]
    assert [event["sequence"] for event in detail["events"]] == list(range(7))
    for index, event in enumerate(detail["events"]):
        assert event["previous_event_sha256"] == (None if index == 0 else chain[index - 1])
        assert store_module.requirements_operation_event_sha256(
            json.loads(event["body_json"])) == event["event_sha256"]
    assert detail["record"]["head_event_sha256"] == chain[-1]

    with pytest.raises(ConflictError, match="terminal"):
        instance.append_event(OP, kind="action_started", action_ref="action-0", attempt=3)
    resolved = {row["kind"] for row in rows(
        instance, "SELECT * FROM requirements_operation_conflicts WHERE resolved_at IS NULL")}
    assert resolved == {"lookup", "request"}


def test_event_attempt_action_and_quota_bounds_refuse(instance, monkeypatch):
    instance.admit(header())
    instance.append_event(OP, kind="action_started", action_ref="action-0", attempt=1)
    with pytest.raises(ConflictError, match="outside the admission"):
        instance.append_event(OP, kind="action_started", action_ref="action-9")
    with pytest.raises(ConflictError, match="not monotone"):
        instance.append_event(OP, kind="action_verified", action_ref="action-0", attempt=3)
    with pytest.raises(ValidationError, match="attempt"):
        instance.append_event(
            OP, kind="action_verified", action_ref="action-0",
            attempt=store_module.REQUIREMENTS_OPERATION_LIMITS["attempts_per_action"] + 1)
    with pytest.raises(ValidationError, match="event"):
        instance.append_event(OP, kind="action_verified", action_ref="action-0", attempt=1,
                              known_effects={"k%04d" % index: "value-%08d" % index
                                             for index in range(4096)})
    assert witness_sequence(instance.support_root) == 3
    assert len(rows(instance, "SELECT * FROM requirements_operation_events")) == 2

    monkeypatch.setitem(store_module.REQUIREMENTS_OPERATION_LIMITS, "events", 2)
    with pytest.raises(ConflictError, match="journal is at its bound"):
        instance.append_event(OP, kind="action_verified", action_ref="action-0", attempt=1)
    monkeypatch.setitem(store_module.REQUIREMENTS_OPERATION_LIMITS, "events", 8_192)
    monkeypatch.setitem(store_module.REQUIREMENTS_OPERATION_LIMITS, "journal_bytes", 1)
    with pytest.raises(ConflictError, match="journal is at its bound"):
        instance.append_event(OP, kind="action_verified", action_ref="action-0", attempt=1)
    assert witness_sequence(instance.support_root) == 3
    assert len(rows(instance, "SELECT * FROM requirements_operation_events")) == 2


def test_event_replay_resolves_the_committed_transition(instance):
    instance.admit(header())
    started = instance.append_event(OP, kind="action_started", action_ref="action-0", attempt=1)
    ledger = instance.support_root / custody.CUSTODY_DIR_NAME / custody.LEDGER_NAME
    before = ledger.read_bytes()
    assert instance.append_event(
        OP, kind="action_started", action_ref="action-0", attempt=1) == {**started, "replay": True}
    assert ledger.read_bytes() == before
    with pytest.raises(ConflictError, match="conflicts with the committed event"):
        instance.append_event(OP, kind="action_started", action_ref="action-0", attempt=1,
                              evidence_ref="other")
    assert witness_sequence(instance.support_root) == 3


def test_concurrent_admission_has_one_winner_per_installation(instance):
    barrier = threading.Barrier(4)
    shared = {"installation": "install-shared", "root": "/srv/comfy"}

    def attempt(index):
        barrier.wait()
        return instance.admit(header(operation_id=("%02x" % index) * 16,
                                     request_id="request-%d" % index, target=shared))

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = []
        for future in [pool.submit(attempt, index) for index in range(1, 5)]:
            try:
                outcomes.append(future.result())
            except ConflictError as exc:
                outcomes.append(exc)
    winners = [result for result in outcomes if isinstance(result, dict)]
    assert len(winners) == 1 and winners[0]["replay"] is False
    assert all(isinstance(result, ConflictError) for result in outcomes
               if not isinstance(result, dict))
    state = custody.read_witness(instance.support_root, BINDING)
    assert state["sequence"] == 2 and len(state["operations"]) == 1
    assert len(rows(instance, "SELECT * FROM requirements_operations")) == 1


def test_concurrent_event_append_compares_and_advances(instance):
    instance.admit(header())
    barrier = threading.Barrier(2)

    def append(action_ref):
        barrier.wait()
        return instance.append_event(OP, kind="action_started", action_ref=action_ref, attempt=1)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = []
        for future in [pool.submit(append, "action-0"), pool.submit(append, "action-1")]:
            try:
                outcomes.append(future.result())
            except ConflictError as exc:
                outcomes.append(exc)
    assert sum(isinstance(result, dict) for result in outcomes) == 1
    assert sum(isinstance(result, ConflictError) for result in outcomes) == 1
    assert witness_sequence(instance.support_root) == 3
    assert [event["sequence"] for event in instance.read(OP)["events"]] == [0, 1]

    # Replay whichever action actually won the race: the loser's action is not a
    # legal successor of the committed phase and must stay refused.
    winner = next(result for result in outcomes if isinstance(result, dict))
    started = json.loads(instance.read(OP)["events"][1]["body_json"])["action_ref"]
    assert winner["replay"] is False
    assert instance.append_event(OP, kind="action_started", action_ref=started,
                                 attempt=1)["replay"] is True
    assert witness_sequence(instance.support_root) == 3

@pytest.mark.parametrize("phase", ["prepare", "commit", "reply"])
def test_crash_at_each_phase_freezes_custody_and_recovers_exactly(instance, monkeypatch, phase):
    # Interrupt each phase immediately after its durable step, so every
    # surviving intermediate state is one the store must resolve exactly.
    method = {"prepare": "_commit_admission", "commit": "_witness_finalize",
              "reply": "_receipt"}[phase]

    def crash(*args, **kwargs):
        raise RuntimeError("crash during " + phase)

    monkeypatch.setattr(store_module.RequirementsOperationStore, method, crash)
    with pytest.raises(RuntimeError, match="crash during " + phase):
        instance.admit(header())
    monkeypatch.undo()

    state = custody.read_witness(instance.support_root, BINDING)
    rows_now = rows(instance, "SELECT * FROM requirements_operations")
    if phase == "prepare":  # witness reservation prepared, database commit never ran
        assert state["pending"] == [OP] and state["sequence"] == 1 and rows_now == []
    elif phase == "commit":  # database commit landed, witness finalize lost
        assert state["pending"] == [OP] and state["sequence"] == 1 and len(rows_now) == 1
        assert rows_now[0]["witness_sequence"] == 2
    else:  # everything committed, only the reply was lost
        assert state["pending"] == [] and state["sequence"] == 2 and len(rows_now) == 1
        assert rows_now[0]["witness_sequence"] == 2

    fresh = reopen(instance)
    with pytest.raises(ConflictError):
        fresh.admit(header(operation_id=OTHER, request_id="request-other"))

    recovered = fresh.admit(header())
    assert recovered == {"operation_id": OP, "state": "active", "witness_sequence": 2,
                         "journal_sequence": 0, "event_sha256": recovered["event_sha256"],
                         "phase": "admitted", "publication_ref": None,
                         "replay": phase == "reply"}
    assert custody.read_witness(instance.support_root, BINDING)["pending"] == []
    detail = fresh.read(OP)
    assert fresh.currentness()["operations"][OP] == [
        detail["record"]["header_sha256"], 2, recovered["event_sha256"], "admitted", "active"]
    assert len(rows(instance, "SELECT * FROM requirements_operations")) == 1
    assert len(rows(instance, "SELECT * FROM requirements_operation_events")) == 1


def test_pending_or_mismatched_custody_refuses_admission_and_currentness(instance):
    instance.admit(header())
    connection = sqlite3.connect(str(instance.db_path))
    connection.execute("UPDATE requirements_operations SET head_event_sha256=? WHERE operation_id=?",
                       ("ff" * 32, OP))
    connection.commit()
    connection.close()
    with pytest.raises(ConflictError, match="disagrees"):
        instance.currentness()
    with pytest.raises(ConflictError, match="disagrees"):
        instance.read(OP)
    with pytest.raises(ConflictError, match="disagrees"):
        instance.append_event(OP, kind="action_started", action_ref="action-0")

    connection = sqlite3.connect(str(instance.db_path))
    connection.execute("DELETE FROM requirements_operation_events WHERE operation_id=?", (OP,))
    connection.commit()
    connection.close()
    with pytest.raises(ConflictError, match="disagrees"):
        instance.currentness()

    connection = sqlite3.connect(str(instance.db_path))
    connection.execute("DELETE FROM requirements_operations WHERE operation_id=?", (OP,))
    connection.commit()
    connection.close()
    with pytest.raises(ConflictError, match="missing from the typed store"):
        instance.admit(header())
    with pytest.raises(ConflictError, match="missing from the typed store"):
        instance.append_event(OP, kind="action_started", action_ref="action-0")

    other = instance.admit(header(operation_id=OP2, request_id="request-2",
                                  entry={"entry": "other", "destination": "/srv/comfy/entries/other"},
                                  target={"installation": "install-2", "root": "/srv/comfy"}))
    assert other["replay"] is False
    custody.prepare_transition(
        instance.support_root, BINDING, operation_id=OP2,
        transition={"event_sha256": "cc" * 32, "phase": "action_started",
                    "publication_ref": None, "terminal": False},
        expected_sequence=other["witness_sequence"])
    assert custody.read_witness(instance.support_root, BINDING)["pending"] == [OP2]
    with pytest.raises(ConflictError, match="pending transition"):
        instance.admit(header(operation_id="55" * 16, request_id="request-5",
                              target={"installation": "install-5", "root": "/srv/comfy"}))
