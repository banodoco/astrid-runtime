"""Automatic support-root revocation replay in the real backup/restore path."""

from contextlib import closing
import json
import os

import pytest

from runtime_protocol import requirements_custody as custody
from runtime_protocol.backup import create_backup, provision_backup_key, restore_backup, verify_restore_candidate
from runtime_protocol.errors import ConflictError
from runtime_protocol.revocation_journal import JOURNAL_NAME, KEY_NAME, LOCK_NAME
from runtime_protocol.service import RuntimeService
from runtime_protocol.store import RealmStore

ALICE = {"actor": "alice"}
BOB = {"actor": "bob"}
DIGEST = "sha256:" + "a" * 64


def managed(tmp_path):
    root, support = tmp_path / "realm", tmp_path / "support"
    RealmStore.initialize(root).close()
    return RuntimeService(root, support_root=support), support


def status(service, identity=ALICE, subject="pack"):
    return service.grant_status("pack", subject, DIGEST, identity=identity)


def approve(service, key, identity=ALICE, subject="pack"):
    return service.approve_grant("pack", subject, DIGEST, key, identity=identity)


def test_backup_revocation_replay_is_automatic_actor_scoped_and_repeatable(tmp_path):
    original, support = managed(tmp_path)
    early = tmp_path / "early"
    with closing(original):
        first = approve(original, "approve")
        approve(original, "approve", BOB)
        original.backup(early)
        source_bytes = (early / "realm.sqlite3").read_bytes()
        original.revoke_grant(first["grant_id"], "revoke", identity=ALICE)
        stale_export = original.export_revocations(identity=ALICE)
        for index in range(2):
            candidate = tmp_path / ("restored-" + str(index))
            result = original.restore(early, candidate)
            assert result["realm_id"] == original.realm["id"]
            receipt = verify_restore_candidate(candidate, revocation_support_root=support)
            assert receipt["handoff"]["revocation_replayed"] is True
            assert receipt["handoff"]["source_database_sha256"] != receipt["database_sha256"]
            with closing(RuntimeService(candidate, support_root=support)) as restored:
                assert status(restored) == {"grant_id": first["grant_id"], "state": "revoked",
                                            "generation": 1, "authorized": False}
                assert status(restored, BOB)["authorized"]
                assert approve(restored, "approve") == first  # historical receipt
                assert not status(restored)["authorized"]
                with pytest.raises(ConflictError):
                    approve(restored, "implicit-reapproval")
                explicit = restored.reapprove_grant(first["grant_id"], "explicit-" + str(index), identity=ALICE)
                assert explicit["generation"] == 2 and status(restored)["authorized"]
                assert restored.apply_revocations(stale_export, "stale", identity=ALICE) == {
                    "applied": 0, "ignored_newer": 1,
                }
                assert status(restored)["authorized"] and status(restored)["generation"] == 2
        assert (early / "realm.sqlite3").read_bytes() == source_bytes


def test_backup_revocation_legacy_managed_source_and_newer_revoked_generation(tmp_path):
    original, support = managed(tmp_path)
    early = tmp_path / "before-journal-feature"
    revoked_backup = tmp_path / "revoked-once"
    approval_backup = tmp_path / "reapproved-once"
    with closing(original):
        first = approve(original, "approve")
        # A pre-S35-4b managed backup has no signed journal marker at all.
        manifest = create_backup(original.store, early, key_path=support / "backup-auth.key")["manifest"]
        assert "revocation_journal" not in manifest
        original.revoke_grant(first["grant_id"], "revoke-1", identity=ALICE)
        original.backup(revoked_backup)
        renewed = original.reapprove_grant(first["grant_id"], "renew", identity=ALICE)
        original.backup(approval_backup)
        original.revoke_grant(first["grant_id"], "revoke-2", identity=ALICE)
        for index, backup in enumerate((early, revoked_backup, approval_backup)):
            candidate = tmp_path / ("candidate-" + str(index))
            restore_backup(backup, candidate)
            verify_restore_candidate(candidate)
            with closing(RuntimeService(candidate, support_root=support)) as restored:
                assert status(restored)["generation"] == 2
                assert not status(restored)["authorized"]
                if backup == approval_backup:
                    assert restored.reapprove_grant(first["grant_id"], "renew", identity=ALICE) == renewed
                    assert not status(restored)["authorized"]
                else:
                    with pytest.raises(ConflictError, match="historical reapproval receipt"):
                        restored.reapprove_grant(first["grant_id"], "renew", identity=ALICE)
                    assert not status(restored)["authorized"]
                assert restored.reapprove_grant(first["grant_id"], "renew-new-" + str(index), identity=ALICE)["generation"] == 3


def test_backup_revocation_imported_tombstone_and_newer_approval(tmp_path):
    original, support = managed(tmp_path)
    before = tmp_path / "before-grant"
    newer = tmp_path / "newer-approval"
    with closing(original):
        original.backup(before)
        first = approve(original, "approve")
        entry = {k: first[k] for k in ("grant_id", "kind", "subject", "digest", "generation")}
        assert original.apply_revocations([entry], "import-revocation", identity=ALICE)["applied"] == 1
        original.reapprove_grant(first["grant_id"], "renew", identity=ALICE)
        original.backup(newer)
        for index, backup in enumerate((before, newer)):
            candidate = tmp_path / ("candidate-" + str(index))
            original.restore(backup, candidate)
            receipt = verify_restore_candidate(candidate)
            assert receipt["handoff"]["revocation_replayed"] is (backup == before)
            with closing(RuntimeService(candidate, support_root=support)) as restored:
                assert status(restored)["authorized"] is (backup == newer)
                assert status(restored)["generation"] == (2 if backup == newer else 1)
                assert status(restored, BOB)["state"] == "absent"


@pytest.mark.parametrize("damage", ["truncated", "wrong-hmac", "missing-journal", "missing-lock"])
def test_backup_revocation_corruption_refuses_publication_and_authorization(tmp_path, damage):
    original, support = managed(tmp_path)
    early = tmp_path / "early"
    destination = tmp_path / "destination"
    with closing(original):
        first = approve(original, "approve")
        original.backup(early)
        original.revoke_grant(first["grant_id"], "revoke", identity=ALICE)
        source = (early / "realm.sqlite3").read_bytes()
        journal = support / JOURNAL_NAME
        if damage == "truncated":
            journal.write_bytes(b'{"payload":')
        elif damage == "wrong-hmac":
            envelope = json.loads(journal.read_text())
            envelope["hmac"] = "0" * 64
            journal.write_text(json.dumps(envelope))
        elif damage == "missing-journal":
            journal.unlink()
        else:
            (support / LOCK_NAME).unlink()
        with pytest.raises(ConflictError, match="revocation journal"):
            original.restore(early, destination)
        assert not destination.exists()
        assert (early / "realm.sqlite3").read_bytes() == source
        with pytest.raises(ConflictError, match="revocation journal"):
            status(original)


def test_backup_revocation_partial_replay_failure_leaves_no_candidate(tmp_path, monkeypatch):
    original, support = managed(tmp_path)
    early = tmp_path / "early"
    destination = tmp_path / "destination"
    with closing(original):
        first = approve(original, "approve")
        original.backup(early)
        original.revoke_grant(first["grant_id"], "revoke", identity=ALICE)
        source = (early / "realm.sqlite3").read_bytes()
        original_apply = RuntimeService._apply_revocations

        def fail_after_ledger(self, *args, **kwargs):
            result = original_apply(self, *args, **kwargs)
            assert result["applied"] == 1
            raise ConflictError("injected partial revocation replay failure")

        monkeypatch.setattr(RuntimeService, "_apply_revocations", fail_after_ledger)
        with pytest.raises(ConflictError, match="partial revocation replay failure"):
            original.restore(early, destination)
        assert not destination.exists()
        assert not list(tmp_path.glob(".destination.*"))
        assert (early / "realm.sqlite3").read_bytes() == source


def test_backup_revocation_candidate_reverification_refuses_later_revocation(tmp_path):
    original, support = managed(tmp_path)
    early = tmp_path / "early"
    destination = tmp_path / "destination"
    with closing(original):
        first = approve(original, "approve")
        original.backup(early)
        original.restore(early, destination)
        verify_restore_candidate(destination, revocation_support_root=support)
        original.revoke_grant(first["grant_id"], "revoke", identity=ALICE)
        with pytest.raises(ConflictError, match="revocation journal"):
            verify_restore_candidate(destination, revocation_support_root=support)
        # Even a direct service opened on the stale candidate with the same
        # managed support root must not return authorization from stale rows.
        with closing(RuntimeService(destination, support_root=support)) as stale:
            with pytest.raises(ConflictError, match="revocation journal"):
                status(stale)


def test_backup_revocation_journal_write_failure_rolls_back_revoke(tmp_path, monkeypatch):
    original, support = managed(tmp_path)
    with closing(original):
        first = approve(original, "approve")
        original.backup(tmp_path / "early")
        from runtime_protocol import revocation_journal
        write = revocation_journal.write_bytes_at

        def fail_journal(fd, name, data, **kwargs):
            if name == JOURNAL_NAME:
                raise OSError("injected journal fsync failure")
            return write(fd, name, data, **kwargs)

        monkeypatch.setattr(revocation_journal, "write_bytes_at", fail_journal)
        with pytest.raises(ConflictError, match="revocation journal"):
            original.revoke_grant(first["grant_id"], "revoke", identity=ALICE)
        assert status(original)["authorized"]
        assert original.store.conn.execute(
            "SELECT count(*) FROM command_idempotency WHERE command_kind='grant.revoke' AND idempotency_key='revoke'"
        ).fetchone()[0] == 0
        monkeypatch.setattr(revocation_journal, "write_bytes_at", write)
        assert original.revoke_grant(first["grant_id"], "revoke", identity=ALICE)["state"] == "revoked"


def test_backup_revocation_signed_floor_refuses_missing_journal_and_lock(tmp_path):
    original, support = managed(tmp_path)
    with closing(original):
        first = approve(original, "approve")
        original.backup(tmp_path / "early")
        original.revoke_grant(first["grant_id"], "revoke", identity=ALICE)
        (support / JOURNAL_NAME).unlink()
        (support / LOCK_NAME).unlink()
        with pytest.raises(ConflictError, match="revocation journal"):
            restore_backup(tmp_path / "early", tmp_path / "destination")
        assert not (tmp_path / "destination").exists()


def test_backup_revocation_journal_survives_backup_authentication_key_rotation(tmp_path):
    original, support = managed(tmp_path)
    early = tmp_path / "early"
    late = tmp_path / "late"
    with closing(original):
        first = approve(original, "approve")
        manifest = original.backup(early)["manifest"]
        key_path = support / "backup-auth.key"
        old_key = key_path.read_bytes()
        original.revoke_grant(first["grant_id"], "revoke", identity=ALICE)
        journal_key = (support / KEY_NAME).read_bytes()
        provision_backup_key(key_path, rotate=True)
        assert key_path.read_bytes() != old_key
        assert (support / KEY_NAME).read_bytes() == journal_key
        assert not status(original)["authorized"]
        late_manifest = original.backup(late)["manifest"]
        assert late_manifest["revocation_journal"]["key_id"] == manifest["revocation_journal"]["key_id"]
        # The existing explicit old backup key escape hatch still verifies
        # the source, without rolling the independently retained journal back.
        restore_backup(early, tmp_path / "restored-early", key=old_key)
        restore_backup(late, tmp_path / "restored-late")
        verify_restore_candidate(tmp_path / "restored-late")
        for root in (tmp_path / "restored-early", tmp_path / "restored-late"):
            with closing(RuntimeService(root, support_root=support)) as restored:
                assert status(restored)["generation"] == 1
                assert not status(restored)["authorized"]


def test_backup_revocation_journal_identity_and_live_loss_fail_closed(tmp_path):
    original, support = managed(tmp_path)
    early = tmp_path / "early"
    with closing(original):
        first = approve(original, "approve")
        original.backup(early)
        original.revoke_grant(first["grant_id"], "revoke", identity=ALICE)
        for name in (JOURNAL_NAME, LOCK_NAME, KEY_NAME):
            (support / name).unlink()
        with pytest.raises(ConflictError, match="revocation journal"):
            status(original)
        with pytest.raises(ConflictError, match="revocation journal"):
            original.backup(tmp_path / "must-not-reinitialize")
        assert not (tmp_path / "must-not-reinitialize").exists()
        # A signed post-feature backup remembers its journal identity even
        # if the entire local journal authority was lost.
        with pytest.raises(ConflictError, match="revocation journal"):
            original.restore(early, tmp_path / "destination")
        assert not (tmp_path / "destination").exists()


@pytest.mark.parametrize("reapprove_first", [False, True])
def test_backup_revocation_prejournal_live_ledger_floor_is_retained(tmp_path, reapprove_first):
    root, support = tmp_path / "realm", tmp_path / "support"
    RealmStore.initialize(root).close()
    early = tmp_path / "early"
    # Model the existing R16-P35 service before a support journal existed.
    with closing(RuntimeService(root)) as legacy:
        first = approve(legacy, "approve")
        create_backup(legacy.store, early, key_path=support / "backup-auth.key")
        legacy.revoke_grant(first["grant_id"], "legacy-revoke", identity=ALICE)
    with closing(RuntimeService(root, support_root=support)) as current:
        if reapprove_first:
            assert current.reapprove_grant(first["grant_id"], "renew", identity=ALICE)["generation"] == 2
        candidate = tmp_path / "restored"
        current.restore(early, candidate)
        verify_restore_candidate(candidate)
        with closing(RuntimeService(candidate, support_root=support)) as restored:
            assert not status(restored)["authorized"] and status(restored)["generation"] == 1


@pytest.mark.parametrize("noop", [False, True])
def test_backup_revocation_reapproval_retry_without_sqlite_receipt_cannot_reauthorize(tmp_path, noop):
    original, support = managed(tmp_path)
    early = tmp_path / "early"
    destination = tmp_path / "restored"
    with closing(original):
        first = approve(original, "approve")
        bob = approve(original, "approve", BOB)
        if not noop:
            original.revoke_grant(first["grant_id"], "revoke-first", identity=ALICE)
        original.backup(early)
        renewed = original.reapprove_grant(first["grant_id"], "lost-receipt", identity=ALICE)
        original.revoke_grant(first["grant_id"], "revoke-later", identity=ALICE)
        original.restore(early, destination)
        verify_restore_candidate(destination, revocation_support_root=support)
    with closing(RuntimeService(destination, support_root=support)) as restored:
        assert restored.store.conn.execute(
            "SELECT count(*) FROM command_idempotency WHERE command_kind='grant.reapprove' AND idempotency_key='lost-receipt'"
        ).fetchone()[0] == 0
        assert status(restored)["generation"] == renewed["generation"]
        assert not status(restored)["authorized"]
        with pytest.raises(ConflictError, match="historical reapproval receipt"):
            restored.reapprove_grant(first["grant_id"], "lost-receipt", identity=ALICE)
        assert not status(restored)["authorized"]
        assert status(restored)["generation"] == renewed["generation"]
        assert restored.store.conn.execute(
            "SELECT count(*) FROM command_idempotency WHERE command_kind='grant.reapprove' AND idempotency_key='lost-receipt'"
        ).fetchone()[0] == 0
        # The durable retry fence is actor- and kind-scoped.
        assert restored.reapprove_grant(bob["grant_id"], "lost-receipt", identity=BOB)["state"] == "approved"
        model = restored.approve_grant("model", "pack", DIGEST, "approve", identity=ALICE)
        assert restored.reapprove_grant(model["grant_id"], "lost-receipt", identity=ALICE)["state"] == "approved"
        explicit = restored.reapprove_grant(first["grant_id"], "explicit-new", identity=ALICE)
        assert explicit["generation"] == renewed["generation"] + 1
        assert status(restored)["authorized"]


def test_restore_binds_retained_witness_into_authenticated_handoff(tmp_path):
    original, support = managed(tmp_path)
    support.mkdir(parents=True, exist_ok=True)
    binding = {"home_id": "home-1", "home_epoch": 1,
               "realm_id": original.realm["id"], "issuer_policy": "policy-1"}
    custody.provision_witness(support, binding)
    early = tmp_path / "early"
    with closing(original):
        original.backup(early)
    receipt = custody.reserve_operation(
        support, binding, operation_id="11" * 16, header_sha256="aa" * 32,
        lookup_sha256="bb" * 32, request_id="r1", resource_key="res-1")
    assert receipt["sequence"] == 1
    candidate = tmp_path / "candidate"
    restore_backup(early, candidate, revocation_support_root=support, custody_binding=binding)
    verified = verify_restore_candidate(candidate, revocation_support_root=support, custody_binding=binding)
    witness = custody.read_witness(support, binding)
    assert verified["handoff"]["requirements_custody"] == {
        "key_id": receipt["key_id"], "sequence": 1,
        "index_sha256": witness["index_sha256"], "realm_id": binding["realm_id"]}
    # The receipt is under the handoff HMAC: tampering without recomputing it refuses.
    handoff_path = candidate / "activation-handoff.json"
    handoff = json.loads(handoff_path.read_text())
    handoff["requirements_custody"]["sequence"] = 99
    handoff_path.write_text(json.dumps(handoff))
    with pytest.raises(ConflictError):
        verify_restore_candidate(candidate, revocation_support_root=support, custody_binding=binding)


def test_restore_with_explicit_binding_but_no_witness_fails_closed(tmp_path):
    # A caller that names a custody binding asserts the witness exists. Its
    # absence is refused, in contrast to the unmanaged discovery path below.
    original, support = managed(tmp_path)
    support.mkdir(parents=True, exist_ok=True)
    binding = {"home_id": "home-1", "home_epoch": 1,
               "realm_id": original.realm["id"], "issuer_policy": "policy-1"}
    early = tmp_path / "early"
    with closing(original):
        original.backup(early)
    destination = tmp_path / "destination"
    with pytest.raises(ConflictError):
        restore_backup(early, destination, revocation_support_root=support, custody_binding=binding)
    assert not destination.exists()
    assert not list(tmp_path.glob(".destination.*"))


def test_restore_without_any_witness_leaves_candidate_unmanaged(tmp_path):
    # No provisioned witness and no named binding is an unmanaged home: the
    # restore is exactly the pre-custody candidate, with no custody receipt.
    original, support = managed(tmp_path)
    support.mkdir(parents=True, exist_ok=True)
    early = tmp_path / "early"
    with closing(original):
        original.backup(early)
    candidate = tmp_path / "candidate"
    restore_backup(early, candidate, revocation_support_root=support)
    verified = verify_restore_candidate(candidate, revocation_support_root=support)
    assert "requirements_custody" not in verified["handoff"]
    # Provisioning custody afterwards makes that older candidate unusable.
    custody.provision_witness(support, {"home_id": "home-1", "home_epoch": 1,
                                        "realm_id": original.realm["id"], "issuer_policy": "policy-1"})
    with pytest.raises(ConflictError, match="lacks requirements custody binding"):
        verify_restore_candidate(candidate, revocation_support_root=support)


@pytest.mark.parametrize("damage", ["tampered-key", "missing-ledger", "behind"])
def test_verify_restore_candidate_refuses_tampered_missing_and_behind_witness(tmp_path, damage, monkeypatch):
    original, support = managed(tmp_path)
    support.mkdir(parents=True, exist_ok=True)
    binding = {"home_id": "home-1", "home_epoch": 1,
               "realm_id": original.realm["id"], "issuer_policy": "policy-1"}
    custody.provision_witness(support, binding)
    early = tmp_path / "early"
    with closing(original):
        original.backup(early)
    custody.reserve_operation(
        support, binding, operation_id="11" * 16, header_sha256="aa" * 32,
        lookup_sha256="bb" * 32, request_id="r1", resource_key="res-1")
    candidate = tmp_path / "candidate"
    restore_backup(early, candidate, revocation_support_root=support, custody_binding=binding)
    verify_restore_candidate(candidate, revocation_support_root=support, custody_binding=binding)
    database = (candidate / "realm.sqlite3").read_bytes()
    custody_root = support / custody.CUSTODY_DIR_NAME
    if damage == "tampered-key":
        (custody_root / custody.KEY_NAME).write_bytes(os.urandom(32))
    elif damage == "missing-ledger":
        (custody_root / custody.LEDGER_NAME).unlink()
    else:
        retained = custody.read_witness(support, binding)
        monkeypatch.setattr(custody, "read_witness",
                            lambda *args, **kwargs: {**retained, "sequence": 0})
    with pytest.raises(ConflictError):
        verify_restore_candidate(candidate, revocation_support_root=support, custody_binding=binding)
    assert (candidate / "realm.sqlite3").read_bytes() == database


def test_verify_restore_candidate_accepts_witness_ahead(tmp_path):
    original, support = managed(tmp_path)
    support.mkdir(parents=True, exist_ok=True)
    binding = {"home_id": "home-1", "home_epoch": 1,
               "realm_id": original.realm["id"], "issuer_policy": "policy-1"}
    custody.provision_witness(support, binding)
    early = tmp_path / "early"
    with closing(original):
        original.backup(early)
    custody.reserve_operation(
        support, binding, operation_id="11" * 16, header_sha256="aa" * 32,
        lookup_sha256="bb" * 32, request_id="r1", resource_key="res-1")
    candidate = tmp_path / "candidate"
    restore_backup(early, candidate, revocation_support_root=support, custody_binding=binding)
    # The witness legitimately advances after the restore recorded its floor.
    custody.reserve_operation(
        support, binding, operation_id="22" * 16, header_sha256="cc" * 32,
        lookup_sha256="dd" * 32, request_id="r2", resource_key="res-2")
    verified = verify_restore_candidate(candidate, revocation_support_root=support, custody_binding=binding)
    assert verified["handoff"]["requirements_custody"]["sequence"] == 1


def test_restore_witness_realm_mismatch_refuses(tmp_path):
    original, support = managed(tmp_path)
    support.mkdir(parents=True, exist_ok=True)
    binding = {"home_id": "home-1", "home_epoch": 1,
               "realm_id": "other-realm", "issuer_policy": "policy-1"}
    custody.provision_witness(support, binding)
    early = tmp_path / "early"
    with closing(original):
        original.backup(early)
    destination = tmp_path / "destination"
    with pytest.raises(ConflictError):
        restore_backup(early, destination, revocation_support_root=support, custody_binding=binding)
    assert not destination.exists()
