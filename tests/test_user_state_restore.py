from __future__ import annotations

import json
from contextlib import closing

import pytest

from astrid_runtime_client import WorkspaceClient
from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.errors import ConflictError
from runtime_protocol.service import RuntimeService
from runtime_protocol.store import RealmStore


ALICE = {"actor": "alice"}
BOB = {"actor": "bob"}
KEYS = ("agent.choices", "agent.compute-profiles", "state-imports", "ext.demo", "generation")
DOCUMENTS = {
    "hidden-shots": ("ui.hidden-shots", {"shot_ids": ["shot-1"]}),
    "inpaint-strokes": ("ui.inpaint-strokes", {"strokes": [{"x": 1, "y": 2}]}),
    "join-clips": ("ui.join-clips", {"clips": ["clip-1", "clip-2"]}),
}
DIGEST = "sha256:" + "a" * 64
FIRST_CHOICES = {"agent": "first"}
SECOND_CHOICES = {"agent": "second"}


def service(root):
    RealmStore.initialize(root).close()
    return RuntimeService(root)


def app_state(value, actor):
    return {key: value.get_app_state(key, identity=actor) for key in KEYS}


def snapshot(service):
    current = service.current_project("alice")
    project_id = current["project"]["project_id"]
    return {
        "alice": app_state(service, ALICE),
        "bob": app_state(service, BOB),
        "current_project": current,
        # The public read returns the effective (workspace-first) selection.
        # Include both underlying rows so losing the shadowed user selection fails.
        "selections": [
            dict(row) for row in service.store.conn.execute(
                "SELECT actor_id, scope, project_id, updated_at FROM project_selections "
                "WHERE actor_id=? ORDER BY scope", ("alice",)
            )
        ],
        "documents": {
            document_id: service.get_document(project_id, document_id, identity=ALICE)
            for document_id in DOCUMENTS
        },
        "grants": service.list_grants(identity=ALICE),
        "grant_document": service.get_app_state("grants.pack", identity=ALICE),
    }


def disposable_listener(tmp_path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    return RuntimeDaemon(root, support_root=tmp_path / "support")


def seed_state(value, daemon):
    project = value.create_project({"slug": "demo", "name": "Demo"})
    first = value.update_app_state("agent.choices", FIRST_CHOICES, 0, "alice-first", identity=ALICE)
    value.update_app_state("agent.choices", SECOND_CHOICES, 1, "alice-second", identity=ALICE)
    alice, _ = daemon.credentials.provision("alice", ["handshake", "projects:read", "projects:write"])
    client = WorkspaceClient(daemon.endpoint, alice)
    health = client.health()
    handshake = client.handshake("restore-fixture", "1", ["projects:read", "projects:write"])
    realm = client.get_realm()
    assert health.status == "ok" and handshake.actor_id == ALICE["actor"]
    assert handshake.realm_id == realm.realm_id and handshake.schema_digest == health.schema_digest
    current = client.health()
    assert current.status == "ok" and current.runtime_instance_id == health.runtime_instance_id
    assert current.runtime_session_id == health.runtime_session_id and current.schema_digest == health.schema_digest
    authority = {"actor_id": handshake.actor_id, "realm_id": realm.realm_id,
                 "runtime_instance_id": health.runtime_instance_id, "runtime_session_id": health.runtime_session_id}
    for key in KEYS[1:]:
        if key == "ext.demo":
            saved = client.update_user_app_state(key, {"setting": key}, 0, "alice-" + key,
                                                 expected_authority=authority)
            assert saved.actor_id == ALICE["actor"] and saved.version == 1 and saved.content == {"setting": key}
        else:
            value.update_app_state(key, {"setting": key}, 0, "alice-" + key, identity=ALICE)
    value.update_app_state("agent.choices", {"agent": "bob"}, 0, "bob-first", identity=BOB)
    value.select_project("alice", project["id"], scope="user")
    assert value.current_project("alice")["scope"] == "user"
    value.select_project("alice", project["id"], scope="workspace")
    for document_id, (kind, content) in DOCUMENTS.items():
        client.create_document(
            project["id"], document_id, kind, content,
            idempotency_key="doc-" + document_id,
        )
    value.approve_grant("pack", "approved-pack", DIGEST, "approve-first", identity=ALICE)
    revoked = value.approve_grant("pack", "revoked-pack", DIGEST, "approve-second", identity=ALICE)
    value.revoke_grant(revoked["grant_id"], "revoke-second", identity=ALICE)
    return first


def backup_restore(value, tmp_path):
    backup = tmp_path / "backup"
    restored = tmp_path / "restored"
    value.backup(backup)
    value.restore(backup, restored)
    return restored


def test_backup_and_restore_keep_user_state(tmp_path):
    with disposable_listener(tmp_path) as daemon:
        original = daemon.service
        seed_state(original, daemon)
        before = snapshot(original)
        assert before["alice"]["agent.choices"]["version"] == 2
        assert all(before["alice"][key]["version"] == 1 for key in KEYS[1:])
        assert before["bob"]["agent.choices"]["content"] == {"agent": "bob"}
        assert before["current_project"]["scope"] == "workspace"
        assert {row["scope"] for row in before["selections"]} == {"user", "workspace"}
        assert {grant["state"] for grant in before["grants"]} == {"approved", "revoked"}
        restored_root = backup_restore(original, tmp_path)
    with closing(RuntimeService(restored_root)) as restored:
        assert snapshot(restored) == before


def test_restored_runtime_replays_old_writes_and_refuses_stale_writers(tmp_path):
    with disposable_listener(tmp_path) as daemon:
        original = daemon.service
        first = seed_state(original, daemon)
        before = snapshot(original)
        restored_root = backup_restore(original, tmp_path)
    with closing(RuntimeService(restored_root)) as restored:
        assert restored.update_app_state(
            "agent.choices", FIRST_CHOICES, 0, "alice-first", identity=ALICE
        ) == first
        assert snapshot(restored) == before
        with pytest.raises(ConflictError):
            restored.update_app_state("agent.choices", {"agent": "stale"}, 1, "stale", identity=ALICE)
        assert snapshot(restored) == before
        updated = restored.update_app_state(
            "agent.choices", {"agent": "third"}, 2, "alice-third", identity=ALICE
        )
        assert updated["data"]["version"] == 3
        assert app_state(restored, BOB) == before["bob"]


def test_restore_from_before_a_revocation_is_corrected_by_the_export(tmp_path):
    early = tmp_path / "early-backup"
    late = tmp_path / "late-backup"
    early_root = tmp_path / "early-restored"
    late_root = tmp_path / "late-restored"
    with closing(service(tmp_path / "realm")) as original:
        first = original.approve_grant("pack", "demo-pack", DIGEST, "approve", identity=ALICE)
        grant_id = first["grant_id"]
        original.backup(early)
        revoked = original.revoke_grant(grant_id, "revoke", identity=ALICE)
        export = original.export_revocations(identity=ALICE)
        assert revoked["state"] == "revoked"
        assert export == [{
            "grant_id": grant_id, "kind": "pack", "subject": "demo-pack",
            "digest": DIGEST, "generation": 1,
        }]
        original.backup(late)
        original.restore(early, early_root)
        original.restore(late, late_root)
    with closing(RuntimeService(early_root)) as restored:
        def status():
            return restored.grant_status("pack", "demo-pack", DIGEST, identity=ALICE)

        assert status()["state"] == "approved"
        assert restored.apply_revocations(export, "apply", identity=ALICE) == {
            "applied": 1, "ignored_newer": 0,
        }
        assert status()["state"] == "revoked" and not status()["authorized"]
        revoked_row = restored.get_app_state("grants.pack", identity=ALICE)
        assert restored.approve_grant("pack", "demo-pack", DIGEST, "approve", identity=ALICE) == first
        assert restored.get_app_state("grants.pack", identity=ALICE) == revoked_row
        assert not status()["authorized"]
        with pytest.raises(ConflictError):
            restored.approve_grant("pack", "demo-pack", DIGEST, "implicit", identity=ALICE)
        renewed = restored.reapprove_grant(grant_id, "renew", identity=ALICE)
        assert renewed["generation"] == 2 and renewed["state"] == "approved"
        before = restored.list_grants(identity=ALICE)
        assert restored.apply_revocations(export, "stale-export", identity=ALICE) == {
            "applied": 0, "ignored_newer": 1,
        }
        assert restored.list_grants(identity=ALICE) == before
        assert status()["authorized"] and status()["generation"] == 2
    with closing(RuntimeService(late_root)) as restored:
        assert restored.list_grants(identity=ALICE) == [revoked]
        revoked_row = restored.get_app_state("grants.pack", identity=ALICE)
        assert restored.approve_grant("pack", "demo-pack", DIGEST, "approve", identity=ALICE) == first
        assert restored.get_app_state("grants.pack", identity=ALICE) == revoked_row
        assert not restored.grant_status("pack", "demo-pack", DIGEST, identity=ALICE)["authorized"]


def test_restored_reapproval_replay_does_not_revive_a_later_revocation(tmp_path):
    with closing(service(tmp_path / "realm")) as original:
        first = original.approve_grant("pack", "demo-pack", DIGEST, "approve", identity=ALICE)
        grant_id = first["grant_id"]
        original.revoke_grant(grant_id, "revoke-first", identity=ALICE)
        renewed = original.reapprove_grant(grant_id, "renew", identity=ALICE)
        original.revoke_grant(grant_id, "revoke-second", identity=ALICE)
        before = original.get_app_state("grants.pack", identity=ALICE)
        restored_root = backup_restore(original, tmp_path)
    with closing(RuntimeService(restored_root)) as restored:
        assert restored.reapprove_grant(grant_id, "renew", identity=ALICE) == renewed
        assert restored.get_app_state("grants.pack", identity=ALICE) == before
        assert restored.grant_status("pack", "demo-pack", DIGEST, identity=ALICE) == {
            "grant_id": grant_id, "state": "revoked", "authorized": False, "generation": 2,
        }


def test_user_state_documents_are_in_the_sqlite_backup_not_the_json_export(tmp_path):
    with disposable_listener(tmp_path) as daemon:
        original = daemon.service
        seed_state(original, daemon)
        before = snapshot(original)
        exported = original.export_structured()
        # Plan 35 tracks this gap; a future structured-export change should update this assertion.
        assert set(exported) == {
            "format_version", "exported_at", "realm", "projects", "objects",
            "project_objects", "media_relations", "documents", "runs", "tasks",
            "events", "capabilities", "executors", "reservations", "generations",
            "variants", "shots", "shot_items", "shot_text_bindings", "shot_text_binding_events",
        }
        restored_root = backup_restore(original, tmp_path)
    with closing(RuntimeService(restored_root)) as restored:
        assert snapshot(restored) == before


def test_activation_binds_candidate_to_retained_witness_and_excludes_old_session(tmp_path):
    from runtime_protocol import requirements_custody as custody

    with disposable_listener(tmp_path) as daemon:
        original = daemon.service
        support = tmp_path / "support"
        early = tmp_path / "early"
        seed_state(original, daemon)
        original.backup(early)
        stale = tmp_path / "stale-candidate"
        original.restore(early, stale)
        # Custody provisioned after the candidate: it predates the witness and
        # must not activate, even though its bytes and handoff are authentic.
        binding = {"home_id": "home-1", "home_epoch": 1,
                   "realm_id": original.realm["id"], "issuer_policy": "policy-1"}
        custody.provision_witness(support, binding)
        with pytest.raises(ConflictError, match="lacks requirements custody binding"):
            daemon.activate_candidate(stale)
        assert daemon.service.health()["status"] == "ok"
        assert stale.is_dir() and daemon.service.realm["id"] == binding["realm_id"]
        # A fresh restore binds the retained witness under the handoff HMAC.
        bound = tmp_path / "bound-candidate"
        daemon.service.restore(early, bound)
        receipt = json.loads((bound / "activation-handoff.json").read_text())["requirements_custody"]
        assert receipt["key_id"] == custody.read_witness(support, binding)["key_id"]
        assert receipt["sequence"] == 0 and receipt["realm_id"] == binding["realm_id"]
        verifying_session = daemon.service.runtime_session_id
        result = daemon.activate_candidate(bound)
        assert result["state"] == "complete"
        # Old sessions are excluded: activation boots a distinct session and
        # rotates credentials, so no authority bound to the verifying session survives.
        assert daemon.service.runtime_session_id != verifying_session
        assert daemon.service.health()["status"] == "ok"
        assert daemon.service.realm["id"] == binding["realm_id"]
        assert daemon.service.runtime_session_id == daemon.service.health()["runtime_session_id"]


def test_activation_refuses_candidate_whose_witness_was_lost(tmp_path):
    from runtime_protocol import requirements_custody as custody

    with disposable_listener(tmp_path) as daemon:
        original = daemon.service
        support = tmp_path / "support"
        early = tmp_path / "early"
        seed_state(original, daemon)
        original.backup(early)
        binding = {"home_id": "home-1", "home_epoch": 1,
                   "realm_id": original.realm["id"], "issuer_policy": "policy-1"}
        custody.provision_witness(support, binding)
        candidate = tmp_path / "candidate"
        original.restore(early, candidate)
        (support / custody.CUSTODY_DIR_NAME / custody.LEDGER_NAME).unlink()
        with pytest.raises(ConflictError, match="requirements custody"):
            daemon.activate_candidate(candidate)
        assert daemon.service.health()["status"] == "ok"
        assert candidate.is_dir() and (tmp_path / "realm").is_dir()
