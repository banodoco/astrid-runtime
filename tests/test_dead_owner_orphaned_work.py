"""A Runtime owner that died with claimed work must not deadlock its restart.

Reproduces a container restart that killed the owner while a remote GPU task
was running: the realm keeps a running task, its unsettled attempt, an
unreleased GPU reservation and a claimed remote execution binding. ``up``
(through the installer's preflight and fenced stale-owner cleanup) used to
refuse that as "busy", while ``tasks clear`` needed a live owner.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch

from astrid_runtime.bootstrap import BootstrapError, bootstrap, down, preflight_stop
from astrid_runtime.task_clear import clear_tasks_offline, offline_clear_owner
from runtime_protocol.lifecycle import inspect_interruption_state
from runtime_protocol.store import RealmStore
from tests import test_bootstrap

TASK = "b64d942060eb4268b7e1aefd9e652e2b"
ATTEMPT = "attempt-orphaned"
LEASE = "lease-orphaned"
OWNER_EPOCH = 1
TIMESTAMP = "2026-12-08T00:36:26.975+00:00"
LEASE_EXPIRED = "2026-12-08T00:38:42.705+00:00"
SPEC = hashlib.sha256(b"{}").hexdigest()


def _orphan_remote_task(realm_root):
    """The durable rows a remote vibecomfy.run left when its owner died."""
    resolved = {
        "selected": {"kind": "runpod"},
        "actual": {"kind": "machine", "id": "w2eby8094rguyw"},
        "verification": {"verified": True, "evidence_digest": "sha256:remote"},
        "executor_incarnation": "remote-incarnation",
    }
    with closing(sqlite3.connect(realm_root / "realm.sqlite3")) as connection, connection:
        connection.execute(
            "INSERT INTO projects(id, realm_id, slug, name, metadata_json, created_at, updated_at) "
            "VALUES ('p', 'configured-realm', 'p', 'P', '{}', ?, ?)", (TIMESTAMP, TIMESTAMP))
        connection.execute(
            "INSERT INTO task_specs(digest, body_json, created_at) VALUES (?, '{}', ?)", (SPEC, TIMESTAMP))
        connection.execute(
            "INSERT INTO runs(id, project_id, capability, spec_digest, status, created_at, updated_at) "
            "VALUES ('run-orphaned', 'p', 'vibecomfy.run', ?, 'running', ?, ?)", (SPEC, TIMESTAMP, TIMESTAMP))
        connection.execute(
            "INSERT INTO tasks(id, run_id, capability, spec_digest, status, lease_token, executor_id, attempt, "
            "created_at, updated_at, lease_expires_at, lease_fence, attempt_id, runtime_epoch) "
            "VALUES (?, 'run-orphaned', 'vibecomfy.run', ?, 'running', ?, 'astrid-pack-host', 1, ?, ?, ?, 1, ?, ?)",
            (TASK, SPEC, LEASE, TIMESTAMP, TIMESTAMP, LEASE_EXPIRED, ATTEMPT, OWNER_EPOCH))
        connection.execute(
            "INSERT INTO attempts(id, task_id, lease_id, fence, executor_id, lease_expires_at, settled, runtime_epoch) "
            "VALUES (?, ?, ?, 1, 'astrid-pack-host', ?, 0, ?)", (ATTEMPT, TASK, LEASE, LEASE_EXPIRED, OWNER_EPOCH))
        connection.execute(
            "INSERT INTO reservations(task_id, resource_key, lease_token, created_at, executor_id, fence, "
            "lease_expires_at, runtime_epoch) VALUES (?, 'gpu', ?, ?, 'astrid-pack-host', 1, ?, ?)",
            (TASK, LEASE, TIMESTAMP, LEASE_EXPIRED, OWNER_EPOCH))
        connection.execute(
            "INSERT INTO execution_bindings(binding_id, task_id, run_id, attempt_id, lease_id, fence, executor_id, "
            "session_id, runtime_epoch, capability_id, target_kind, target_id, resolved_target_json, status, "
            "created_at, updated_at) VALUES ('binding-orphaned', ?, 'run-orphaned', ?, ?, 1, 'astrid-pack-host', "
            "'dead-session', ?, 'vibecomfy.run', 'runpod', 'w2eby8094rguyw', ?, 'claimed', ?, ?)",
            (TASK, ATTEMPT, LEASE, OWNER_EPOCH, json.dumps(resolved), TIMESTAMP, TIMESTAMP))


def _blocker_kinds(report):
    return sorted({row["blocker_kind"] for row in report["blockers"] if row["task_id"] == TASK})


class DeadOwnerOrphanedWorkTests(unittest.TestCase):
    setUp = test_bootstrap.BootstrapTests.setUp
    tearDown = test_bootstrap.BootstrapTests.tearDown
    _configure = test_bootstrap.BootstrapTests._configure

    def _crash_with_remote_task(self):
        root = self._configure()
        bootstrap(self.paths, self.boundary, self.config)
        _orphan_remote_task(root)
        self.pid = json.loads(self.paths.discovery_path.read_text())["pid"]
        self.root = root
        return root

    def _kill_owner(self):
        # Positive OS absence of the recorded owner birth.
        self.boundary.alive.discard(self.pid)
        self.boundary.process_birth_identity = lambda pid: None

    def test_reproduces_busy_refusal_while_owner_is_alive(self):
        self._crash_with_remote_task()
        before = {p: p.read_bytes() for p in (self.paths.discovery_path, self.paths.instance_lock_path)}
        with self.assertRaisesRegex(BootstrapError, "Astrid is busy") as caught:
            preflight_stop(self.paths, boundary=self.boundary)
        self.assertEqual(
            _blocker_kinds(caught.exception.details),
            ["claimed_or_stale_binding", "running_task", "unreleased_reservation", "unsettled_attempt"])
        with self.assertRaisesRegex(BootstrapError, "Astrid is busy"):
            down(self.paths, self.boundary, stop_manager=lambda: self.fail("live owner work was interrupted"))
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        self.assertIsNone(offline_clear_owner(self.paths, self.boundary))

    def test_dead_owner_orphaned_remote_task_does_not_block_start(self):
        self._crash_with_remote_task()
        self._kill_owner()

        report = preflight_stop(self.paths, boundary=self.boundary)
        self.assertTrue(report["safe"])
        self.assertEqual(report["orphaned_task_ids"], [TASK])
        self.assertEqual(report["orphaned_by_dead_owner"]["pid"], self.pid)
        self.assertEqual(
            _blocker_kinds(report),
            ["claimed_or_stale_binding", "running_task", "unreleased_reservation", "unsettled_attempt"])

        # The installer's `up` cleans a dead owner's publications through C1's
        # fenced stop before starting; that must reclaim, not refuse.
        manager = []
        result = down(self.paths, self.boundary, stop_manager=lambda: manager.append("stopped"))
        self.assertEqual(result["status"], "stopped")
        self.assertEqual(result["idle"]["orphaned_task_ids"], [TASK])
        self.assertEqual(manager, ["stopped"])
        self.assertFalse(self.paths.discovery_path.exists())
        self.assertFalse(self.paths.instance_lock_path.exists())
        # Cleanup writes no lifecycle rows: the next boot reconciles them.
        self.assertEqual(_blocker_kinds(inspect_interruption_state(self.root)),
                         ["claimed_or_stale_binding", "running_task", "unreleased_reservation", "unsettled_attempt"])

        started = bootstrap(self.paths, self.boundary, self.config)
        self.assertEqual(len(self.boundary.starts), 2)
        self.assertNotEqual(json.loads(self.paths.discovery_path.read_text())["pid"], self.pid)
        self.assertEqual(started.realm_id, "configured-realm")

    def test_boot_reconciles_dead_owner_epoch_without_redispatch(self):
        self._crash_with_remote_task()
        self._kill_owner()
        down(self.paths, self.boundary)
        store = RealmStore(self.root, _start_history_verification=False)
        try:
            with store._verification_boot_writes():
                session = store.begin_runtime_session("next-boot")
            self.assertEqual(session["recovered_task_count"], 1)
            task = store.get_task(TASK)["task"]
            # Remote custody is preserved for an authorized decision, never
            # silently re-dispatched to a provider.
            self.assertEqual((task["status"], task["waiting_reason"]), ("queued", "provider_state_unknown"))
            recovered = store.conn.execute(
                "SELECT payload_json FROM events WHERE task_id=? AND kind='task.runtime_recovered'", (TASK,)).fetchone()
            self.assertEqual(json.loads(recovered[0])["recovery"], "provider_state_unknown")
        finally:
            store.close()

    def test_unknown_owner_liveness_keeps_busy_refusal(self):
        self._crash_with_remote_task()
        self.boundary.alive.discard(self.pid)

        def uncertain(_pid):
            raise OSError("process identity observation denied")

        self.boundary.process_birth_identity = uncertain
        with self.assertRaisesRegex(BootstrapError, "Astrid is busy"):
            preflight_stop(self.paths, boundary=self.boundary)
        self.assertIsNone(offline_clear_owner(self.paths, self.boundary))

    def test_held_realm_owner_lock_keeps_busy_refusal(self):
        self._crash_with_remote_task()
        self._kill_owner()
        with patch("astrid_runtime.bootstrap._realm_owner_present", return_value=True):
            with self.assertRaisesRegex(BootstrapError, "Astrid is busy"):
                preflight_stop(self.paths, boundary=self.boundary)
            self.assertIsNone(offline_clear_owner(self.paths, self.boundary))

    def test_confirm_stopped_clear_settles_orphaned_task_offline(self):
        self._crash_with_remote_task()
        self._kill_owner()

        result = clear_tasks_offline(self.paths, [TASK, "missing"], boundary=self.boundary)
        rows = {row["task_id"]: row for row in result["outcomes"]}
        self.assertEqual(rows[TASK]["outcome"], "settled")
        self.assertEqual(rows[TASK]["state"], "failed")
        self.assertTrue(rows[TASK]["offline"])
        self.assertEqual(rows[TASK]["dead_owner"]["pid"], self.pid)
        self.assertEqual(rows["missing"]["outcome"], "unknown")

        report = inspect_interruption_state(self.root)
        self.assertTrue(report["safe"], report["blockers"])
        with closing(sqlite3.connect(self.root / "realm.sqlite3")) as connection:
            status, result_json = connection.execute(
                "SELECT status, result_json FROM tasks WHERE id=?", (TASK,)).fetchone()
            self.assertEqual(status, "failed")
            stored = json.loads(result_json)
            self.assertEqual(stored["disposition"], "interrupted")
            self.assertEqual(stored["error"]["code"], "runtime_owner_lost")
            self.assertIn(str(self.pid), stored["error"]["message"])
            self.assertEqual(connection.execute(
                "SELECT settled FROM attempts WHERE id=?", (ATTEMPT,)).fetchone(), (1,))
            self.assertIsNotNone(connection.execute(
                "SELECT released_at FROM reservations WHERE task_id=?", (TASK,)).fetchone()[0])
            self.assertEqual(connection.execute(
                "SELECT status FROM execution_bindings WHERE task_id=?", (TASK,)).fetchone(), ("released",))
            self.assertEqual(connection.execute(
                "SELECT status FROM runs WHERE id='run-orphaned'").fetchone(), ("failed",))
            kinds = [row[0] for row in connection.execute(
                "SELECT kind FROM events WHERE task_id=? ORDER BY id", (TASK,))]
            self.assertEqual(kinds[-2:], ["task.orphan_stop_confirmed", "task.failed"])

        # Settled work no longer blocks even a strict, live-owner-shaped check,
        # and a repeat clear is idempotent.
        self.assertTrue(preflight_stop(self.paths, boundary=self.boundary)["safe"])
        again = clear_tasks_offline(self.paths, [TASK], boundary=self.boundary)
        self.assertEqual(again["outcomes"][0]["outcome"], "settled")
        self.assertTrue(again["ok"])

        # The publications stay for the ordinary stale-owner cleanup on up.
        self.assertTrue(self.paths.discovery_path.exists())
        bootstrap(self.paths, self.boundary, self.config)
        self.assertEqual(len(self.boundary.starts), 2)

    def test_confirm_stopped_clear_never_runs_offline_beside_a_live_owner(self):
        self._crash_with_remote_task()
        result = clear_tasks_offline(self.paths, [TASK], boundary=self.boundary)
        self.assertFalse(result["ok"])
        self.assertIn("may still be running", result["outcomes"][0]["error"])
        self.assertFalse(inspect_interruption_state(self.root)["safe"])

    def test_cli_confirm_stopped_routes_to_offline_clear_when_owner_is_dead(self):
        from astrid_runtime import cli

        self._crash_with_remote_task()
        self._kill_owner()
        printed = []
        with patch.object(cli, "LocalRuntimeBoundary", lambda: self.boundary), \
                patch.object(cli, "_emit", lambda value, json_mode=False: printed.append(value)), \
                patch("astrid_runtime.task_clear.clear_tasks",
                      side_effect=AssertionError("a dead owner cannot be asked to clear")):
            code = cli.main(["tasks", "clear", "--confirm-stopped", "--data-root",
                             str(self.paths.app_support), TASK])
        self.assertEqual(code, 0, printed)
        self.assertEqual(printed[-1]["outcomes"][0]["outcome"], "settled")
        self.assertTrue(inspect_interruption_state(self.root)["safe"])


if __name__ == "__main__":
    unittest.main()
