"""Safety boundaries specific to explicit, exact-attempt stop confirmation."""
from datetime import datetime, timezone, timedelta
import pytest
from runtime_protocol import platform
from runtime_protocol.errors import ConflictError
from runtime_protocol.stuck_task import stuck_local_task, confirmation_identity, STUCK_LOCAL_TASK_GRACE_SECONDS
from tests.test_local_worker_handover import _daemon, _launch, _owned_cancel_claim, OWNER
from tests.http_helpers import Api


def _expire_leases(connection, task_id, attempt):
    for table, key, value in [('tasks', 'id', task_id), ('attempts', 'id', attempt['attempt_id']), ('reservations', 'task_id', task_id)]:
        connection.execute(f"UPDATE {table} SET lease_expires_at='2000-01-01T00:00:00Z' WHERE {key}=?", (value,))


def test_grace_uses_latest_renewed_lease_and_has_exact_boundary(tmp_path, monkeypatch):
    daemon, _, _, workspace = _daemon(tmp_path, host_only=True)
    try:
        _launch(daemon, workspace)
        task_id, attempt = _owned_cancel_claim(daemon)
        _expire_leases(daemon.service.store.conn, task_id, attempt)
        monkeypatch.setattr(platform, 'process_identity', lambda pid: None)
        instant = datetime.now(timezone.utc)
        deadline = instant - timedelta(seconds=STUCK_LOCAL_TASK_GRACE_SECONDS)
        daemon.service.store.conn.execute('UPDATE tasks SET lease_expires_at=? WHERE id=?', (deadline.isoformat(), task_id))
        assert stuck_local_task(daemon.service.store.conn, task_id, support_root=daemon.support_root, observed_at=instant)
        assert not stuck_local_task(daemon.service.store.conn, task_id, support_root=daemon.support_root, observed_at=instant - timedelta(seconds=1))
    finally:
        daemon.stop()


def test_finalizer_refuses_identity_change_after_assertion_is_committed(tmp_path, monkeypatch):
    daemon, _, _, workspace = _daemon(tmp_path, host_only=True)
    try:
        _launch(daemon, workspace)
        task_id, attempt = _owned_cancel_claim(daemon)
        _expire_leases(daemon.service.store.conn, task_id, attempt)
        monkeypatch.setattr(platform, 'process_identity', lambda pid: None)
        store = daemon.service.store
        expected = confirmation_identity(stuck_local_task(store.conn, task_id, support_root=daemon.support_root))
        original = store._finalize_owned_local_cancellations
        def moved(captured, proof):
            assert store.conn.execute("SELECT COUNT(*) FROM events WHERE task_id=? AND kind='task.owner_stop_confirmed'", (task_id,)).fetchone()[0] == 1
            assert not store.conn.in_transaction
            store.conn.execute('UPDATE tasks SET lease_fence=lease_fence+1 WHERE id=?', (task_id,))
            return original(captured, proof)
        monkeypatch.setattr(store, '_finalize_owned_local_cancellations', moved)
        with pytest.raises(ConflictError, match='identity changed'):
            daemon.confirm_task_stopped(task_id, {'expected': expected, 'cli_identity': {'command': 'test'}}, identity=OWNER)
        assert store.conn.execute('SELECT settled FROM attempts WHERE id=?', (attempt['attempt_id'],)).fetchone()[0] == 0
        assert store.get_task(task_id)['task']['status'] == 'cancel_requested'
    finally:
        daemon.stop()


def test_worker_cannot_assert_owner_stop(tmp_path):
    daemon, _, _, workspace = _daemon(tmp_path, host_only=True)
    try:
        _launch(daemon, workspace)
        task_id, attempt = _owned_cancel_claim(daemon)
        token = daemon.credentials.path_for('astrid-pack-host').read_text()
        with pytest.raises(RuntimeError) as caught:
            Api(daemon.endpoint, token).request('POST', f'/v1/control/tasks/{task_id}/confirm-stopped',
                                               {'expected': {}, 'cli_identity': {'command': 'test'}})
        assert caught.value.status in {401, 403}
        assert daemon.service.store.conn.execute('SELECT settled FROM attempts WHERE id=?', (attempt['attempt_id'],)).fetchone()[0] == 0
    finally:
        daemon.stop()


def test_remote_qualification_is_ineligible_even_with_local_machine_selector(tmp_path, monkeypatch):
    import json
    daemon, _, _, workspace = _daemon(tmp_path, host_only=True)
    try:
        _launch(daemon, workspace)
        task_id, attempt = _owned_cancel_claim(daemon)
        _expire_leases(daemon.service.store.conn, task_id, attempt)
        monkeypatch.setattr(platform, 'process_identity', lambda pid: None)
        store = daemon.service.store
        marker = stuck_local_task(store.conn, task_id, support_root=daemon.support_root)
        assert marker
        task = store.get_task(task_id)['task']
        with store._transaction():
            store._append_event(task['run_id'], task_id, 'task.remote_activation_qualified',
                                {'executor_incarnation': marker['executor_incarnation']})
        assert not stuck_local_task(store.conn, task_id, support_root=daemon.support_root)
        resolved = json.loads(store.conn.execute('SELECT resolved_target_json FROM execution_bindings WHERE task_id=?', (task_id,)).fetchone()[0])
        resolved['executor_incarnation'] = 'later-local-generation'
        store.conn.execute('UPDATE execution_bindings SET resolved_target_json=? WHERE task_id=?', (json.dumps(resolved), task_id))
        assert stuck_local_task(store.conn, task_id, support_root=daemon.support_root)
    finally:
        daemon.stop()


def test_recovered_unbound_render_can_be_cleared_by_cancelling_its_run(tmp_path):
    from runtime_protocol.lifecycle import inspect_interruption_state
    from runtime_protocol.service import RuntimeService
    from runtime_protocol.store import RealmStore

    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    service = RuntimeService(root)
    try:
        epoch = service.health()["runtime_epoch"]
        executor = "astrid-pack-host"
        capability = "rendering.render"
        digest = "sha256:" + "1" * 64
        service.register_capability({"capability_id": capability, "definition_digest": digest,
                                     "required_resource_keys": ["render"]})
        service.register_executor({"executor_id": executor, "capabilities": [capability],
                                   "resource_keys": ["render"], "max_concurrency": 1,
                                   "runtime_epoch": epoch}, idempotency_key="register")
        task = service.create_task({"capability_id": capability, "capability_digest": digest,
                                    "input_object_ids": [], "spec": {}, "idempotency_key": "create"})["task"]
        task_id = task["id"]
        attempt = service.claim_next({"executor_id": executor, "capability_ids": [capability],
                                      "runtime_epoch": epoch}, idempotency_key="claim")
        store = service.store
        store.cancel_task(task_id, attempt_id=attempt["attempt_id"], lease_id=attempt["lease_id"],
                          fence=attempt["fence"], runtime_epoch=epoch, stop_observed=False)
        _expire_leases(store.conn, task_id, attempt)
        store.begin_runtime_session("next-boot")

        assert store.get_task(task_id)["task"]["status"] == "cancelled"
        assert store.get_task(task_id)["run"]["status"] == "cancelled"
        assert store.execution_binding(task_id) is None
        assert store.conn.execute("SELECT settled FROM attempts WHERE id=?", (attempt["attempt_id"],)).fetchone()[0]
        assert store.conn.execute("SELECT released_at FROM reservations WHERE task_id=?", (task_id,)).fetchone()[0]
        assert stuck_local_task(store.conn, task_id, support_root=tmp_path) is None
        recovery = [event for event in service.events(task["run_id"])
                    if event["kind"] == "task.runtime_recovered"][-1]
        assert recovery["payload"]["recovery"] == "cancelled"
        assert inspect_interruption_state(root, support_root=tmp_path)["safe"] is True
    finally:
        service.close()
