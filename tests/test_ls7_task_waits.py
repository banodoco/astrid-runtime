"""Plan 55 task waits observe committed state without issuing claims or polls."""
from __future__ import annotations

import base64
import hashlib
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from runtime_protocol.errors import (
    AuthorizationError, ConflictError, InvalidRequestError, LeaseError, ValidationError,
)
from runtime_protocol.service import RuntimeService
from runtime_protocol.store import RealmStore


@pytest.fixture
def service(tmp_path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    runtime = RuntimeService(root)
    try:
        runtime.register_executor({"executor_id": "worker", "capabilities": ["test.a", "test.b"]},
                                  idempotency_key="register")
        yield runtime
    finally:
        runtime.close()


def work(service, **options):
    return {"executor_id": "worker", "capability_ids": ["test.a"],
            "runtime_epoch": service._runtime_state["runtime_epoch"], **options}


def create(service, key="job", capability="test.a"):
    return service.create_task({"capability_id": capability, "idempotency_key": key})["task"]["id"]


def settle(service, claim, outputs, progress=None):
    body = {key: claim[key] for key in ("lease_id", "runtime_epoch", "fence")}
    if progress is not None:
        body["progress"] = progress
    return service.settle_attempt(claim["attempt_id"], dict(body, outputs=outputs),
                                  idempotency_key="settle-" + claim["attempt_id"])


def parking(service, monkeypatch):
    condition = service.store._committed_changes.condition
    original = condition.wait
    entered = threading.Event()
    calls = []

    def wait(timeout):
        calls.append(timeout)
        entered.set()
        return original(timeout)

    monkeypatch.setattr(condition, "wait", wait)
    return entered, calls


def test_empty_wait_and_hint_issue_no_claim_or_write(service):
    statements = []
    service.store.conn.set_trace_callback(statements.append)
    result = service.wait_for_work(work(service, timeout_seconds=0))
    assert result["reason"] == "timeout" and not result["available"]
    assert not any(sql.startswith(("BEGIN", "INSERT", "UPDATE", "DELETE", "COMMIT")) for sql in statements)
    blocked = create(service)
    eligible = create(service, "next", "test.b")
    with service.store._mutex, service.store._transaction():
        service.store.conn.execute("UPDATE tasks SET waiting_reason='provider_state_unknown' WHERE id=?", (blocked,))
    statements.clear()
    hint = service.wait_for_work(work(service, capability_ids=["test.a", "test.b"], timeout_seconds=0))
    assert hint["available"] and hint["capability_ids"] == ["test.b"]
    assert not any(sql.startswith(("BEGIN", "INSERT", "UPDATE", "DELETE", "COMMIT")) for sql in statements)
    claim = service.claim_next(work(service, capability_ids=hint["capability_ids"]), idempotency_key="claim")
    assert claim["task_id"] == eligible


def test_admission_and_result_wake_without_polling(service, monkeypatch):
    entered, calls = parking(service, monkeypatch)
    statements = []
    service.store.conn.set_trace_callback(statements.append)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(service.wait_for_work, work(service, timeout_seconds=5))
        assert entered.wait(2)
        task_id = create(service)
        assert waiting.result(2)["available"]
        claim = service.claim_next(work(service), idempotency_key="claim")
        assert claim["task_id"] == task_id
        initial = service.wait_for_task(task_id)
        entered.clear()
        waiting = pool.submit(service.wait_for_task, task_id,
                              {"cursor": initial["cursor"], "timeout_seconds": 5})
        assert entered.wait(2)
        payload = b"small durable output"
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        output = {"digest": digest, "size": len(payload), "data_base64": base64.b64encode(payload).decode(),
                  "media_type": "application/octet-stream", "kind": "object", "name": "result"}
        service.store.attempt_staging_dir(claim["attempt_id"])
        syncs = []
        real_fsync = os.fsync

        def sync(fd):
            syncs.append(fd)
            return real_fsync(fd)

        monkeypatch.setattr(os, "fsync", sync)
        settle(service, claim, [output], progress={"phase": "complete", "percent": 100})
        observed = waiting.result(2)
    assert observed["reason"] == "changed" and observed["cursor"] != initial["cursor"]
    assert observed["task"]["state"] == "succeeded"
    assert observed["task"]["result"]["outputs"][0]["digest"] == digest
    assert observed["task"]["progress"] == {"phase": "complete", "percent": 100}
    assert observed["managed_outputs"]["items"][0]["object_id"] == digest
    assert service.cas.read(digest[7:]) == payload
    # The terminal progress checkpoint rides the settlement transaction: the
    # warm lifecycle is still exactly three commits and nine application fsyncs.
    assert statements.count("COMMIT") == 3 and service.store.conn.execute("PRAGMA synchronous").fetchone()[0] == 2
    assert len(syncs) == 9
    assert len(calls) == 2


def test_final_progress_is_validated_and_duplicate_settlement_is_exact(service):
    task_id = create(service)
    claim = service.claim_next(work(service), idempotency_key="claim")
    body = {key: claim[key] for key in ("lease_id", "runtime_epoch", "fence")}
    def progress_events():
        return service.store.conn.execute(
            "SELECT COUNT(*) FROM events WHERE task_id=? AND kind='task.progress'", (task_id,)
        ).fetchone()[0]
    # A malformed progress checkpoint is a typed refusal and commits nothing:
    # neither the settlement nor a progress event is written.
    for malformed in ({"percent": 101}, {"percent": True}, {"percent": float("nan")},
                      {"phase": ""}, {"unexpected": 1}, {}):
        with pytest.raises(ValidationError):
            service.settle_attempt(claim["attempt_id"], {**body, "outputs": [], "progress": malformed},
                                   idempotency_key="settle")
    assert service.store.get_task(task_id)["task"]["status"] == "running"
    assert progress_events() == 0
    final = {**body, "outputs": [], "progress": {"phase": "complete", "percent": 100}}
    first = service.settle_attempt(claim["attempt_id"], final, idempotency_key="settle")
    assert service.settle_attempt(claim["attempt_id"], final, idempotency_key="settle") == first
    assert progress_events() == 1
    with pytest.raises(ConflictError):
        service.settle_attempt(claim["attempt_id"], {**body, "outputs": [], "progress": {"percent": 50}},
                               idempotency_key="settle")


def test_capacity_wake_requires_settlement(service, monkeypatch):
    create(service)
    first = service.claim_next(work(service), idempotency_key="first")
    second = create(service, "second")
    entered, _ = parking(service, monkeypatch)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(service.wait_for_work, work(service, timeout_seconds=5))
        assert entered.wait(2)
        settle(service, first, [])
        assert waiting.result(2)["available"]
    assert service.claim_next(work(service), idempotency_key="second-claim")["task_id"] == second


def test_rollback_unrelated_commit_and_cancel(service, monkeypatch):
    task_id = create(service)
    first = service.wait_for_task(task_id)
    entered, _ = parking(service, monkeypatch)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(service.wait_for_task, task_id, {"cursor": first["cursor"], "timeout_seconds": 5})
        assert entered.wait(2)
        with pytest.raises(RuntimeError), service.store._mutex, service.store._transaction():
            service.store.conn.execute("UPDATE tasks SET status='failed' WHERE id=?", (task_id,))
            raise RuntimeError("abort")
        entered.clear()
        create(service, "other")
        assert entered.wait(2) and not waiting.done()
        service.cancel(task_id)
        assert waiting.result(2)["task"]["state"] == "cancelled"


def test_reject_stale_actor_epoch_credential_and_generation(service, monkeypatch):
    with pytest.raises(AuthorizationError):
        service.wait_for_work(work(service, timeout_seconds=0), identity={"actor": "impostor"})
    with pytest.raises(LeaseError):
        service.wait_for_work(work(service, runtime_epoch=999, timeout_seconds=0))
    entered, _ = parking(service, monkeypatch)
    valid = {"actor": "worker", "scopes": ["worker:execute"]}
    refreshed = dict(valid)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(service.wait_for_work, work(service, timeout_seconds=5),
                              identity=valid, auth_check=lambda: refreshed)
        assert entered.wait(2)
        refreshed["actor"] = "impostor"
        create(service)
        with pytest.raises(AuthorizationError):
            waiting.result(2)
    monkeypatch.setattr(service, "_local_claim_actor", "worker")
    monkeypatch.setattr(service, "_local_claim_fence_unknown", True)
    with pytest.raises(ConflictError):
        service.wait_for_work(work(service, timeout_seconds=0), identity=valid)


def test_scoped_cursors_bounded_timeouts_and_no_uncommitted_reads(service):
    task = create(service)
    first = service.wait_for_task(task)
    other = create(service, "other")
    with pytest.raises(InvalidRequestError):
        service.wait_for_task(other, {"cursor": first["cursor"]})
    with pytest.raises(InvalidRequestError):
        service.wait_for_work(work(service, cursor=first["cursor"]))
    for invalid in ("oops", False, float("nan"), -1, 25.1):
        with pytest.raises(ValidationError):
            service.wait_for_task(task, {"timeout_seconds": invalid})
    with pytest.raises(ValidationError):
        service.wait_for_work(work(service, capability_ids=["test.a", "test.a"]))
    with service.store._mutex, service.store._transaction(), pytest.raises(ConflictError):
        service.wait_for_task(task)
    assert service.wait_for_task(task, {"cursor": first["cursor"], "timeout_seconds": 0})["reason"] == "timeout"


def test_lease_deadline_wakes_without_requeue(service):
    task_id = create(service)
    claim = service.claim_next(work(service), idempotency_key="claim")
    expiry = (datetime.now(timezone.utc) + timedelta(milliseconds=300)).isoformat()
    with service.store._mutex, service.store._transaction():
        service.store.conn.execute("UPDATE tasks SET lease_expires_at=? WHERE id=?", (expiry, task_id))
    first = service.wait_for_task(task_id)
    assert not first["lease_expired"]
    observed = service.wait_for_task(task_id, {"cursor": first["cursor"], "timeout_seconds": 2})
    assert observed["reason"] == "changed" and observed["lease_expired"]
    assert observed["task"]["state"] == "running" and observed["task"]["attempt_id"] == claim["attempt_id"]


def test_shutdown_wakes_and_restarted_runtime_repairs_cursor(service, monkeypatch):
    task = create(service)
    initial = service.wait_for_task(task)
    root = service.store.root
    entered, _ = parking(service, monkeypatch)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(service.wait_for_task, task, {"cursor": initial["cursor"], "timeout_seconds": 5})
        assert entered.wait(2)
        service.close()
        assert waiting.result(2)["reason"] == "shutdown"
    restarted = RuntimeService(root)
    try:
        fresh = restarted.wait_for_task(task, {"cursor": initial["cursor"], "timeout_seconds": 0})
        assert fresh["reason"] == "changed" and fresh["task"]["task_id"] == task
        assert fresh["runtime_session_id"] != initial["runtime_session_id"]
    finally:
        restarted.close()


def test_hint_requires_the_actual_target_and_trusted_placement(tmp_path):
    from tests.test_execution_binding_contract import CAPABILITY, _admit, _identity, _service

    runtime = _service(tmp_path / "targeted")
    try:
        target = {"kind": "machine", "id": "local"}
        other = {"kind": "machine", "id": "different"}
        task = _admit(runtime, "targeted", target)["task"]["id"]
        request = work(runtime, executor_id="executor-a", capability_ids=[CAPABILITY])
        for selector, principal in ((None, target), (other, other), (target, other)):
            result = runtime.wait_for_work(
                dict(request, timeout_seconds=0, target=selector), identity=_identity(principal))
            assert not result["available"]
        hint = runtime.wait_for_work(dict(request, timeout_seconds=0, target=target), identity=_identity(target))
        assert hint["available"]
        assert runtime.store.get_task(task)["task"]["status"] == "queued"
        claim = runtime.claim_next(dict(request, target=target), identity=_identity(target), idempotency_key="claim")
        assert claim["task_id"] == task
    finally:
        runtime.close()
