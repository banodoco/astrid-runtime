"""Loopback HTTP proof for both subscriptions using actual generated clients."""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

sys.path.insert(0, str(Path(__file__).parents[1] / "packages" / "python"))
from astrid_runtime_client import ApiError, WorkspaceClient
from runtime_protocol.contract_metadata import SCHEMA_DIGEST
from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.store import RealmStore
from tests.http_helpers import Api
from tests.runtime_credentials import provision_executor_token
from tests.test_ls7_task_waits import parking


def validate(name, value):
    schemas = Path(__file__).parents[1] / "contract" / "schemas"
    documents = [json.loads((schemas / file).read_text()) for file in ("worker.json", "task.json", "managed-output.json")]
    registry = Registry().with_resources((item["$id"], Resource.from_contents(item)) for item in documents)
    ref = documents[0]["$id"] + "#/definitions/" + name
    Draft202012Validator({"$ref": ref}, registry=registry).validate(value)


@pytest.fixture
def endpoint(tmp_path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    daemon = RuntimeDaemon(root, support_root=tmp_path / "support").start()
    try:
        api = Api(daemon.endpoint, daemon.token)
        api.register_executor("worker", ["test.wait"])
        token, _ = daemon.credentials.provision("reader", ["tasks:read"])
        yield daemon, api, WorkspaceClient(daemon.endpoint, token)
    finally:
        if daemon.service is not None:
            daemon.stop()


def test_http_waits_release_dispatch_and_recheck_scopes(endpoint, monkeypatch):
    daemon, api, reader = endpoint
    worker = WorkspaceClient(daemon.endpoint, provision_executor_token(daemon, "worker"))
    hello = worker.handshake("wait-test", "1", ["worker:execute"])
    assert "task_waits.v1" in hello.capabilities and hello.schema_digest == SCHEMA_DIGEST
    options = dict(executor_id="worker", capability_ids=["test.wait"], runtime_epoch=api.health()["runtime_epoch"])
    with pytest.raises(ApiError) as denied:
        reader.wait_for_work(**options, timeout_seconds=0)
    assert (denied.value.status, denied.value.code) == (401, "unauthorized")
    entered, _ = parking(daemon.service, monkeypatch)
    with ThreadPoolExecutor(max_workers=1) as pool:
        work = pool.submit(worker.wait_for_work, **options, timeout_seconds=5)
        assert entered.wait(2)
        task = api.create_task("test.wait", {})["task_id"]
        hint = work.result(2)
        validate("WorkWaitSnapshot", hint)
        assert hint["capability_ids"] == ["test.wait"]
        first = reader.wait_for_task(task, timeout_seconds=0)
        assert first["task"]["state"] == "queued"
        claim = worker.claim_task(**options, idempotency_key="claim")
        assert claim.task_id == task
        claimed = reader.wait_for_task(task, cursor=first["cursor"], timeout_seconds=0)
        entered.clear()
        queued = pool.submit(reader.wait_for_task, task, cursor=claimed["cursor"], timeout_seconds=5)
        assert entered.wait(2)
        payload = b"warm output"
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        worker.settle_attempt(claim.attempt_id, {
            "lease_id": claim.lease_id, "fence": claim.fence, "runtime_epoch": claim.runtime_epoch,
            "outputs": [{"digest": digest, "data_base64": base64.b64encode(payload).decode(),
                         "size": len(payload), "media_type": "application/octet-stream", "kind": "object", "name": "result"}],
        }, idempotency_key="settle")
        result = queued.result(2)
    assert result["task"]["state"] == "succeeded"
    validate("TaskWaitSnapshot", result)
    assert result["managed_outputs"]["items"][0]["object_id"] == digest
    assert daemon.service.cas.read(digest[7:]) == payload
    with pytest.raises(ApiError) as malformed:
        reader.wait_for_task(task, cursor="wrong")
    assert malformed.value.status == 400
    with pytest.raises(ApiError) as unauthorized:
        WorkspaceClient(daemon.endpoint).wait_for_task(task, timeout_seconds=0)
    assert unauthorized.value.code == "unauthorized"


def test_revoke_mid_wait_refuses_the_snapshot(endpoint, monkeypatch):
    daemon, api, reader = endpoint
    task = api.create_task("test.wait", {})["task_id"]
    cursor = reader.wait_for_task(task)["cursor"]
    entered, _ = parking(daemon.service, monkeypatch)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(reader.wait_for_task, task, cursor=cursor, timeout_seconds=5)
        assert entered.wait(2)
        daemon.credentials.revoke("reader")
        daemon.service.cancel(task)
        with pytest.raises(ApiError) as denied:
            waiting.result(2)
    assert denied.value.code == "unauthorized"


def test_cancelling_a_read_does_not_cancel_or_resubmit_its_task(endpoint, monkeypatch):
    daemon, api, reader = endpoint
    task = api.create_task("test.wait", {})["task_id"]
    cursor = reader.wait_for_task(task)["cursor"]
    entered, _ = parking(daemon.service, monkeypatch)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(reader.wait_for_task, task, cursor=cursor, timeout_seconds=5)
        assert entered.wait(2)
        reader.cancel_waits()
        with pytest.raises(ApiError) as cancelled:
            waiting.result(2)
        assert cancelled.value.code == "wait_cancelled"
    fresh = WorkspaceClient(daemon.endpoint, daemon.token)
    snapshot = fresh.wait_for_task(task, cursor=cursor, timeout_seconds=0)
    assert snapshot["reason"] == "timeout" and snapshot["task"]["state"] == "queued"
    assert daemon.service.store.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 1


def test_server_close_wakes_pending_read(endpoint, monkeypatch):
    daemon, api, reader = endpoint
    task = api.create_task("test.wait", {})["task_id"]
    cursor = reader.wait_for_task(task)["cursor"]
    entered, _ = parking(daemon.service, monkeypatch)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(reader.wait_for_task, task, cursor=cursor, timeout_seconds=5)
        assert entered.wait(2)
        daemon.stop()
        result = waiting.result(2)
    validate("WaitShutdown", result)
    assert result["reason"] == "shutdown" and result["cursor"] is None


def test_handshake_fallback_and_malformed_reply(endpoint):
    daemon, api, _ = endpoint
    task = api.create_task("test.wait", {})["task_id"]
    client = WorkspaceClient(daemon.endpoint, daemon.token)
    info = client.handshake("wait-test", "1", [])
    client.handshake_info = replace(info, capabilities=())
    with pytest.raises(ApiError) as unsupported:
        client.wait_for_task(task, timeout_seconds=0)
    assert unsupported.value.code == "unsupported"
    assert client.get_task(task).state == "queued"
    client.handshake_info = replace(info, schema_digest="stale")
    with pytest.raises(ApiError) as mismatch:
        client.wait_for_task(task, timeout_seconds=0)
    assert mismatch.value.code == "schema_mismatch"
    client = WorkspaceClient("http://127.0.0.1:1", transport=lambda *args: (200, {}, json.dumps({
        "reason": "changed", "cursor": "valid", "task": {"task_id": "different"},
    }).encode()))
    with pytest.raises(ApiError) as invalid:
        client.wait_for_task(task, timeout_seconds=0)
    assert invalid.value.code == "invalid_response"
    with pytest.raises(ValueError, match="non-loopback"):
        WorkspaceClient("http://example.invalid", "never-send").wait_for_task(task)


def test_task_wait_checks_the_frozen_read_authority_before_lookup(endpoint):
    from tests.test_app_state import verified_authority

    daemon, api, _ = endpoint
    task = api.create_task("test.wait", {})["task_id"]
    client = WorkspaceClient(daemon.endpoint, daemon.token)
    actor = client.handshake("wait-test", "1", []).actor_id
    expected = verified_authority(daemon, daemon.token, actor)
    assert client.wait_for_task(task, expected_authority=expected)["task"]["task_id"] == task
    with pytest.raises(ApiError) as mismatch:
        client.wait_for_task("unknown", expected_authority=dict(expected, runtime_session_id="old-boot"))
    assert mismatch.value.status == 409
    assert mismatch.value.details["reason"] == "generation_history_authority_mismatch"
