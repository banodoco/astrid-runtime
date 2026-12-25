"""Issue 1472: the Runtime declares the execution lease once.

A live render must not lose its lease to a client-chosen renewal length or
to unmeasured mutex starvation: renewals use the Runtime lease policy,
expired-lease failures report the last acknowledged expiry, and slow
requests report how long the store lock was held.
"""
from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

import runtime_protocol.server as runtime_server
from runtime_protocol import store as runtime_store
from runtime_protocol.errors import LeaseError
from runtime_protocol.server import RuntimeHandler
from tests.test_runtime_lease_expiry_reads import _claimed_task, _custody, service


def _binding(attempt):
    return {key: attempt[key] for key in ("lease_id", "fence", "runtime_epoch")}


def _assert_expiry_window(expires, before, after, seconds):
    actual = datetime.fromisoformat(expires)
    assert before + timedelta(seconds=seconds, milliseconds=-1) <= actual
    assert actual <= after + timedelta(seconds=seconds)


@pytest.mark.parametrize("client_seconds", [3600, 1])
def test_client_lease_seconds_does_not_change_runtime_declared_lease(service, client_seconds):
    task_id, attempt = _claimed_task(service)
    before = datetime.now(timezone.utc)
    renewed = service.heartbeat_attempt(
        attempt["attempt_id"],
        {**_binding(attempt), "lease_seconds": client_seconds},
        idempotency_key=f"1472-declared-{client_seconds}",
    )["data"]
    after = datetime.now(timezone.utc)

    _assert_expiry_window(renewed["lease_expires_at"], before, after, runtime_store.LEASE_SECONDS)
    custody = _custody(service, task_id, attempt)
    assert custody["task"]["lease_expires_at"] == renewed["lease_expires_at"]
    assert custody["attempt"]["lease_expires_at"] == renewed["lease_expires_at"]
    assert {row["lease_expires_at"] for row in custody["reservations"]} == {renewed["lease_expires_at"]}


def _expire_to(service, task_id, attempt, past):
    service.store.conn.execute("UPDATE tasks SET lease_expires_at=? WHERE id=?", (past, task_id))
    service.store.conn.execute("UPDATE attempts SET lease_expires_at=? WHERE id=?", (past, attempt["attempt_id"]))
    service.store.conn.execute(
        "UPDATE reservations SET lease_expires_at=? WHERE task_id=? AND released_at IS NULL", (past, task_id))
    service.store.conn.commit()


def test_expired_heartbeat_reports_last_acknowledged_expiry_without_extending(service):
    task_id, attempt = _claimed_task(service)
    acknowledged = service.heartbeat_attempt(
        attempt["attempt_id"], _binding(attempt), idempotency_key="1472-ack")["data"]
    last_ack_expiry = acknowledged["lease_expires_at"]
    # Expire the lease at a known instant before the acknowledgement expiry.
    past = (datetime.fromisoformat(last_ack_expiry)
            - timedelta(seconds=runtime_store.LEASE_SECONDS + 1)).isoformat(timespec="milliseconds")
    _expire_to(service, task_id, attempt, past)
    custody_before = _custody(service, task_id, attempt)

    with pytest.raises(LeaseError) as excinfo:
        service.heartbeat_attempt(
            attempt["attempt_id"], _binding(attempt), idempotency_key="1472-expired")

    assert excinfo.value.code == "lease_fenced"
    assert excinfo.value.details is not None
    assert excinfo.value.details["lease_expires_at"] == past
    # Failing closed: the refused renewal extends and settles nothing.
    assert _custody(service, task_id, attempt) == custody_before


def test_store_expired_heartbeat_reports_last_acknowledged_expiry(service):
    task_id, attempt = _claimed_task(service)
    past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(timespec="milliseconds")
    _expire_to(service, task_id, attempt, past)
    custody_before = _custody(service, task_id, attempt)

    with pytest.raises(LeaseError) as excinfo:
        service.store.heartbeat_task(
            task_id, attempt["lease_id"], fence=attempt["fence"])

    assert excinfo.value.code == "lease_fenced"
    assert excinfo.value.details is not None
    assert excinfo.value.details["lease_expires_at"] == past
    assert _custody(service, task_id, attempt) == custody_before


def _handler(command, path):
    class Handler(RuntimeHandler):
        def _route(self):
            pass

    handler = object.__new__(Handler)
    handler.server = SimpleNamespace(runtime=SimpleNamespace(store=SimpleNamespace(_mutex=threading.RLock())))
    handler.headers = {}
    handler.command = command
    handler.path = path
    handler._runtime_request_id = "request-1472-test"
    return handler


def _slow_payloads(handler, caplog):
    records = [record for record in caplog.records
               if record.getMessage().startswith("runtime.request.slow ")]
    assert len(records) == 1
    return json.loads(records[0].getMessage().removeprefix("runtime.request.slow "))


def test_slow_request_logs_store_lock_held_time(monkeypatch, caplog):
    ticks = iter((0, 10, 20, 1_000_000_020, 1_000_000_030))
    monkeypatch.setattr(runtime_server.time, "monotonic_ns", lambda: next(ticks))
    handler = _handler("GET", "/v1/projects/example")

    with caplog.at_level(logging.INFO, logger=runtime_server.__name__):
        handler._dispatch()

    payload = _slow_payloads(handler, caplog)
    assert payload["method"] == "GET"
    assert payload["path"] == "/v1/projects/example"
    assert payload["store_lock_wait_ms"] == 0
    assert payload["store_lock_held_ms"] == 1000
    assert payload["total_ms"] == 1000


def test_slow_request_without_store_lock_logs_zero_held_time(monkeypatch, caplog):
    ticks = iter((0, 2_000_000_000))
    monkeypatch.setattr(runtime_server.time, "monotonic_ns", lambda: next(ticks))
    handler = _handler("POST", "/v1/objects")

    with caplog.at_level(logging.INFO, logger=runtime_server.__name__):
        handler._dispatch()

    payload = _slow_payloads(handler, caplog)
    assert payload["store_lock_wait_ms"] == 0
    assert payload["store_lock_held_ms"] == 0
    assert payload["total_ms"] == 2000
