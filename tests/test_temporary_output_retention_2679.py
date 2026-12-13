"""Temporary managed outputs can carry a retention and are swept when due (#2679)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from runtime_protocol.errors import ValidationError
from test_managed_output_public_api import _output, _service, _settle


def _parse(value):
    return datetime.fromisoformat(value)


def test_temporary_output_retention_sets_expires_at(tmp_path):
    service, task, attempt = _service(tmp_path, key="retention-set")
    try:
        before = datetime.now(timezone.utc)
        _settle(
            service, attempt,
            [_output(b"temp-log", name="codex-log", durability="temporary", retention_seconds=900)],
            key="retention-settle",
        )
        after = datetime.now(timezone.utc)
        association = service.managed_outputs(task["task"]["id"])[0]
        assert association["durability"] == "temporary"
        assert association["lifecycle"]["state"] == "temporary"
        expires_at = _parse(association["lifecycle"]["expires_at"])
        assert before + timedelta(seconds=900) <= expires_at <= after + timedelta(seconds=900)
    finally:
        service.close()


def test_due_temporary_output_is_swept_to_expired(tmp_path):
    service, task, attempt = _service(tmp_path, key="retention-sweep")
    try:
        _settle(
            service, attempt,
            [_output(b"temp-log", name="codex-log", durability="temporary", retention_seconds=900)],
            key="sweep-settle",
        )
        association = service.managed_outputs(task["task"]["id"])[0]
        # Simulate the retention deadline passing.
        past_due = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(timespec="milliseconds")
        service.store.conn.execute(
            "UPDATE managed_output_lifecycle SET expires_at=? WHERE association_id=?",
            (past_due, association["association_id"]),
        )
        service.store.conn.commit()
        service.reap_task_lifetimes()
        swept = service.managed_output(association["association_id"])
        assert swept["lifecycle"]["state"] == "expired"
        assert swept["lifecycle"]["version"] == association["lifecycle"]["version"] + 1
        # The sweep keeps the deadline that came due, not the sweep time.
        assert swept["lifecycle"]["expires_at"] == past_due
    finally:
        service.close()


def test_pinned_temporary_output_is_not_swept(tmp_path):
    service, _task, attempt = _service(tmp_path, key="retention-pinned")
    try:
        _settle(
            service, attempt,
            [_output(b"temp-log", name="codex-log", durability="temporary", retention_seconds=900)],
            key="pinned-settle",
        )
        association = service.managed_outputs(_task["task"]["id"])[0]
        service.update_managed_output_lifecycle(
            association["association_id"], {"operation": "pin", "expected_version": 1},
            idempotency_key="pin-before-due",
        )
        service.store.conn.execute(
            "UPDATE managed_output_lifecycle SET expires_at=? WHERE association_id=?",
            ((datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(timespec="milliseconds"),
             association["association_id"]),
        )
        service.store.conn.commit()
        service.reap_task_lifetimes()
        kept = service.managed_output(association["association_id"])
        assert kept["lifecycle"]["state"] == "temporary"
        assert kept["lifecycle"]["pinned_at"] is not None
    finally:
        service.close()


@pytest.mark.parametrize("retention,kwargs", [
    (900, {"durability": "durable"}),
    (0, {"durability": "temporary"}),
    (-5, {"durability": "temporary"}),
    (True, {"durability": "temporary"}),
    ("900", {"durability": "temporary"}),
])
def test_invalid_retention_is_rejected(tmp_path, retention, kwargs):
    service, _task, attempt = _service(tmp_path, key="retention-invalid")
    try:
        with pytest.raises(ValidationError):
            _settle(
                service, attempt,
                [_output(b"temp-log", name="codex-log", retention_seconds=retention, **kwargs)],
                key="invalid-retention-settle",
            )
    finally:
        service.close()
