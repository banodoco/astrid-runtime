"""Authenticated subscriptions to committed task state. A work hint never grants a lease."""
from __future__ import annotations

import hashlib
import re
import time
from datetime import datetime, timezone

from .errors import AuthorizationError, ConflictError, InvalidRequestError, ValidationError
from .util import canonical_json


def _digest(value):
    return hashlib.sha256(canonical_json(value).encode()).hexdigest()


class TaskWaits:
    def close_task_waits(self):
        self.store._committed_changes.close()

    def _wait_state(self, scope, options, snapshot, *, identity, auth_check, work=False):
        seconds = options.get("timeout_seconds", 25)
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not 0 <= seconds <= 25:
            raise ValidationError("timeout_seconds must be between 0 and 25")
        # A cursor is only a comparison token. It supplies neither identity
        # nor task data. A new Runtime session always yields a fresh snapshot.
        prefix = "v1." + _digest(scope) + "."
        previous = options.get("cursor")
        if "cursor" in options and (
            not isinstance(previous, str) or not previous.startswith(prefix)
            or not re.fullmatch("[0-9a-f]{64}", previous[len(prefix):])
        ):
            raise InvalidRequestError("wait cursor is invalid or belongs to another subscription")
        expires = time.monotonic() + seconds
        changes = self.store._committed_changes
        with changes.condition:
            while True:
                if changes.closed or self.store.conn is None:
                    return {"reason": "shutdown", "cursor": None, "runtime_session_id": self.runtime_session_id,
                            "runtime_epoch": self._runtime_state["runtime_epoch"]}
                if self.store.conn.in_transaction:
                    # Releasing the recursive lock here would expose another
                    # operation's uncommitted state through the same connection.
                    raise ConflictError("a wait cannot run inside a transaction")
                if auth_check is not None:
                    identity = auth_check()
                    if not isinstance(identity, dict):
                        raise AuthorizationError("wait credential is no longer valid")
                state, lease_delay = snapshot(identity)
                state.update(runtime_session_id=self.runtime_session_id,
                             runtime_epoch=self.store._current_runtime_epoch())
                cursor = prefix + _digest(state)
                changed = state["available"] if work else cursor != previous
                remaining = expires - time.monotonic()
                if changed or remaining <= 0:
                    return {**state, "cursor": cursor, "reason": "changed" if changed else "timeout"}
                # Check the durable predicate again after every wakeup, even
                # after an unrelated commit, spurious wake or lease deadline.
                changes.condition.wait(remaining if lease_delay is None else min(remaining, lease_delay))

    def wait_for_task(self, task_id, body=None, *, auth_check=None):
        options = {} if body is None else body
        if not isinstance(options, dict) or set(options) - {"cursor", "timeout_seconds"}:
            raise ValidationError("task waits accept only cursor and timeout_seconds")

        def snapshot(_identity):
            task = self._task_resource(self.store.get_task(task_id))
            outputs = self.managed_output_page(task_id)
            expiry = task.get("lease_expires_at")
            delay = None
            if expiry:
                delay = (datetime.fromisoformat(expiry) - datetime.now(timezone.utc)).total_seconds()
            expired = delay is not None and delay <= 0
            return {"task": task, "managed_outputs": outputs, "lease_expired": expired}, None if expired else delay

        return self._wait_state(["task", task_id], options, snapshot, identity=None, auth_check=auth_check)

    def wait_for_work(self, body, *, identity=None, auth_check=None):
        if not isinstance(body, dict):
            raise InvalidRequestError("work wait must be an object")
        request = {key: value for key, value in body.items() if key not in {"cursor", "timeout_seconds"}}

        def snapshot(principal):
            executor_id, caps, epoch, target, placement = self._claim_inputs(request, principal)
            self.store._validate_runtime_epoch(epoch, identity="executor", identity_id=executor_id, required=True)
            # If the first task for a capability is blocked, a normal claim
            # cannot jump past it. Try a different capability, never a sibling.
            seen = set()
            for row, binding in self._claim_candidates(executor_id, caps, target, placement, principal):
                cap = row["capability"]
                if cap in seen:
                    continue
                seen.add(cap)
                if row["waiting_reason"] == "provider_state_unknown":
                    continue
                if self._claim_binding_wait(row, binding, principal, placement):
                    continue
                task_id = row["id"]
                if self.store._continuation_rows(task_id) and not self.store.conn.execute(
                    "SELECT 1 FROM continuation_admissions WHERE continuation_task_id=?", (task_id,)
                ).fetchone():
                    continue
                task = self.store.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                executor, capability = self.store._claim_registration(task, executor_id)
                if self.store._claim_waiting_reason(task, executor, capability, self.store._spec(task)):
                    continue
                if not self.store._task_lifetime_failure(task, datetime.now(timezone.utc)):
                    return {"available": True, "capability_ids": [cap]}, None
            return {"available": False, "capability_ids": []}, None

        return self._wait_state(["work", request], body, snapshot, identity=identity, auth_check=auth_check, work=True)
