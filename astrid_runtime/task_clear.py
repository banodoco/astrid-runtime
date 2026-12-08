"""Owner-authorized, exact-id task clearing orchestration for the CLI."""

from __future__ import annotations

import json
import hashlib
import uuid
import os
import socket
import sys
from urllib.parse import quote
from typing import Any, Mapping

from .bootstrap import _read_support_json, _validate_support_paths
from runtime_protocol.daemon import WORKER_ACTOR


TERMINAL_STATES = {"succeeded", "completed", "failed", "cancelled"}


def _abandon_key(task_id, body):
    route = f"/v1/control/tasks/{quote(task_id, safe='')}/abandon"
    # Exact response-loss replay binds the observed incarnation and decision.
    return "tasks-clear-abandon-" + hashlib.sha256(json.dumps(
        [route, body], sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _lost_row(task_id, settlement):
    if (not isinstance(settlement, Mapping) or settlement.get("task_id") != task_id
            or settlement.get("settled") is not True or settlement.get("state") != "failed"):
        return None
    task = settlement.get("task")
    if (not isinstance(task, Mapping) or task.get("task_id") != task_id
            or task.get("state") != "failed"):
        return None
    lost = settlement.get("lost_disposition")
    result = task.get("result")
    if (not isinstance(lost, Mapping) or set(lost) != {"event_id", "attempt_id", "reason"}
            or not isinstance(result, Mapping)):
        return None
    run_id = task.get("run_id")
    event_id, attempt_id, reason = (lost.get(key) for key in ("event_id", "attempt_id", "reason"))
    # Enforce the closed signal shape and canonical abandoned identity here:
    # generated Python clients do not validate wire schemas.
    if (not isinstance(run_id, str) or not run_id.strip()
            or result.get("task_id") != task_id or result.get("run_id") != run_id
            or not isinstance(event_id, str) or not event_id.isdecimal()
            or not isinstance(attempt_id, str) or not attempt_id.strip()
            or not isinstance(reason, str) or not reason.strip() or len(reason) > 4096
            or result.get("disposition") != "lost" or result.get("attempt_id") != attempt_id
            or result.get("reason") != reason or result.get("remote_stop_confirmed") is not False
            or result.get("billing_stop_confirmed") is not False):
        return None
    return {"task_id": task_id, "outcome": "lost", "state": settlement["state"],
            "disposition": "lost", "reason": reason,
            "remote_stop_confirmed": False, "billing_stop_confirmed": False}


def _error_row(task_id: str, outcome: str, error: str, **extra: Any) -> dict[str, Any]:
    return {"task_id": task_id, "outcome": outcome, "error": error, **extra}


def clear_tasks(paths, task_ids: list[str], *, credential_reader, client_factory, confirm_stopped=False) -> dict[str, Any]:
    """Clear only named tasks and report one stable result per input occurrence."""
    unique_ids = list(dict.fromkeys(task_ids))
    outcomes: dict[str, dict[str, Any]] = {}
    try:
        token = credential_reader(paths)
        if not isinstance(token, str) or not token.isascii() or any(ord(char) < 0x20 or ord(char) == 0x7f for char in token):
            raise RuntimeError("Runtime owner credential is malformed.")
        _validate_support_paths(paths)
        discovery = _read_support_json(paths.discovery_path)
        if not discovery or not discovery.get("endpoint"):
            raise RuntimeError("No live Runtime owner is available; tasks clear will not start Runtime.")
        client = client_factory(paths)
        from astrid_runtime_client import ApiError

        # Complete owner authorization and settlement preflight for every id
        # before issuing any canonical cancellation mutation.
        observations: dict[str, Mapping[str, Any] | None] = {}
        for task_id in unique_ids:
            try:
                observations[task_id] = client.get_task_settlement(task_id)
            except ApiError as exc:
                if exc.status == 404:
                    observations[task_id] = None
                else:
                    raise
        tasks: dict[str, Mapping[str, Any]] = {}
        for task_id in unique_ids:
            if observations[task_id] is None:
                outcomes[task_id] = _error_row(task_id, "unknown", "task id is unknown")
                continue
            task = observations[task_id].get("task")
            if not isinstance(task, Mapping) or task.get("task_id") != task_id:
                outcomes[task_id] = _error_row(task_id, "failed", "owner settlement response omitted canonical task details")
                continue
            tasks[task_id] = task
            if observations[task_id].get("settled") is True:
                outcomes[task_id] = _lost_row(task_id, observations[task_id]) or {"task_id": task_id, "outcome": "already_settled",
                                     "state": observations[task_id].get("state")}
    except Exception as exc:
        for task_id in unique_ids:
            outcomes[task_id] = _error_row(task_id, "failed", str(exc))
        return _result(task_ids, outcomes)

    if confirm_stopped:
        from runtime_protocol.stuck_task import confirmation_identity
        cli_identity = {'command': 'python -m astrid_runtime tasks clear --confirm-stopped',
                        'executable': sys.executable, 'host': socket.gethostname(),
                        'user': str(os.getuid()) if hasattr(os, 'getuid') else os.environ.get('USERNAME', 'unknown')}
        for task_id in unique_ids:
            if task_id in outcomes:
                continue
            try:
                marker = tasks[task_id].get('stuck')
                if not marker:
                    # Response-loss/boot replay must retain the durable exact
                    # assertion, even when the advisory hint is no longer true.
                    marker = observations[task_id].get('pending_stop_confirmation')
                if not marker:
                    raise RuntimeError('confirmation requires a stuck local task')
                client.cancel_task(task_id, expected_version=int(tasks[task_id]['version']), idempotency_key=str(uuid.uuid4()))
                current = client.confirm_task_stopped(task_id, confirmation_identity(marker), cli_identity)
                outcomes[task_id] = {'task_id': task_id, 'outcome': 'settled' if current.get('settled') else 'unresolved',
                                     'state': current.get('state')}
            except Exception as exc:
                outcomes[task_id] = _error_row(task_id, 'failed', str(exc))
        return _result(task_ids, outcomes)

    # Canonical cancel is the only task cancellation mechanism. A terminal
    # status alone is not settlement proof; preserve it for owner recheck.
    for task_id in unique_ids:
        if task_id in outcomes:
            continue
        task = tasks[task_id]
        state = str(task.get("state") or "")
        if state in TERMINAL_STATES:
            outcomes[task_id] = {"task_id": task_id, "outcome": "unresolved", "state": state}
            continue
        try:
            client.cancel_task(task_id, expected_version=int(task["version"]), idempotency_key=str(uuid.uuid4()))
            outcomes[task_id] = {"task_id": task_id, "outcome": "cancel_requested", "state": "cancel_requested"}
        except Exception as exc:
            outcomes[task_id] = _error_row(task_id, "failed", str(exc), state=state)

    # Re-observe each task through the owner lifecycle report.
    for task_id in unique_ids:
        if outcomes.get(task_id, {}).get("outcome") in {"unknown", "failed", "already_settled", "lost"}:
            continue
        try:
            current = client.get_task_settlement(task_id)
            if current.get("settled") is True:
                outcomes[task_id] = _lost_row(task_id, current) or {"task_id": task_id, "outcome": "settled", "state": current.get("state")}
            else:
                outcomes[task_id] = {"task_id": task_id, "outcome": "unresolved", "state": current.get("state"),
                                     "blockers": current.get("blockers", [])}
        except Exception as exc:
            outcomes[task_id] = _error_row(task_id, "failed", str(exc), state=outcomes[task_id].get("state"))

    unresolved = [task_id for task_id in unique_ids if outcomes.get(task_id, {}).get("outcome") == "unresolved"]
    named_worker_tasks = [
        task_id for task_id in unique_ids
        if isinstance(tasks.get(task_id, {}).get("execution_binding"), Mapping)
        and tasks[task_id]["execution_binding"].get("executor_id") == WORKER_ACTOR
    ]
    # A stopped/fenced generation may represent an interrupted previous exact
    # relinquish. Replay it with the same full id set even if tasks settled.
    if named_worker_tasks:
        try:
            generation = client.get_local_worker_generation()
            state = str(generation.get("state") or "")
            incarnation = generation.get("executor_incarnation")
            evidence = generation.get("evidence_digest")
            pending_replay = state in {"fencing", "fenced", "stop_unknown", "stopped"}

            def matches_generation(task_id):
                binding = tasks.get(task_id, {}).get("execution_binding")
                verification = binding.get("verification") if isinstance(binding, Mapping) else None
                return (
                    isinstance(binding, Mapping)
                    and binding.get("executor_id") == WORKER_ACTOR
                    and binding.get("executor_incarnation") == incarnation
                    and isinstance(verification, Mapping)
                    and verification.get("evidence_digest") == evidence
                )

            matching_named = [task_id for task_id in named_worker_tasks if matches_generation(task_id)]
            unresolved_worker = [task_id for task_id in unresolved if task_id in named_worker_tasks]
            can_relinquish_active = state == "active" and any(
                task_id in matching_named for task_id in unresolved_worker
            )
            if unresolved_worker and not any(task_id in matching_named for task_id in unresolved_worker):
                for task_id in unresolved_worker:
                    outcomes[task_id]["worker_handoff_error"] = "named task execution binding does not match the current local Worker generation"
            if (pending_replay and matching_named) or can_relinquish_active:
                client.relinquish_local_worker(
                    incarnation, evidence, expected_task_ids=unique_ids,
                )
                for task_id in unresolved:
                    if task_id not in matching_named:
                        continue
                    current = client.get_task_settlement(task_id)
                    if current.get("settled") is True:
                        outcomes[task_id] = {"task_id": task_id, "outcome": "settled", "state": current.get("state"),
                                             "worker_relinquished": True}
                    else:
                        outcomes[task_id] = {"task_id": task_id, "outcome": "unresolved", "state": current.get("state"),
                                             "blockers": current.get("blockers", [])}
        except ApiError as exc:
            if exc.status != 404:
                affected = unresolved or named_worker_tasks
                details = exc.details
                for task_id in affected:
                    outcomes[task_id]["worker_handoff_error"] = str(exc)
                    if details:
                        outcomes[task_id]["worker_handoff_details"] = dict(details)
                    if outcomes[task_id]["outcome"] in {"settled", "already_settled"}:
                        outcomes[task_id]["outcome"] = "failed"
            elif unresolved:
                for task_id in unresolved:
                    outcomes[task_id]["worker_handoff_error"] = str(exc)
            else:
                for task_id in named_worker_tasks:
                    outcomes[task_id]["worker_handoff_warning"] = "settled, but local Worker cleanup state could not be observed"
        except Exception as exc:
            for task_id in (unresolved or named_worker_tasks):
                outcomes[task_id]["worker_handoff_error"] = str(exc)
                if outcomes[task_id]["outcome"] in {"settled", "already_settled"}:
                    outcomes[task_id]["outcome"] = "failed"

    # Explicit owner tasks clear alone may choose lost after canonical cancel.
    # Fresh exact observation prevents a raced/new attempt inheriting authority.
    for task_id in unique_ids:
        if outcomes.get(task_id, {}).get("outcome") != "unresolved":
            continue
        try:
            current = client.get_task_settlement(task_id)
            task = current.get("task", {})
            binding = task.get("execution_binding")
            if (task.get("state") != "cancel_requested" or task.get("waiting_reason") != "provider_state_unknown"
                    or not isinstance(binding, Mapping) or binding.get("executor_id") == WORKER_ACTOR
                    or binding.get("status") not in {"claimed", "stale"}
                    or not binding.get("actual_target")
                    or (binding.get("verification") or {}).get("verified") is not True):
                continue
            initial = tasks[task_id]
            initial_binding = initial.get("execution_binding") or {}
            identity_fields = ("binding_id", "attempt_id", "lease_id", "fence", "executor_id", "runtime_epoch",
                               "actual_target", "verification", "executor_incarnation", "placement_version",
                               "recovery_decision_digest")
            if (any(task.get(field) != initial.get(field) for field in ("version", "attempt_id", "runtime_epoch"))
                    or any(binding.get(field) != initial_binding.get(field) for field in identity_fields)):
                outcomes[task_id]["abandon_error"] = "observed task attempt changed during clear; retry the named id"
                continue
            body = {"expected_task_version": task["version"], "attempt_id": task["attempt_id"],
                    "lease_id": binding["lease_id"], "fence": binding["fence"],
                    "runtime_epoch": task["runtime_epoch"], "execution_binding": dict(binding),
                    "reason": "Owner tasks clear abandoned unresolved external execution; remote execution and billing may continue."}
            client.abandon_task(task_id, body, idempotency_key=_abandon_key(task_id, body))
            final = client.get_task_settlement(task_id)
            lost = _lost_row(task_id, final)
            if final.get("settled") is True and lost:
                outcomes[task_id] = lost
            else:
                outcomes[task_id]["abandon_error"] = "owner abandon did not confirm a settled lost disposition"
        except Exception as exc:
            outcomes[task_id]["abandon_error"] = str(exc)
            details = getattr(exc, "details", None)
            if isinstance(details, Mapping) and details:
                outcomes[task_id]["abandon_details"] = dict(details)

    for task_id, row in outcomes.items():
        if row.get('outcome') == 'unresolved':
            try:
                marker = client.get_task_settlement(task_id).get('task', {}).get('stuck')
                if marker:
                    row['stuck'] = marker
                    row['stop_explanation'] = 'Runtime cannot prove that every child of the dead pack host stopped.'
            except Exception:
                pass
    return _result(task_ids, outcomes)


OFFLINE_VERIFICATION_TIMEOUT_SECONDS = 900.0


def offline_clear_owner(paths, boundary=None) -> dict[str, Any] | None:
    """The absent owner when ``tasks clear --confirm-stopped`` must work offline.

    Returns None whenever a Runtime owner may be alive: the live owner then
    keeps sole authority. Otherwise returns the dead or cleanly stopped
    owner's recorded identity (all None when nothing was published).
    """
    from .bootstrap import _dead_owner_publication, _realm_owner_present, _selected_stop_realm

    _validate_support_paths(paths)
    realm, realm_root = _selected_stop_realm(paths)
    discovery = _read_support_json(paths.discovery_path)
    marker = _read_support_json(paths.instance_lock_path)
    if discovery is None and (marker is None or marker.get("state") == "completed_stop"):
        if _realm_owner_present(realm_root):
            return None
        marker = marker or {}
        return {key: marker.get(key) for key in ("pid", "process_birth_id", "runtime_instance_id")}
    return _dead_owner_publication(paths, realm, realm_root, boundary)


def _await_history_writable(store, timeout: float) -> None:
    import time

    deadline = time.monotonic() + timeout
    while True:
        status = store.history_verification_status()
        if status is None or status.get("state") == "complete":
            return
        if status.get("state") != "pending":
            raise RuntimeError(f"Realm history verification failed: {status.get('message')}")
        if time.monotonic() >= deadline:
            raise RuntimeError("Realm history verification did not finish; retry tasks clear.")
        time.sleep(0.2)


def clear_tasks_offline(paths, task_ids: list[str], *, boundary=None,
                        verification_timeout: float = OFFLINE_VERIFICATION_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Settle named tasks orphaned by a dead owner, without starting Runtime.

    ``up`` must not be the only way out of a crash: a dead owner's claimed
    work can otherwise only be cleared by a live owner. Under the launcher
    mutex this proves no owner is alive, takes the realm owner lock itself
    (so no Runtime can start or write meanwhile), and records the operator's
    stop confirmation with each settlement.
    """
    from .bootstrap import _bootstrap_mutex, _selected_stop_realm
    from runtime_protocol.errors import NotFoundError
    from runtime_protocol.lifecycle import _interruption_report
    from runtime_protocol.store import RealmStore

    unique_ids = list(dict.fromkeys(task_ids))
    outcomes: dict[str, dict[str, Any]] = {}
    try:
        _validate_support_paths(paths)
        with _bootstrap_mutex(paths):
            dead_owner = offline_clear_owner(paths, boundary)
            if dead_owner is None:
                raise RuntimeError("A Runtime owner may still be running; tasks clear settles offline only when none is.")
            _realm, realm_root = _selected_stop_realm(paths)
            confirmation = {
                "command": "python -m astrid_runtime tasks clear --confirm-stopped",
                "mode": "offline", "executable": sys.executable, "host": socket.gethostname(),
                "user": str(os.getuid()) if hasattr(os, "getuid") else os.environ.get("USERNAME", "unknown"),
            }
            # Same integrity budget as a launched owner's startup admission.
            from .runtime_boundary import _admission_timeout_from_environment
            store = RealmStore(realm_root, admission_timeout=_admission_timeout_from_environment())
            try:
                _await_history_writable(store, verification_timeout)
                for task_id in unique_ids:
                    try:
                        value = store.settle_orphaned_task(task_id, dead_owner=dead_owner, confirmation=confirmation)
                    except NotFoundError:
                        outcomes[task_id] = _error_row(task_id, "unknown", "task id is unknown")
                        continue
                    except Exception as exc:
                        outcomes[task_id] = _error_row(task_id, "failed", str(exc))
                        continue
                    state = str(value["task"]["status"])
                    state = "succeeded" if state == "completed" else state
                    blockers = [row for row in _interruption_report(store.conn, support_root=paths.runtime_support)["blockers"]
                                if row["task_id"] == task_id]
                    row = {"task_id": task_id, "outcome": "settled" if state in TERMINAL_STATES and not blockers else "unresolved",
                           "state": state, "offline": True, "dead_owner": dead_owner}
                    if blockers:
                        row["blockers"] = blockers
                    outcomes[task_id] = row
            finally:
                store.close()
    except Exception as exc:
        for task_id in unique_ids:
            outcomes.setdefault(task_id, _error_row(task_id, "failed", str(exc)))
    return _result(task_ids, outcomes)


def _result(task_ids: list[str], outcomes: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    rows = []
    first_occurrence: dict[str, int] = {}
    for index, task_id in enumerate(task_ids):
        row = dict(outcomes.get(task_id) or _error_row(task_id, "failed", "no outcome was recorded"))
        if task_id in first_occurrence:
            row["repeated"] = True
            row["first_occurrence"] = first_occurrence[task_id]
        else:
            first_occurrence[task_id] = index
            row["repeated"] = False
        rows.append(row)
    return {"ok": all(row["outcome"] in {"settled", "already_settled", "lost"} for row in rows), "outcomes": rows}
