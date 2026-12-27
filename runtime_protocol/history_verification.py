"""Owner-local, non-durable continuation of an incomplete startup history scan.

The normal detached doctor still decides integrity. This coordinator only
permits a tightly classified read-only owner and publishes write admission
after comparing the exact verified detached image with the live authority.
"""
from __future__ import annotations

import copy
import logging
import math
import os
import sqlite3
import stat
import threading
import time
from contextlib import contextmanager

from . import cancellation
from .errors import RealmAdmissionError
from .history_guards import HISTORY_GUARD_RECOVERY, HistoryGuardManifestError, history_guard_manifest

_LOG = logging.getLogger(__name__)
_PENDING = "verification in progress, retry in a moment"
_MAX_VERIFICATION_ATTEMPTS = 3
# Suggested client poll interval while verification is pending when no
# progress-based estimate is available yet, and its clamps when one is.
_PENDING_RETRY_SECONDS = 5.0
_PENDING_RETRY_MIN_SECONDS = 1.0
_PENDING_RETRY_MAX_SECONDS = 30.0


def may_defer_history(report, root):
    """Never treat a generic timeout, failed check or legacy activation as safe."""
    if not (report.get("state") == "not_checked"
            and report.get("verification_incomplete") is True
            and report.get("history_deferral_eligible") is True
            and report.get("issues") == []
            and report.get("ok") is False):
        return False
    checks = report.get("checks", {})
    if not all(checks.get(key, {}).get("ok") is True for key in (
        "sqlite_integrity", "foreign_keys", "schema", "realm_identity",
        "reachable_cas", "event_chain", "relational", "catalog", "activation",
        "history_guards",
    )):
        return False
    guard = checks["history_guards"]
    if (guard.get("version"), guard.get("state")) not in ((0, "absent"), (1, "installed")):
        return False
    revisions = checks.get("revisions", {})
    if not (revisions.get("reason") == "timeout" and revisions.get("ok") is None
            and revisions.get("errors") == []):
        return False
    from .v33_lifecycle import MARKER, activation

    marker = root / MARKER
    if marker.is_symlink():
        return False
    state = activation(root)
    return state is None or state[1].get("state") == "ready"


def history_boundary(connection):
    """Logical authority of the exact SQLite image inspected, not a watermark."""
    return (
        tuple(tuple(row) for row in connection.execute(
            "SELECT id FROM realm ORDER BY id")),
        tuple(tuple(row) for row in connection.execute(
            "SELECT project_id, timeline_id, publication_id, revision_id "
            "FROM parent_composition_heads ORDER BY project_id, timeline_id")),
        tuple(tuple(row) for row in connection.execute(
            "SELECT project_id, next_seq FROM project_sequences ORDER BY project_id")),
        history_guard_manifest(connection),
    )


def _file_identity(path):
    """Stable file identity, not SQLite's mutable checkpoint metadata."""
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(metadata.st_mode):
        raise OSError("SQLite authority component is not a regular file")
    return (metadata.st_dev, metadata.st_ino)


class DeferredHistoryVerification:
    def __init__(self, store):
        self.store = store
        self._stop = threading.Event()
        self._thread = None
        self._owner_identity = self._storage_identity()
        self._wal_identity = None
        self._status = {"state": "pending", "message": _PENDING,
                        "history_rows_checked": 0, "history_rows_total": None,
                        "phase": "waiting_for_boot"}
        # (monotonic time, rows checked, rows total) samples bracketing the
        # current history attempt, used only to estimate a client wait.
        # They never gate admission and are not persisted: a restart
        # re-verifies from scratch (see _run), so no progress is trusted
        # across a restart.
        self._progress_baseline = None
        self._progress_last = None

    def _estimated_wait(self, status):
        """Estimated seconds to finish the history scan, or None.

        Derived from the rate between the first and latest progress
        samples of the current attempt, so it stays stable while a
        caller polls. Returns 0.0 once the scan is complete.
        """
        if status.get("state") == "complete":
            return 0.0
        if status.get("state") != "pending":
            return None
        checked = status.get("history_rows_checked")
        total = status.get("history_rows_total")
        if checked is None or total is None:
            return None
        if checked >= total:
            return 0.0
        baseline, last = self._progress_baseline, self._progress_last
        if baseline is None or last is None:
            return None
        done = last[1] - baseline[1]
        elapsed = last[0] - baseline[0]
        if done <= 0 or elapsed <= 0 or last[2] != total:
            return None
        return elapsed / done * (total - last[1])

    def _retry_after(self, status, estimated):
        if status.get("state") == "complete":
            return 0.0
        if status.get("state") != "pending":
            return None
        if estimated is None:
            return _PENDING_RETRY_SECONDS
        return min(max(estimated, _PENDING_RETRY_MIN_SECONDS), _PENDING_RETRY_MAX_SECONDS)

    @staticmethod
    def _pending_message(status):
        message = _PENDING
        checked = status.get("history_rows_checked")
        total = status.get("history_rows_total")
        if checked is not None and total is not None:
            message += f" ({checked}/{total} history rows checked)"
        estimated = status.get("estimated_wait_seconds")
        if estimated is not None:
            message += f"; estimated wait {max(1, math.ceil(estimated))} seconds"
        return message

    @property
    def status(self):
        # Publish immutable replacement dictionaries, never mutable scan state.
        result = dict(self._status)
        estimated = self._estimated_wait(result)
        result["estimated_wait_seconds"] = estimated
        result["retry_after_seconds"] = self._retry_after(result, estimated)
        return result

    def assert_writable(self):
        state = self._status["state"]
        if state == "complete":
            return
        if state == "pending":
            status = self.status
            raise RealmAdmissionError(self._pending_message(status), details={
                "verification": status,
                "history_rows_checked": status["history_rows_checked"],
                "history_rows_total": status["history_rows_total"],
                "estimated_wait_seconds": status["estimated_wait_seconds"],
                "retry_after_seconds": status["retry_after_seconds"],
            })
        report = self.store.admission_report
        checks = ", ".join(report.get("issues", [])) or "history_verification"
        raise RealmAdmissionError(
            f"realm failed {checks} check: {report.get('recovery_action', '')}",
            details=report,
        )

    def doctor(self):
        result = copy.deepcopy(self.store.admission_report)
        result["verification"] = self.status
        if self._status["state"] == "pending":
            message = self._pending_message(result["verification"])
            result["message"] = message
            result["next_action"] = result["recovery_action"] = message
        return result

    @contextmanager
    def boot_writes(self):
        """Permit only the internal startup transaction, never history/receipts."""
        store = self.store
        with store._mutex:
            if self._thread is not None or self._status["state"] != "pending":
                raise RealmAdmissionError("deferred verification boot scope is closed")
            if getattr(store, "_history_boot_writes", False):
                raise RealmAdmissionError("nested verification boot scope")
            connection = store.conn

            def authorize(action, table, column, database, source):
                if action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE):
                    if database == "main" and (
                        table in {"command_idempotency", "project_sequences",
                                  "shot_revisions", "internal_timeline_revisions"}
                        or table.startswith(("timeline_", "parent_composition_", "composition_revision_"))
                    ):
                        return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            connection.execute("PRAGMA query_only=OFF")
            connection.set_authorizer(authorize)
            store._history_boot_writes = True
            try:
                yield
            finally:
                store._history_boot_writes = False
                connection.set_authorizer(None)
                connection.execute("PRAGMA query_only=ON")

    def start(self):
        with self.store._mutex:
            if self._thread is not None or self._stop.is_set():
                return
            wal = _file_identity(self.store.db_path.with_name(self.store.db_path.name + "-wal"))
            self._wal_identity = wal
            self._thread = threading.Thread(target=self._run, daemon=True,
                                            name="astrid-history-verification")
            self._thread.start()

    def stop(self):
        self._stop.set()
        # The scan owns only a detached connection. If cancellation is inside a
        # long Python validation, it must never publish after close begins.
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)

    def _storage_identity(self):
        store = self.store
        root = store.root.lstat()
        database = _file_identity(store.db_path)
        lock = _file_identity(store.lock_path)
        if (not stat.S_ISDIR(root.st_mode) or database is None or lock is None
                or store._lock_file is None or store.conn is None):
            raise OSError("realm owner/storage authority unavailable")
        held = os.fstat(store._lock_file.fileno())
        if lock != (held.st_dev, held.st_ino):
            raise OSError("realm owner lock identity changed")
        return (root.st_dev, root.st_ino), database, lock, id(store.conn)

    def _authority(self):
        store = self.store
        storage = self._storage_identity()
        if storage != self._owner_identity:
            # Reopening a different inode under the old owner is not a retry.
            raise OSError("realm owner or database identity changed; restart required")
        connection = store.conn
        wal = _file_identity(store.db_path.with_name(store.db_path.name + "-wal"))
        if wal != self._wal_identity:
            raise OSError("realm WAL identity changed; restart required")
        # SQLite may checkpoint or touch the DB/WAL while serving reads.
        # File size/timestamps are not commit authority. Keep pinned inode
        # custody, and detect actual changes via this same live connection's
        # data_version, total_changes and the logical history boundary. The
        # final BEGIN IMMEDIATE recheck uses exactly this same authority.
        return (
            storage,
            storage[1],
            wal,
            connection.execute("PRAGMA data_version").fetchone()[0],
            connection.total_changes, history_boundary(connection),
        )

    def _progress(self, checked, total):
        cancellation.check()
        sample = (time.monotonic(), checked, total)
        if checked == 0 or self._progress_baseline is None or self._progress_baseline[2] != total:
            self._progress_baseline = sample
        self._progress_last = sample
        self._status = {**self._status, "phase": "history",
                        "history_rows_checked": checked, "history_rows_total": total}

    def _failure(self, reason, recovery):
        return {"ok": False, "state": "unhealthy", "status": "failed",
                "issues": ["history_verification"],
                "checks": {"history_verification": {"ok": False, "reason": reason}},
                "recovery_action": recovery, "next_action": recovery}

    def _publish_failure(self, report):
        with self.store._mutex:
            if self._stop.is_set() or self.store.conn is None:
                return
            self.store.conn.execute("PRAGMA query_only=ON")
            self.store.admission_report = report
            self._status = {**self._status, "state": "failed", "phase": "failed",
                            "message": ("realm failed " + (", ".join(report.get("issues", [])) or "history_verification")
                                        + " check. " + report.get("recovery_action", ""))}

    def _run(self):
        store = self.store
        budget = max(3600.0, store.admission_timeout * 2)
        try:
            with cancellation.startup_scope(self._stop):
                # Bound both deadline retries and stale-image retries. A
                # persistent storage failure or churn never leaves the owner
                # indefinitely in the pending state.
                for attempt in range(1, _MAX_VERIFICATION_ATTEMPTS + 1):
                    cancellation.check()
                    self._status = {**self._status, "phase": "snapshot", "attempt": attempt,
                                    "history_rows_checked": 0, "history_rows_total": None}
                    self._progress_baseline = None
                    self._progress_last = None
                    with store._mutex:
                        cancellation.check()
                        before = self._authority()
                    # No primary mutex while copying and checking the isolated
                    # query-only image, including all history and CAS checks.
                    report = store.inspect_realm(
                        store.root, deep=True, timeout_seconds=budget,
                        allow_active_marker=False, _history_progress=self._progress,
                    )
                    observed = report.pop("_snapshot_history_authority", None)
                    source = report.pop("_snapshot_history_source", None)
                    with store._mutex:
                        cancellation.check()
                        if self._authority() != before:
                            continue  # Re-scan, never certify a moved store.
                        if report.get("state") == "not_checked":
                            budget = min(budget * 2, 86400.0)
                            continue
                        if not report.get("ok"):
                            self._publish_failure(report)
                            return
                        if source != before[1:3]:
                            self._publish_failure(self._failure(
                                "verified_snapshot_source_identity_mismatch",
                                "Restart Runtime; the verified copy was not from the pinned DB/WAL identity.",
                            ))
                            return
                        if observed != before[-1] or observed[-1]["version"] != 1:
                            self._publish_failure(self._failure(
                                "verified_snapshot_authority_mismatch",
                                "Restart Runtime and rerun doctor against the current realm.",
                            ))
                            return
                        # Exclude even a concurrent SQLite writer while
                        # rechecking the authority and opening the write gate.
                        # The normal lifetime owner fence stays held throughout.
                        connection = store.conn
                        connection.execute("PRAGMA query_only=OFF")
                        try:
                            connection.execute("BEGIN IMMEDIATE")
                            try:
                                if self._authority() != before:
                                    continue
                                cancellation.check()
                                store.admission_report = report
                                store._write_admission_state(clean=False)
                                cancellation.check()
                                # Publish while the writer fence is still held,
                                # not in the gap after releasing it. Public
                                # service writes also take the primary mutex.
                                self._status = {**self._status, "state": "complete",
                                                "phase": "complete", "message": "verification complete"}
                            finally:
                                connection.rollback()
                        except BaseException:
                            # A failed fence release is not admission success.
                            self._status = {**self._status, "state": "pending",
                                            "phase": "snapshot", "message": _PENDING}
                            raise
                        finally:
                            if self._status["state"] != "complete":
                                connection.execute("PRAGMA query_only=ON")
                        if self._status["state"] == "complete":
                            return
                cancellation.check()
                report = self._failure(
                    "verification_retry_limit_exhausted",
                    "Verification did not complete after three attempts. "
                    "Resolve storage or concurrent changes, rerun doctor with --timeout S, and restart Runtime.",
                )
                report["checks"]["history_verification"]["attempts"] = _MAX_VERIFICATION_ATTEMPTS
                self._publish_failure(report)
        except cancellation.StartupCancelled:
            return
        except HistoryGuardManifestError as exc:
            self._publish_failure({
                "ok": False, "state": "unhealthy", "status": "failed",
                "issues": ["history_guards"],
                "checks": {"history_guards": {"ok": False, "reason": str(exc)}},
                "recovery_action": HISTORY_GUARD_RECOVERY, "next_action": HISTORY_GUARD_RECOVERY,
            })
        except Exception as exc:
            _LOG.exception("Deferred startup history verification failed")
            self._publish_failure(self._failure(
                type(exc).__name__ + ": " + str(exc),
                "Restart Runtime and rerun doctor; verification did not complete.",
            ))
