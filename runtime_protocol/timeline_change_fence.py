"""Write counters that scope the timeline verifier's change fence.

Timeline verification retains proofs across requests and re-checks, before it
returns, that nothing it depended on was written meanwhile. SQLite's own
counters (``total_changes`` and ``data_version``) cover the whole realm
database, so a lease heartbeat or a task claim made the verifier refuse, retry
and discard its proofs. This module counts this connection's writes per table
with TEMP triggers, so the fence can ignore the runtime's scheduling tables and
still move for every write that timeline verification can observe.

Fail-closed rules:

* Every write to every table is fenced unless the table is listed in
  ``OPERATIONAL_TABLES``, or the write cannot touch a row that verification
  accepts (``_FENCED_WHEN``: a running task's heartbeat, an unsettled attempt).
  A table created later, and any TEMP table (which can shadow a main table on
  the live connection), is fenced by default.
* DDL, including dropping or replacing these triggers, moves the fence through
  both schema versions; the triggers are then re-created before the next sample.
* A connection whose triggers cannot be installed (it is in a transaction, or
  ``query_only``), or a fenced table without triggers (a virtual table), falls
  back to the connection's ``total_changes`` as before.
* Other connections' writes never fire these TEMP triggers; callers keep
  ``PRAGMA data_version`` for them.
* Counters only increase. A rolled-back write still moves them.
"""
from __future__ import annotations

import logging
import re
import sqlite3

_LOGGER = logging.getLogger(__name__)

FUNCTION = "astrid_timeline_fence_touch"
_TRIGGER_PREFIX = "astrid_timeline_fence_"

# Runtime scheduling and lease state that timeline verification never reads.
# Every isolated read records the tables it consulted and widens its fence (and
# keeps none of its row caches) if it ever reads one of these;
# tests/test_timeline_change_fence.py asserts the live verifier does not either.
OPERATIONAL_TABLES = frozenset({
    ("main", "capabilities"),
    ("main", "events"),
    ("main", "execution_bindings"),
    ("main", "executors"),
    ("main", "reservations"),
    ("main", "runtime_lifecycle"),
    ("temp", "session_command_replay"),
})

_SCHEDULING_RECEIPTS = ("('attempt.heartbeat', 'task.claim', 'task.claim_delegated_child', "
                        "'task.progress', 'executor.register')")

# Tables verification does read, but only for rows a heartbeat or claim never
# writes. Selected generated media and producer captures are authoritative
# only for a completed task, its settled attempt and its run's identity
# (timeline_commit_port._output_selection_binding, timeline_commit_producer),
# and every such read refuses otherwise. A write moves the fence when it can
# change one of those rows; deletes always do. A table without an entry here
# moves the fence on every write.
_FENCED_WHEN = {
    ("main", "tasks"): {
        "INSERT": "NEW.status = 'completed'",
        "UPDATE": "OLD.status = 'completed' OR NEW.status = 'completed' "
                  "OR OLD.id IS NOT NEW.id OR OLD.run_id IS NOT NEW.run_id",
    },
    ("main", "attempts"): {
        "INSERT": "NEW.settled != 0",
        "UPDATE": "OLD.settled != 0 OR NEW.settled != 0 OR OLD.id IS NOT NEW.id OR OLD.task_id IS NOT NEW.task_id",
    },
    ("main", "runs"): {
        # A run's identity, project and spec never change; status does.
        "INSERT": "0",
        "UPDATE": "OLD.id IS NOT NEW.id OR OLD.project_id IS NOT NEW.project_id "
                  "OR OLD.capability IS NOT NEW.capability OR OLD.spec_digest IS NOT NEW.spec_digest "
                  "OR OLD.idempotency_key IS NOT NEW.idempotency_key",
    },
    # Verification only relies on ``seq < next_seq``; a same-project increase
    # keeps every such fact true.
    ("main", "project_sequences"): {
        "UPDATE": "NOT (NEW.project_id IS OLD.project_id AND NEW.next_seq > OLD.next_seq)",
    },
    # Lease and progress receipts. Their aggregate is an attempt, task or
    # executor and their result names no timeline, shot or publication, so
    # verification's receipt scans (by timeline stream, publication txn,
    # task.create admission, or a later-receipt sweep scoped to timeline and
    # shot ids) reach the same verdict with or without them. Every other kind,
    # including task.create, fences.
    ("main", "command_idempotency"): {
        "INSERT": "NEW.command_kind NOT IN " + _SCHEDULING_RECEIPTS,
        "UPDATE": "OLD.command_kind NOT IN " + _SCHEDULING_RECEIPTS
                  + " OR NEW.command_kind NOT IN " + _SCHEDULING_RECEIPTS,
    },
}


_COLUMN = re.compile(r"\b(?:NEW|OLD)\.(\w+)")


def _identifier(value):
    return '"' + str(value).replace('"', '""') + '"'


def _literal(value):
    return "'" + str(value).replace("'", "''") + "'"


def operational(name):
    """Whether an authorizer table name (database may be None) is operational."""
    database, table = name
    if database is None:
        return ("main", table) in OPERATIONAL_TABLES or ("temp", table) in OPERATIONAL_TABLES
    return (database, table) in OPERATIONAL_TABLES


class ConnectionFence:
    """Per-table write counts for one live connection, from TEMP triggers."""

    def __init__(self, connection):
        self.connection = connection
        self.counts = {}
        self.schema = None
        self.untracked = frozenset()

    def _touch(self, database, table):
        key = (database, table)
        self.counts[key] = self.counts.get(key, 0) + 1

    def _schema(self):
        connection = self.connection
        return (connection.execute("PRAGMA main.schema_version").fetchone()[0],
                connection.execute("PRAGMA temp.schema_version").fetchone()[0])

    def _install(self):
        connection = self.connection
        if connection.in_transaction or connection.execute("PRAGMA query_only").fetchone()[0]:
            # DDL here could be rolled back with the caller's transaction, and
            # query_only refuses it. Stay on total_changes until it can install.
            return False
        try:
            connection.create_function(FUNCTION, 2, self._touch)
            for (name,) in connection.execute(
                    "SELECT name FROM temp.sqlite_master WHERE type='trigger' AND substr(name, 1, ?)=?",
                    (len(_TRIGGER_PREFIX), _TRIGGER_PREFIX)).fetchall():
                connection.execute(f"DROP TRIGGER temp.{_identifier(name)}")
            untracked = set()
            ordinal = 0
            for database in ("main", "temp"):
                tables = connection.execute(
                    f"SELECT name, sql FROM {database}.sqlite_master "
                    "WHERE type='table' AND substr(name, 1, 7)!='sqlite_' ORDER BY name").fetchall()
                for table, sql in tables:
                    if not isinstance(sql, str) or sql.lstrip().upper().startswith("CREATE VIRTUAL"):
                        untracked.add((database, table))
                        continue
                    touch = f"SELECT {FUNCTION}({_literal(database)}, {_literal(table)});"
                    conditions = _FENCED_WHEN.get((database, table), {})
                    if conditions:
                        # SQLite resolves NEW/OLD columns only when a trigger
                        # fires; an unknown one would fail the write itself.
                        columns = {row[1] for row in connection.execute(
                            f"PRAGMA {_identifier(database)}.table_info({_identifier(table)})")}
                        if not all(set(_COLUMN.findall(condition)) <= columns for condition in conditions.values()):
                            conditions = {}
                    for event in ("INSERT", "UPDATE", "DELETE"):
                        ordinal += 1
                        condition = f" WHEN {conditions[event]}" if event in conditions else ""
                        try:
                            connection.execute(
                                f"CREATE TEMP TRIGGER {_identifier(f'{_TRIGGER_PREFIX}{ordinal}')} "
                                f"AFTER {event} ON {_identifier(database)}.{_identifier(table)}{condition} "
                                f"BEGIN {touch} END")
                        except sqlite3.Error:
                            untracked.add((database, table))
        except sqlite3.Error as exc:
            _LOGGER.warning("timeline change fence unavailable; using total_changes: %s", exc)
            self.schema = None
            return False
        self.untracked = frozenset(untracked)
        self.schema = self._schema()
        return True

    def sample(self, credited=0):
        """``(scoped, writes)`` for this connection's store version.

        ``scoped`` moves for writes timeline verification can observe, and for
        any DDL. ``writes`` moves for every write to a main table by this
        connection; it accounts for WAL/DB growth that this process caused.
        """
        connection = self.connection
        schema = self._schema()
        if schema != self.schema and not self._install():
            total = connection.total_changes - credited
            return ("untracked", schema, total), ("untracked", total)
        schema = self.schema
        counts = self.counts
        scoped = sum(count for key, count in counts.items() if key not in OPERATIONAL_TABLES)
        writes = sum(count for key, count in counts.items() if key[0] == "main")
        if any(key not in OPERATIONAL_TABLES for key in self.untracked):
            # A fenced table without triggers: keep the whole-connection counter.
            return (schema, scoped, connection.total_changes - credited), (writes, connection.total_changes)
        return (schema, scoped, None), writes

    def operational_counts(self):
        return {key: count for key, count in self.counts.items() if key in OPERATIONAL_TABLES}


def connection_fence(store, connection):
    """The fence for ``connection``, kept on its store and replaced with it."""
    cached = getattr(store, "_timeline_change_fence", None)
    if cached is None or cached.connection is not connection:
        cached = ConnectionFence(connection)
        store._timeline_change_fence = cached
    return cached


def rows_only(previous, version):
    """Whether only fenced row writes moved between two store versions.

    Then retained proofs about rows are stale, but content-addressed replay
    proofs and CAS identities are not. Connection, external writers, schema,
    file identity or ownership changes are not row movement.
    """
    if previous is None or version is None:
        return False
    before, after = previous[1], version[1]
    if previous[0] != version[0] or previous[2] != version[2] or previous[4] != version[4]:
        return False
    if (not isinstance(before, tuple) or not isinstance(after, tuple) or before[0] == "untracked"
            or after[0] == "untracked" or before[0] != after[0] or before[2] is not None or after[2] is not None):
        return False
    return all(old is new is None or (old is not None and new is not None and old[:2] == new[:2] and old[-2:] == new[-2:])
               for old, new in zip(previous[3], version[3]))
