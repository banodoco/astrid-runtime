"""A history page re-runs the SQL it consumed a bounded number of times.

Each history entry used to re-execute every query recorded so far in the
request, so a page of N entries cost O(N x rows). Inside one history read
scope the rows come from one SQLite snapshot: only this connection's own
writes, schema changes, a restarted snapshot or a changed row decoder can
change them, and the scope's final check re-runs every query regardless.
"""
from __future__ import annotations

import logging
import sqlite3
from contextlib import closing

import pytest

from runtime_protocol.errors import HeadBusyError
from runtime_protocol.timeline_commit_store import TimelineCommitStore, _HistoryReadInputs
from test_timeline_commit_authentication import provider
from test_timeline_commit_port import commit, service  # noqa: F401  (fixture)
from test_timeline_history_read_cost import _body

_LEDGER = "SELECT * FROM command_idempotency WHERE txn_id=?"


def _grow(service, count, start=0):
    project = service.test_project
    for index in range(start, start + count):
        before = ({"state": "absent"} if index == 0 else
                  {"state": "present", "value": {"org.example.timeline": {"note": f"note {index - 1}"}}})
        body, _ = _body(service, project, "main", f"note {index}", before)
        commit(service, body, key=f"note-{index}")


class _Rechecks:
    """Count re-executed queries and which check (intermediate or final) ran them."""

    def __init__(self, monkeypatch):
        self.reruns = 0
        self.checks = []
        rerun, check = _HistoryReadInputs._rerun, _HistoryReadInputs.check
        outer = self

        def counted_rerun(inputs, *args):
            outer.reruns += 1
            return rerun(inputs, *args)

        def observed_check(inputs, *, final=True):
            before = outer.reruns
            try:
                check(inputs, final=final)
            except BaseException as exc:
                outer.checks.append((final, outer.reruns - before, type(exc)))
                raise
            outer.checks.append((final, outer.reruns - before, None))

        monkeypatch.setattr(_HistoryReadInputs, "_rerun", counted_rerun)
        monkeypatch.setattr(_HistoryReadInputs, "check", observed_check)

    def reset(self):
        self.reruns = 0
        self.checks.clear()


def _cold_page(service, rechecks):
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    rechecks.reset()
    page = service.list_timeline_commits_isolated(service.test_project, "main", limit=200, authorize=lambda: None)
    return page, rechecks.reruns


def test_cold_history_page_reruns_recorded_queries_linearly(service, monkeypatch):
    provider(service)
    rechecks = _Rechecks(monkeypatch)
    _grow(service, 50)
    few_page, few = _cold_page(service, rechecks)
    few_checks = list(rechecks.checks)
    _grow(service, 50, start=50)
    many_page, many = _cold_page(service, rechecks)
    many_checks = list(rechecks.checks)

    assert [entry["intent"] for entry in few_page["items"]].count("recorded") == 50
    assert [entry["intent"] for entry in many_page["items"]].count("recorded") == 100
    # Every entry still runs its intermediate checks...
    assert sum(not final for final, _, _ in many_checks) >= 2 * 100
    # ...but with no write in the snapshot they re-run nothing; the scope's
    # final check re-runs every recorded query once.
    assert all(reruns == 0 for final, reruns, _ in few_checks + many_checks if not final)
    assert sum(reruns for final, reruns, _ in many_checks if final) == many > 0
    # Twice the history, about twice the re-executed queries (quadratic was ~4x).
    assert many <= 2.2 * few, (few, many)


def _write_between_entries(monkeypatch, write):
    """After the first entry's rows are recorded, change one of them (once)."""
    original = TimelineCommitStore._verify_accepted_record
    seen, changed = [], []

    def verify(store, row, edge, **kwargs):
        seen.append(edge["publication_id"])
        inputs = store._history_inputs
        recorded = [key for key in inputs.rows if key[0] == _LEDGER and key[1][0] != edge["publication_id"]]
        if not changed and len(set(seen)) > 1 and recorded:
            target = recorded[0][1][0]
            write(store, target)
            changed.append(target)
        return original(store, row, edge, **kwargs)

    monkeypatch.setattr(TimelineCommitStore, "_verify_accepted_record", verify)
    return changed


def _live_write(service, commits):
    def write(store, publication):
        assert store is commits and store.store.conn.in_transaction
        # A plain row write on the reading connection itself.
        changed = store.store.conn.execute(
            "UPDATE command_idempotency SET created_at=created_at || ' changed' WHERE txn_id=?", (publication,))
        assert changed.rowcount == 1
    return write


def _snapshot_restart(service, commits):
    def write(store, publication):
        # The isolated reader's snapshot connection is read-only and its store
        # version is pinned, so only the row rechecks can see this: a callback
        # ends the snapshot, another connection commits, and it begins again.
        # in_transaction alone cannot tell the two snapshots apart.
        assert store is not commits
        connection = store.store.conn
        connection.rollback()
        with closing(sqlite3.connect(service.store.db_path, isolation_level=None)) as writer:
            writer.execute("UPDATE command_idempotency SET created_at=created_at || ' changed' WHERE txn_id=?",
                           (publication,))
        connection.execute("BEGIN")
        assert connection.in_transaction
    return write


def _live_read(service, commits):
    with service.store._mutex, commits.history_read_scope():
        commits._read_history(service.test_project, "main", cursor=None, limit=200)


def _isolated_read(service, commits):
    service.list_timeline_commits_isolated(service.test_project, "main", limit=200, authorize=lambda: None)


@pytest.mark.parametrize("read, write, site", [
    # The live verifier's scoped change fence sees its own connection's write
    # at the next nested evaluation, before any row recheck: unchanged.
    (_live_read, _live_write, "version-check"),
    (_isolated_read, _snapshot_restart, "row-recheck"),
], ids=["live-same-connection-write", "snapshot-restarted"])
def test_write_between_entries_is_still_refused(service, monkeypatch, caplog, read, write, site):
    provider(service)
    _grow(service, 4)
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    rechecks = _Rechecks(monkeypatch)
    changed = _write_between_entries(monkeypatch, write(service, commits))
    caplog.set_level(logging.WARNING, logger="runtime_protocol.timeline_commit_store")
    with pytest.raises(HeadBusyError, match="accepted commit inputs changed during verification"):
        read(service, commits)
    assert len(changed) == 1
    refusals = [message for message in caplog.messages if "changed during verification at" in message]
    assert refusals and f"at {site}:" in refusals[0], refusals
    if site == "row-recheck":
        assert "command_idempotency WHERE txn_id=" in refusals[0]
        # Refused by an intermediate (final=False) check, not left to the final one.
        refused = [(final, error) for final, _, error in rechecks.checks if error is not None]
        assert refused[0] == (False, HeadBusyError)
    assert not any(commits._history_state.values())


def _plain_inputs(tmp_path, name="rows"):
    connection = sqlite3.connect(tmp_path / f"{name}.sqlite3", isolation_level=None)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("CREATE TABLE facts(id INTEGER PRIMARY KEY, value TEXT)")
    connection.executemany("INSERT INTO facts VALUES (?, ?)", [(1, "one"), (2, "two")])
    connection.execute("BEGIN")
    inputs = _HistoryReadInputs(connection, read_object=None, final_check=True)
    for ident in (1, 2):
        inputs.execute("SELECT value FROM facts WHERE id=?", (ident,)).fetchone()
    return connection, inputs


def _reruns_of(monkeypatch, inputs, *, final=False):
    counted = []
    rerun = _HistoryReadInputs._rerun
    monkeypatch.setattr(_HistoryReadInputs, "_rerun", lambda self, *args: counted.append(args) or rerun(self, *args))
    try:
        inputs.check(final=final)
    finally:
        monkeypatch.setattr(_HistoryReadInputs, "_rerun", rerun)
    return len(counted)


@pytest.mark.parametrize("change, refusal", [
    ("UPDATE facts SET value='uno' WHERE id=1", HeadBusyError),
    # Schema changes alone, without a counted row change.
    ("CREATE TEMP VIEW facts AS SELECT 1 AS id, 'shadow' AS value", HeadBusyError),
    ("ALTER TABLE facts RENAME COLUMN value TO renamed", sqlite3.OperationalError),
])
def test_intermediate_check_reruns_and_refuses_after_same_connection_change(tmp_path, monkeypatch, change, refusal):
    connection, inputs = _plain_inputs(tmp_path)
    with closing(connection):
        assert _reruns_of(monkeypatch, inputs) == 0
        connection.execute(change)
        with pytest.raises(refusal):
            inputs.check(final=False)


def test_intermediate_check_reruns_after_restarted_snapshot_or_decoder_change(tmp_path, monkeypatch):
    connection, inputs = _plain_inputs(tmp_path, "restart")
    with closing(connection):
        assert _reruns_of(monkeypatch, inputs) == 0
        # A restarted snapshot with no other commit sees the same rows, but a
        # commit by another connection in between must be rechecked.
        connection.rollback()
        with closing(sqlite3.connect(tmp_path / "restart.sqlite3", isolation_level=None)) as writer:
            writer.execute("UPDATE facts SET value='dos' WHERE id=2")
        connection.execute("BEGIN")
        with pytest.raises(HeadBusyError):
            inputs.check(final=False)

    connection, inputs = _plain_inputs(tmp_path, "decoder")
    with closing(connection):
        connection.text_factory = bytes
        with pytest.raises(HeadBusyError):
            inputs.check(final=False)

    connection, inputs = _plain_inputs(tmp_path, "final")
    with closing(connection):
        # The final check always re-runs every recorded query, and outside a
        # transaction, or for inputs without a final check, nothing is skipped.
        assert _reruns_of(monkeypatch, inputs, final=True) == 2
        assert _reruns_of(monkeypatch, inputs) == 0
        connection.rollback()
        assert _reruns_of(monkeypatch, inputs) == 2
    connection = sqlite3.connect(tmp_path / "final.sqlite3", isolation_level=None)
    with closing(connection):
        connection.execute("BEGIN")
        unscoped = _HistoryReadInputs(connection, read_object=None)
        unscoped.execute("SELECT value FROM facts WHERE id=?", (1,)).fetchone()
        assert _reruns_of(monkeypatch, unscoped) == 1
