"""Finding an accepted commit's receipt costs the same however long the history is.

Receipts (``command_idempotency``) are keyed by command, and each one stores a
whole document ahead of its ``txn_id``.  Finding a receipt by ``txn_id`` alone
makes SQLite read all of them.  That used to happen several times for every
accepted commit at start, for every save and for every history entry Undo
loads: starting a workspace with 2,679 receipts read 965 GB.

These tests count the statements that walk the whole receipts table, as
SQLite's own query plan reports them.  They never look at time.
"""
from __future__ import annotations

import copy
import sqlite3
from contextlib import closing, contextmanager

import pytest
from test_timeline_commit_authentication import body, provider
from test_timeline_commit_port import PreparedProvider, commit, service  # noqa: F401 (shared fixture)

from runtime_protocol.canonical_schema import CANONICAL_SCHEMA_SQL
from runtime_protocol.service import RuntimeService
from runtime_protocol.store import RealmStore
from runtime_protocol.timeline_commit_port import CommitUnavailable


@contextmanager
def receipt_walks(monkeypatch, *connections):
    """Collect the statements that read every receipt, on open and new connections."""
    statements, walks = [], []
    connect = sqlite3.connect

    def trace(sql):
        if "command_idempotency" in sql and sql.lstrip().startswith(("SELECT", "UPDATE", "DELETE")):
            statements.append(sql)

    def traced(*args, **kwargs):
        connection = connect(*args, **kwargs)
        connection.set_trace_callback(trace)
        return connection

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "connect", traced)
        for connection in connections:
            connection.set_trace_callback(trace)
        try:
            yield walks
        finally:
            for connection in connections:
                connection.set_trace_callback(None)
    with closing(connect(":memory:")) as planner:
        planner.executescript(CANONICAL_SCHEMA_SQL)
        for sql in statements:
            if any(row[3].startswith("SCAN command_idempotency") for row in planner.execute("EXPLAIN QUERY PLAN " + sql)):
                walks.append(sql)


def edit(runtime, number):
    request = body(runtime)
    change = request["commands"][0]["args"]["changes"][0]
    if number:
        change["before"] = {"state": "present", "value": {"org.example.timeline": {"note": f"note {number - 1}"}}}
    change["value"] = {"org.example.timeline": {"note": f"note {number}"}}
    request["steps"][0]["patch"] = [copy.deepcopy(change)]
    return commit(runtime, request, key=f"note-{number}")


def history(runtime):
    return runtime.list_timeline_commits(runtime.test_project, "main", limit=50, authorize=lambda: None)["items"]


@pytest.mark.parametrize("edits", [3, 12])
def test_start_walks_the_receipts_once(service, monkeypatch, edits):  # noqa: F811
    provider(service)
    accepted = [edit(service, number)["receipt"]["receipt_id"] for number in range(edits)]
    root, project = service.store.root, service.test_project
    service.close()

    with receipt_walks(monkeypatch) as walks:
        with closing(RuntimeService(root)) as reopened:
            reopened.register_timeline_commit_provider(PreparedProvider())
            assert reopened.store.admission_report["ok"]
            head = reopened.get_project_timeline(project, "main")["head_publication_id"]
    assert head == accepted[-1]
    assert len(walks) == 1, walks


@pytest.mark.parametrize("edits", [3, 12])
def test_saving_and_reading_history_never_walk_the_receipts(service, monkeypatch, edits):  # noqa: F811
    provider(service)
    for number in range(edits):
        edit(service, number)
    commits, _ = service._timeline_commits()
    for retained in (True, False):
        if not retained:
            commits.clear_replay_memo()  # as after any other write to the workspace
        with receipt_walks(monkeypatch, service.store.conn) as walks:
            saved = edit(service, edits + int(not retained))
            assert history(service)[-1]["publication_id"] == saved["receipt"]["receipt_id"]
        assert not walks, walks
    commits.clear_replay_memo()
    with receipt_walks(monkeypatch, service.store.conn) as walks:
        service.get_timeline_verified_head(service.test_project, "main", authorize=lambda: None)
        assert len(history(service)) == edits + 3  # the created timeline, then every edit
    assert not walks, walks


@pytest.mark.parametrize("damage, reason", [
    ("DELETE FROM command_idempotency WHERE txn_id=:damaged", "history receipt missing or ambiguous"),
    ("UPDATE command_idempotency SET txn_id=:damaged WHERE command_kind='project.create'",
     "history receipt missing or ambiguous"),
    ("UPDATE command_idempotency SET txn_id=:damaged WHERE txn_id=:other", "history receipt missing or ambiguous"),
    ("UPDATE command_idempotency SET first_project_seq=first_project_seq+1 WHERE txn_id=:damaged",
     "history receipt missing or ambiguous"),
    ("UPDATE command_idempotency SET aggregate_id='elsewhere' WHERE txn_id=:damaged", "accepted commit record is corrupt"),
    ("UPDATE command_idempotency SET command_kind='timeline.elsewhere' WHERE txn_id=:damaged",
     "accepted commit record is corrupt"),
])
def test_start_still_refuses_damaged_receipts(service, damage, reason):  # noqa: F811
    provider(service)
    service.store.conn.execute(
        "INSERT OR IGNORE INTO command_idempotency(command_kind, aggregate_id, idempotency_key, request_hash, result_json, created_at) "
        "VALUES ('project.create', 'projects', 'elsewhere', 'hash', '{}', 'then')")
    other, damaged, _ = (edit(service, number)["receipt"]["receipt_id"] for number in range(3))
    root = service.store.root
    service.close()
    with closing(sqlite3.connect(root / "realm.sqlite3")) as connection:
        assert connection.execute(damage, {"damaged": damaged, "other": other} if ":other" in damage
                                  else {"damaged": damaged}).rowcount >= 1
        connection.commit()
    report = RealmStore.inspect_realm(root)
    assert not report["ok"] and "revisions" in report["issues"]
    reasons = {error["id"]: error["reason"] for error in report["checks"]["revisions"]["errors"]}
    assert reasons[damaged] == reason


@pytest.mark.parametrize("move", ["UPDATE command_idempotency SET rowid=rowid+1000", "VACUUM"])
def test_history_is_still_accepted_after_its_receipts_move(service, move):  # noqa: F811
    """SQLite may renumber this table's rows, so where a receipt was noted can never decide anything."""
    provider(service)
    for number in range(4):
        edit(service, number)
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    expected = history(service)
    chains = dict(commits._history_state["chains"])
    noted = {name: dict(commits._history_state[name]) for name in ("receipts", "receipt_tails")}
    with closing(sqlite3.connect(service.store.db_path, isolation_level=None)) as other:
        other.execute("DELETE FROM command_idempotency WHERE command_kind='project.create'")
        other.execute(move)
    # Another connection's commit drops everything noted.
    assert history(service) == expected
    # Had the old places survived, every receipt would still be found in full.
    commits.clear_replay_memo()
    commits._history_state.update(noted)
    assert history(service) == expected
    assert commits._history_state["chains"] == chains
    assert edit(service, 4)["data"]["status"] == "accepted"
    assert [entry["publication_id"] for entry in history(service)[:-1]] == [entry["publication_id"] for entry in expected]


def test_a_receipt_that_is_not_where_it_was_noted_is_still_found(service):  # noqa: F811
    provider(service)
    accepted = [edit(service, number)["receipt"]["receipt_id"] for number in range(3)]
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    expected, chains = history(service), dict(commits._history_state["chains"])
    for misplaced in (10**6, 1, None):
        commits.clear_replay_memo()
        commits._history_state["receipts"].update(dict.fromkeys(accepted, misplaced))
        assert history(service) == expected
        assert commits._history_state["chains"] == chains


def test_a_failed_save_leaves_no_receipt_behind_for_the_next_one(service, monkeypatch):  # noqa: F811
    """SQLite gives the next receipt the row of the one that was rolled back, so nothing noted about it may stay."""
    provider(service)
    edit(service, 0)
    commits, _ = service._timeline_commits()
    project_text, noted = commits._project_text_bindings, {}

    def fail(document, records, publication_id):
        history(service)  # reads the provisional receipt inside the write that is about to roll back
        noted.update(commits._history_state["receipts"], failed=commits._history_state["receipts"][publication_id])
        raise RuntimeError("stopped after the receipt was written")

    monkeypatch.setattr(commits, "_project_text_bindings", fail)
    with pytest.raises(CommitUnavailable) as refused:
        edit(service, 1)
    assert "stopped after the receipt was written" in str(refused.value.__cause__)
    assert not commits._history_state["receipts"] and not commits._history_state["receipt_tails"]
    monkeypatch.setattr(commits, "_project_text_bindings", project_text)
    with receipt_walks(monkeypatch, service.store.conn) as walks:
        saved = edit(service, 1)["receipt"]["receipt_id"]
        assert history(service)[-1]["publication_id"] == saved
    assert not walks, walks
    assert service.store.conn.execute(
        "SELECT rowid FROM command_idempotency WHERE txn_id=?", (saved,)).fetchone()[0] == noted["failed"]
