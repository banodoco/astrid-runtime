"""Finding an accepted commit's receipt costs the same however long the history is.

Receipts (``command_idempotency``) are keyed by command, and each one stores a
whole document ahead of its ``txn_id``.  Finding a receipt by ``txn_id`` alone
makes SQLite read all of them.  That used to happen several times for every
accepted commit at start, for every save and for every history entry Undo
loads: starting a workspace with 2,679 receipts read 965 GB.

Now one pass over the table notes where each receipt sits, and any write to the
workspace drops those notes.  The first tests count the statements that walk
the whole table, as SQLite's own query plan reports them.  They never look at
time.  The others check that a note never makes a damaged receipt pass.
"""
from __future__ import annotations

import copy
import sqlite3
from contextlib import closing, contextmanager

import pytest
from test_timeline_commit_authentication import body, provider
from test_timeline_commit_port import PreparedProvider, commit, service  # noqa: F401 (shared fixture)

from runtime_protocol.canonical_schema import CANONICAL_SCHEMA_SQL
from runtime_protocol.errors import RuntimeErrorBase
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


def edit_request(runtime, number):
    request = body(runtime)
    change = request["commands"][0]["args"]["changes"][0]
    if number:
        change["before"] = {"state": "present", "value": {"org.example.timeline": {"note": f"note {number - 1}"}}}
    change["value"] = {"org.example.timeline": {"note": f"note {number}"}}
    request["steps"][0]["patch"] = [copy.deepcopy(change)]
    return request


def edit(runtime, number):
    return commit(runtime, edit_request(runtime, number), key=f"note-{number}")


def history(runtime):
    return runtime.list_timeline_commits(runtime.test_project, "main", limit=50, authorize=lambda: None)["items"]


def verified_head(runtime):
    return runtime.get_timeline_verified_head(runtime.test_project, "main", authorize=lambda: None)["head"]


@pytest.mark.parametrize("edits", [3, 12])
def test_start_walks_the_receipts_twice_at_most(service, monkeypatch, edits):  # noqa: F811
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
    assert len(walks) <= 2, walks  # the integrity check, then opening the timeline


@pytest.mark.parametrize("edits", [3, 12])
def test_a_write_costs_one_walk_however_long_the_history_is(service, monkeypatch, edits):  # noqa: F811
    provider(service)
    for number in range(edits):
        edit(service, number)

    def walks(action):
        with receipt_walks(monkeypatch, service.store.conn) as found:
            action()
        return len(found)

    # Each save leaves its own notes behind for what is read after it.
    assert walks(lambda: edit(service, edits)) <= 1
    assert walks(lambda: (history(service), verified_head(service))) == 0
    assert walks(lambda: edit(service, edits + 1)) <= 1
    for read in (history, verified_head):
        service.store.conn.execute("UPDATE timelines SET name=COALESCE(name, '') || ' renamed'")
        assert walks(lambda: read(service)) <= 1
        assert walks(lambda: read(service)) == 0
    assert len(history(service)) == edits + 3  # the created timeline, then every edit


# One receipt of an accepted edit is damaged. "project.create" was filed before every edit.
DAMAGES = {
    "missing": ("DELETE FROM command_idempotency WHERE txn_id=:damaged", "history receipt missing or ambiguous"),
    "shared with another command": (
        "UPDATE command_idempotency SET txn_id=:damaged WHERE command_kind='project.create'",
        "history receipt missing or ambiguous"),
    "shared with another edit": (
        "UPDATE command_idempotency SET txn_id=:damaged WHERE txn_id=:other", "history receipt missing or ambiguous"),
    "under an unreadable id": (
        "UPDATE command_idempotency SET txn_id=CAST(x'74786e2de1' AS TEXT) WHERE txn_id=:damaged",
        "history receipt missing or ambiguous"),
    "out of sequence": (
        "UPDATE command_idempotency SET first_project_seq=first_project_seq+1 WHERE txn_id=:damaged",
        "history receipt missing or ambiguous"),
    "filed elsewhere": (
        "UPDATE command_idempotency SET aggregate_id='elsewhere' WHERE txn_id=:damaged", "accepted commit record is corrupt"),
    "of another kind": (
        "UPDATE command_idempotency SET command_kind='timeline.elsewhere' WHERE txn_id=:damaged",
        "accepted commit record is corrupt"),
}


def with_project_receipt(runtime):
    provider(runtime)
    runtime.create_project({"slug": "first", "name": "First"}, idempotency_key="first")
    return [edit(runtime, number)["receipt"]["receipt_id"] for number in range(3)]


def apply_damage(connection, damage, damaged, other):
    names = {"damaged": damaged, "other": other} if ":other" in damage else {"damaged": damaged}
    assert connection.execute(damage, names).rowcount == 1


def reported(report, damaged, other):
    """Why the damaged edit is refused. No healthy edit may be named with it."""
    assert not report["ok"] and "revisions" in report["issues"]
    reasons = {error["id"]: error["reason"] for error in report["checks"]["revisions"]["errors"]}
    assert set(reasons) <= {damaged, other}
    return reasons[damaged]


@pytest.mark.parametrize("damage, reason", DAMAGES.values(), ids=DAMAGES)
def test_start_still_refuses_damaged_receipts(service, damage, reason):  # noqa: F811
    other, damaged, _ = with_project_receipt(service)
    root = service.store.root
    service.close()
    with closing(sqlite3.connect(root / "realm.sqlite3", isolation_level=None)) as connection:
        apply_damage(connection, damage, damaged, other)
    assert reported(RealmStore.inspect_realm(root), damaged, other) == reason


@pytest.mark.parametrize("writer", ["own connection", "another connection"])
@pytest.mark.parametrize("action", ["history", "older history", "verified head", "next save"])
def test_an_open_runtime_still_refuses_damaged_receipts(service, action, writer):  # noqa: F811
    """The damage comes after everything was checked and noted, with no restart in between."""
    accepted = with_project_receipt(service)
    columns = "rowid, " + ", ".join(row[1] for row in service.store.conn.execute("PRAGMA table_info(command_idempotency)"))
    values = ", ".join("?" * len(columns.split(", ")))

    def counts():
        return tuple(service.store.conn.execute(
            "SELECT (SELECT COUNT(*) FROM command_idempotency), (SELECT COUNT(*) FROM timeline_commit_history)").fetchone())

    with closing(sqlite3.connect(service.store.db_path, isolation_level=None)) as other_connection:
        connection = service.store.conn if writer == "own connection" else other_connection
        for name, (damage, reason) in DAMAGES.items():
            number = len(accepted)
            request = edit_request(service, number)
            attempt = {"verified head": lambda: verified_head(service),
                       "next save": lambda: accepted.append(commit(service, request, key=f"note-{number}")["receipt"]["receipt_id"]),
                       }.get(action, lambda: history(service))
            assert len(history(service)) == number + 1 and verified_head(service)["publication_id"] == accepted[-1]
            damaged, other = accepted[1 if action == "older history" else -1], accepted[0]
            receipts = [tuple(row) for row in connection.execute(f"SELECT {columns} FROM command_idempotency")]

            apply_damage(connection, damage, damaged, other)
            before = counts()
            with pytest.raises(RuntimeErrorBase):
                attempt()
                pytest.fail(f"{action} accepted a receipt that is {name}")
            assert counts() == before
            assert reported(service.store.doctor(), damaged, other) == reason

            # And with the receipts back as they were, everything is accepted again.
            connection.execute("BEGIN")
            connection.execute("DELETE FROM command_idempotency")
            connection.executemany(f"INSERT INTO command_idempotency({columns}) VALUES ({values})", receipts)
            connection.execute("COMMIT")
            attempt()


def test_an_unreadable_id_on_another_commands_receipt_stops_nobody(service):  # noqa: F811
    """One damaged byte in a receipt that no history uses must not close the workspace."""
    with_project_receipt(service)
    request = edit_request(service, 3)
    with closing(sqlite3.connect(service.store.db_path, isolation_level=None)) as connection:
        assert connection.execute("UPDATE command_idempotency SET txn_id=CAST(x'74786e2de1' AS TEXT) "
                                  "WHERE command_kind='project.create'").rowcount == 1
    assert len(history(service)) == 4 and verified_head(service)
    assert commit(service, request, key="note-3")["data"]["status"] == "accepted"
    assert service.store.doctor()["ok"]
    root = service.store.root
    service.close()
    assert RealmStore.inspect_realm(root)["ok"]


def test_a_save_whose_receipt_is_doubled_before_it_is_read_back_is_refused(service, monkeypatch):  # noqa: F811
    """A save adds a receipt itself, so not even our own commit may keep the notes from before it."""
    with_project_receipt(service)
    commits, _ = service._timeline_commits()
    project_text = commits._project_text_bindings

    def double(document, records, publication_id):
        apply_damage(service.store.conn, DAMAGES["shared with another command"][0], publication_id, None)
        return project_text(document, records, publication_id)

    monkeypatch.setattr(commits, "_project_text_bindings", double)
    with pytest.raises(RuntimeErrorBase):
        edit(service, 3)


@pytest.mark.parametrize("move", ["UPDATE command_idempotency SET rowid=rowid+1000", "VACUUM"])
def test_history_is_still_accepted_after_its_receipts_move(service, move):  # noqa: F811
    """SQLite may renumber this table's rows, so where a receipt was noted can never decide anything."""
    provider(service)
    for number in range(4):
        edit(service, number)
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    expected = history(service)
    chains, noted = dict(commits._history_state["chains"]), dict(commits._history_state["receipts"])
    with closing(sqlite3.connect(service.store.db_path, isolation_level=None)) as other:
        other.execute("DELETE FROM command_idempotency WHERE command_kind='project.create'")
        other.execute(move)
    # Another connection's commit drops everything noted.
    assert history(service) == expected
    # Had the old places survived, every receipt would still be found in full.
    commits.clear_replay_memo()
    commits._history_state["receipts"].update(noted)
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
        noted["failed"] = commits._history_state["receipts"][publication_id]
        raise RuntimeError("stopped after the receipt was written")

    monkeypatch.setattr(commits, "_project_text_bindings", fail)
    with pytest.raises(CommitUnavailable) as refused:
        edit(service, 1)
    assert "stopped after the receipt was written" in str(refused.value.__cause__)
    assert not commits._history_state["receipts"]
    monkeypatch.setattr(commits, "_project_text_bindings", project_text)
    saved = edit(service, 1)["receipt"]["receipt_id"]
    assert history(service)[-1]["publication_id"] == saved
    assert service.store.conn.execute(
        "SELECT rowid FROM command_idempotency WHERE txn_id=?", (saved,)).fetchone()[0] == noted["failed"]
