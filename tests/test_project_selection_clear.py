from __future__ import annotations

from contextlib import closing

import pytest

from runtime_protocol.errors import NotFoundError, RealmAdmissionError, ValidationError
from runtime_protocol.store import RealmStore


@pytest.fixture
def store(tmp_path):
    value = RealmStore.initialize(tmp_path / "realm")
    yield value
    value.close()


@pytest.fixture
def projects(store):
    return {
        scope: store.create_project(scope, scope.title())["id"]
        for scope in ("user", "workspace")
    }


def selection_rows(store):
    return [
        dict(row)
        for row in store.conn.execute(
            "SELECT actor_id, scope, project_id, updated_at FROM project_selections "
            "ORDER BY actor_id, scope"
        )
    ]


def assert_no_selection(store, actor):
    with pytest.raises(NotFoundError, match="^no project is selected$") as error:
        store.current_project(actor)
    assert error.value.status == 404
    assert error.value.details == {"next_action": "astrid projects select <project>"}


@pytest.mark.parametrize("scopes", [(), ("user",), ("workspace",), ("user", "workspace")])
def test_store_clear_removes_every_selected_scope_and_is_repeatable(store, projects, scopes):
    for scope in scopes:
        store.select_project("alice", projects[scope], scope)
    if scopes:
        expected_scope = "workspace" if "workspace" in scopes else "user"
        assert store.current_project("alice")["project"]["id"] == projects[expected_scope]

    store.clear_project_selection("alice")
    assert selection_rows(store) == []
    assert_no_selection(store, "alice")

    store.clear_project_selection("alice")
    assert selection_rows(store) == []
    assert_no_selection(store, "alice")


def test_store_clear_preserves_other_actors_projects_and_selection_receipts(store, projects):
    for actor in ("alice", "bob"):
        for scope in projects:
            store.select_project(actor, projects[scope], scope, idempotency_key=f"{actor}-{scope}")
    bob_rows = [row for row in selection_rows(store) if row["actor_id"] == "bob"]
    bob_selection = store.current_project("bob")
    projects_before = store.list_projects()
    receipts_before = [tuple(row) for row in store.conn.execute("SELECT * FROM command_idempotency ORDER BY rowid")]

    store.clear_project_selection("alice")
    store.clear_project_selection("alice")

    assert selection_rows(store) == bob_rows
    assert store.current_project("bob") == bob_selection
    assert store.list_projects() == projects_before
    assert [tuple(row) for row in store.conn.execute("SELECT * FROM command_idempotency ORDER BY rowid")] == receipts_before
    assert_no_selection(store, "alice")


@pytest.mark.parametrize("actor", ["", None])
def test_store_clear_requires_an_actor_without_mutating_selections(store, projects, actor):
    store.select_project("alice", projects["user"], "user")
    before = selection_rows(store)

    with pytest.raises(ValidationError, match="^actor_id is required$"):
        store.clear_project_selection(actor)

    assert selection_rows(store) == before


def test_store_clear_is_durable_across_reopen(tmp_path):
    root = tmp_path / "realm"
    with closing(RealmStore.initialize(root)) as store:
        project = store.create_project("demo", "Demo")
        for actor in ("alice", "bob"):
            for scope in ("user", "workspace"):
                store.select_project(actor, project["id"], scope)
        bob_rows = [row for row in selection_rows(store) if row["actor_id"] == "bob"]
        store.clear_project_selection("alice")

    with closing(RealmStore(root)) as reopened:
        assert selection_rows(reopened) == bob_rows
        assert_no_selection(reopened, "alice")
        assert reopened.current_project("bob")["project"]["id"] == project["id"]


def test_store_clear_rolls_back_with_its_enclosing_transaction(store, projects):
    for scope in projects:
        store.select_project("alice", projects[scope], scope)
    before = selection_rows(store)

    with pytest.raises(RuntimeError, match="^abort outer transaction$"):
        with store._mutex, store._transaction():
            store.clear_project_selection("alice")
            assert selection_rows(store) == []
            raise RuntimeError("abort outer transaction")

    assert selection_rows(store) == before


def test_store_clear_preserves_history_write_admission(store, projects, monkeypatch):
    for scope in projects:
        store.select_project("alice", projects[scope], scope)
    before = selection_rows(store)

    def refuse_write():
        raise RealmAdmissionError("history write not admitted")

    monkeypatch.setattr(store, "assert_history_write_admitted", refuse_write)
    with pytest.raises(RealmAdmissionError, match="^history write not admitted$"):
        store.clear_project_selection("alice")

    assert selection_rows(store) == before
