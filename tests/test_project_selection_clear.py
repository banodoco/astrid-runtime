from __future__ import annotations

import json
import subprocess
import threading
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
import yaml

from astrid_runtime_client import ApiError, WorkspaceClient
from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.errors import NotFoundError, RealmAdmissionError, ValidationError
from runtime_protocol.service import RuntimeService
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


@pytest.fixture
def service(tmp_path):
    root = tmp_path / "service-realm"
    RealmStore.initialize(root).close()
    with closing(RuntimeService(root)) as value:
        yield value


def seed_selections(service):
    projects = {
        scope: service.create_project({"slug": scope, "name": scope.title()})["id"]
        for scope in ("user", "workspace")
    }
    for actor in ("alice", "bob"):
        for scope, project in projects.items():
            service.select_project(actor, project, scope=scope)
    return projects


def test_service_clear_is_fenced_and_keeps_other_actor(service, monkeypatch):
    seed_selections(service)
    bob_rows = [row for row in selection_rows(service.store) if row["actor_id"] == "bob"]
    admitted = service._assert_mutation_admitted
    clear = service.store.clear_project_selection
    calls = []

    def assert_mutex_held():
        acquired = []

        def probe():
            locked = service.store._mutex.acquire(blocking=False)
            acquired.append(locked)
            if locked:
                service.store._mutex.release()

        thread = threading.Thread(target=probe)
        thread.start()
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert acquired == [False]

    def checked_admission():
        assert_mutex_held()
        calls.append("admission")
        return admitted()

    def checked_clear(actor):
        assert_mutex_held()
        calls.append("store")
        return clear(actor)

    monkeypatch.setattr(service, "_assert_mutation_admitted", checked_admission)
    monkeypatch.setattr(service.store, "clear_project_selection", checked_clear)
    service.clear_project_selection("alice")

    assert calls == ["admission", "store"]
    assert selection_rows(service.store) == bob_rows
    assert_no_selection(service.store, "alice")
    service.clear_project_selection("alice")
    assert selection_rows(service.store) == bob_rows


def test_service_clear_refuses_unadmitted_realm(service, monkeypatch):
    seed_selections(service)
    before = selection_rows(service.store)
    monkeypatch.setattr(service, "_verified", False)

    with pytest.raises(RealmAdmissionError, match="realm is not admitted for mutations"):
        service.clear_project_selection("alice")

    assert selection_rows(service.store) == before


SELECTION_ROUTE = "/v1/projects/selection"


def request(daemon, token, method, *, route=SELECTION_ROUTE, body=None, key=None):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    raw = None if body is None else json.dumps(body).encode()
    if raw is not None:
        headers["Content-Type"] = "application/json"
    if key is not None:
        headers["Idempotency-Key"] = key
    call = Request(daemon.endpoint + route, method=method, headers=headers, data=raw)
    try:
        with urlopen(call, timeout=5) as response:
            return response.status, json.loads(response.read() or b"null")
    except HTTPError as error:
        return error.code, json.loads(error.read() or b"null")


@pytest.fixture
def selected_daemon(tmp_path):
    root = tmp_path / "http-realm"
    RealmStore.initialize(root).close()
    daemon = RuntimeDaemon(root, support_root=tmp_path / "support").start()
    try:
        tokens = {
            actor: daemon.credentials.provision(actor, ["projects:read", "projects:write"])[0]
            for actor in ("alice", "bob")
        }
        tokens["reader"] = daemon.credentials.provision("reader", ["projects:read"])[0]
        for scope in ("user", "workspace"):
            project = daemon.service.create_project({"slug": scope, "name": scope.title()})
            for actor in ("alice", "bob"):
                status, value = request(
                    daemon, tokens[actor], "PUT", body={"project": project["id"], "scope": scope},
                    key=f"{actor}-{scope}",
                )
                assert status == 200
                assert value["data"]["actor_id"] == actor
                assert value["data"]["scope"] == scope
        yield daemon, tokens
    finally:
        daemon.stop()


def test_http_clear_uses_authenticated_actor_and_repeats_without_selection(selected_daemon):
    daemon, tokens = selected_daemon
    bob_before = request(daemon, tokens["bob"], "GET")
    assert bob_before[0] == 200
    bob_rows = [row for row in selection_rows(daemon.service.store) if row["actor_id"] == "bob"]

    for _ in range(2):
        assert request(daemon, tokens["alice"], "DELETE") == (204, None)
        status, missing = request(daemon, tokens["alice"], "GET")
        assert status == 404
        assert missing["code"] == "not_found"
        assert missing["message"] == "no project is selected"
        assert missing["details"] == {"next_action": "astrid projects select <project>"}
        assert request(daemon, tokens["bob"], "GET") == bob_before
        assert selection_rows(daemon.service.store) == bob_rows


@pytest.mark.parametrize("credential", ["missing", "invalid", "reader"])
def test_http_clear_rejects_missing_invalid_and_read_only_credentials(selected_daemon, credential):
    daemon, tokens = selected_daemon
    before = selection_rows(daemon.service.store)
    token = {"missing": None, "invalid": "invalid-token", "reader": tokens["reader"]}[credential]

    status, refusal = request(daemon, token, "DELETE")

    assert status == 401
    assert refusal["code"] == "unauthorized"
    assert selection_rows(daemon.service.store) == before


@pytest.mark.parametrize("query, body", [
    ("?actor_id=bob", None),
    ("?scope=workspace", None),
    ("", {"actor_id": "bob"}),
    ("", {"scope": "workspace"}),
])
def test_http_clear_rejects_actor_and_scope_overrides(selected_daemon, query, body):
    daemon, tokens = selected_daemon
    before = selection_rows(daemon.service.store)

    status, refusal = request(daemon, tokens["alice"], "DELETE", route=SELECTION_ROUTE + query, body=body)

    assert status == 400
    assert refusal["code"] == "protocol_error"
    assert selection_rows(daemon.service.store) == before


def test_http_clear_obeys_service_admission(selected_daemon, monkeypatch):
    daemon, tokens = selected_daemon
    before = selection_rows(daemon.service.store)
    with monkeypatch.context() as patch:
        patch.setattr(daemon.service, "_verified", False)
        status, refusal = request(daemon, tokens["alice"], "DELETE")

    assert status == 409
    assert refusal["code"] == "realm_admission_failed"
    assert selection_rows(daemon.service.store) == before


def test_generated_python_client_clears_and_propagates_refusals(selected_daemon):
    daemon, tokens = selected_daemon
    client = WorkspaceClient(daemon.endpoint, tokens["alice"])
    bob = WorkspaceClient(daemon.endpoint, tokens["bob"])
    bob_before = bob.current_project()

    for _ in range(2):
        assert client.clear_project_selection() is None
        with pytest.raises(ApiError) as missing:
            client.current_project()
        assert missing.value.status == 404
        assert missing.value.code == "not_found"
        assert bob.current_project() == bob_before
    with pytest.raises(ApiError) as denied:
        WorkspaceClient(daemon.endpoint, tokens["reader"]).clear_project_selection()
    assert denied.value.status == 401


def test_generated_typescript_client_clears_and_propagates_refusals(selected_daemon, tmp_path):
    daemon, tokens = selected_daemon
    root = Path(__file__).parents[1]
    output = tmp_path / "typescript-client"
    subprocess.run([
        "tsc", "--project", str(root / "packages/typescript/tsconfig.json"), "--outDir", str(output),
    ], check=True, capture_output=True, text=True)
    (output / "package.json").write_text('{"type":"module"}\n')
    script = r"""
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
const [source, endpoint, aliceToken, bobToken, readerToken] = process.argv.slice(1);
const { WorkspaceClient } = await import(pathToFileURL(source).href);
const alice = new WorkspaceClient(endpoint, aliceToken);
const bob = new WorkspaceClient(endpoint, bobToken);
const before = await bob.currentProject();
for (let i = 0; i < 2; i++) {
  assert.equal(await alice.clearProjectSelection(), undefined);
  await assert.rejects(() => alice.currentProject(), error => error.status === 404 && error.code === "not_found");
  assert.deepEqual(await bob.currentProject(), before);
}
await assert.rejects(() => new WorkspaceClient(endpoint, readerToken).clearProjectSelection(), error => error.status === 401);
"""
    subprocess.run([
        "node", "--input-type=module", "-e", script, str(output / "generated.js"), daemon.endpoint,
        tokens["alice"], tokens["bob"], tokens["reader"],
    ], check=True, capture_output=True, text=True)


def test_door_selection_round_trip_keeps_actor_and_method_boundaries(tmp_path):
    from tests.door_helpers import PRODUCT_ACTOR, start_door_world

    world = start_door_world(tmp_path)
    try:
        project = world.daemon.service.create_project({"slug": "door", "name": "Door"})
        for scope in ("user", "workspace"):
            world.daemon.service.select_project("bob", project["id"], scope=scope)
            reply = world.call("/api/runtime" + SELECTION_ROUTE, "PUT", body=json.dumps({
                "project": project["id"], "scope": scope,
            }).encode(), headers={"Content-Type": "application/json", "Idempotency-Key": f"door-{scope}"})
            assert reply.status == 200
        bob_rows = [row for row in selection_rows(world.daemon.service.store) if row["actor_id"] == "bob"]
        selected = world.call("/api/runtime" + SELECTION_ROUTE)
        assert selected.status == 200
        assert selected.json()["actor_id"] == PRODUCT_ACTOR
        for method in ("PATCH", "POST"):
            denied = world.call("/api/runtime" + SELECTION_ROUTE, method)
            assert denied.status == 404
            assert denied.json() == {"error": "route_not_allowed"}
        for _ in range(2):
            cleared = world.call("/api/runtime" + SELECTION_ROUTE, "DELETE")
            assert cleared.status == 204 and cleared.body == b""
            missing = world.call("/api/runtime" + SELECTION_ROUTE)
            assert missing.status == 404
            assert missing.json()["code"] == "not_found"
            assert selection_rows(world.daemon.service.store) == bob_rows
    finally:
        world.stop()


def test_clear_contract_has_actor_owned_bodyless_delete_and_existing_get_404():
    root = Path(__file__).parents[1]
    contract = yaml.safe_load((root / "contract/openapi/workspace-v1.yaml").read_text())
    selection = contract["paths"][SELECTION_ROUTE]
    clear = selection["delete"]

    assert contract["security"] == [{"bearerAuth": []}]
    assert clear["operationId"] == "clearProjectSelection"
    assert "requestBody" not in clear and not clear.get("parameters")
    assert "204" in clear["responses"] and "content" not in clear["responses"]["204"]
    assert selection["get"]["responses"]["404"] == {"$ref": "#/components/responses/NotFound"}
