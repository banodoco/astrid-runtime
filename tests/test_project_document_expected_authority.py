"""Real authenticated receiver retarget witnesses for private documents."""
from __future__ import annotations

import json
from urllib.parse import urlencode

import pytest

from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.store import RealmStore
from tests.test_app_state import provision, verified_authority
from tests.test_project_document_actor_ownership import PRIVATE_KINDS, request, state, without_request_id


def read_route(route, authority, **query):
    return route + "?" + urlencode({**query, "expected_authority": json.dumps(authority)})


def assert_refused(daemon, token, method, route, body=None, key=None):
    before = state(daemon)
    status, payload = request(daemon, token, method, route, body, key)
    assert status == 409 and payload["code"] == "conflict"
    assert payload["details"] == {"reason": "project_document_authority_mismatch"}
    assert "data" not in payload and "items" not in payload and "receipt" not in payload
    assert state(daemon) == before


@pytest.mark.parametrize("kind", PRIVATE_KINDS)
def test_private_document_receiver_fences_retarget_before_read_write_and_replay(tmp_path, kind):
    for name in ("first", "second"):
        RealmStore.initialize(tmp_path / name).close()
    with RuntimeDaemon(tmp_path / "first", support_root=tmp_path / "support-a") as a, \
            RuntimeDaemon(tmp_path / "second", support_root=tmp_path / "support-b") as b:
        alice, bob, other_alice = provision(a, "alice"), provision(a, "bob"), provision(b, "alice")
        original = verified_authority(a, alice, "alice")
        bob_authority = verified_authority(a, bob, "bob")
        other_authority = verified_authority(b, other_alice, "alice")
        assert original["realm_id"] != other_authority["realm_id"]
        assert original["runtime_instance_id"] != other_authority["runtime_instance_id"]
        project_a = a.service.create_project({"slug": "demo", "name": "Demo"})
        project_b = b.service.create_project({"slug": "demo", "name": "Demo"})
        route_a = f"/v1/projects/{project_a['id']}/documents"
        route_b = f"/v1/projects/{project_b['id']}/documents"

        # Both receiving actors have a real private record and a replayable
        # create/update receipt: without the fence, these requests succeed.
        for daemon, token, authority, route in (
            (a, bob, bob_authority, route_a), (b, other_alice, other_authority, route_b)
        ):
            item = route + "/draft"
            create = {"document_id": "draft", "kind": kind, "content": {"value": "original"}}
            patch = {"expected_version": 1, "content": {"value": "updated"}}
            bound_create = {**create, "expected_authority": authority}
            bound_patch = {**patch, "expected_authority": authority}
            status, created = request(daemon, token, "POST", route, bound_create, "create")
            assert status == 201 and created["data"]["version"] == 1
            status, updated = request(daemon, token, "PATCH", item, bound_patch, "update")
            assert status == 200 and updated["data"]["version"] == 2
            assert request(daemon, token, "GET", read_route(item, authority)) == (200, updated["data"])
            status, listed = request(daemon, token, "GET", read_route(route, authority, kind=kind))
            assert status == 200 and listed["items"] == [updated["data"]]
            assert request(daemon, token, "POST", route, bound_create, "create") == (201, created)
            assert request(daemon, token, "PATCH", item, bound_patch, "update") == (200, updated)

            # Actually change the bearer or the receiving Runtime after the
            # original authority was verified; not a mocked service result.
            for stale in (original, *({**authority, field: "wrong-" + field} for field in authority)):
                assert_refused(daemon, token, "GET", read_route(route, stale, kind=kind))
                assert_refused(daemon, token, "GET", read_route(route, stale))
                assert_refused(daemon, token, "GET", read_route(item, stale))
                assert_refused(daemon, token, "GET", read_route(route + "/absent", stale))
                assert_refused(daemon, token, "POST", route,
                               {**create, "document_id": "new-draft", "expected_authority": stale}, "new-create")
                assert_refused(daemon, token, "PATCH", item,
                               {"expected_version": 2, "content": {"value": "changed"},
                                "expected_authority": stale}, "new-update")
                assert_refused(daemon, token, "POST", route, {**create, "expected_authority": stale}, "create")
                assert_refused(daemon, token, "PATCH", item, {**patch, "expected_authority": stale}, "update")

            # Matching conditions still admit new mutations using the very
            # keys whose stale attempts were refused.
            assert request(daemon, token, "POST", route,
                           {**bound_create, "document_id": "new-draft"}, "new-create")[0] == 201
            assert request(daemon, token, "PATCH", item,
                           {**bound_patch, "expected_version": 2}, "new-update")[1]["data"]["version"] == 3


def test_document_expected_authority_rejects_malformed_conditions(tmp_path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / "support") as daemon:
        token = provision(daemon, "alice")
        authority = verified_authority(daemon, token, "alice")
        project = daemon.service.create_project({"slug": "demo", "name": "Demo"})
        route = f"/v1/projects/{project['id']}/documents"
        body = {"document_id": "draft", "kind": PRIVATE_KINDS[0], "content": {}}
        before = state(daemon)
        for malformed in (None, {}, {**authority, "actor_id": ""}, {**authority, "extra": "no"}):
            assert request(daemon, token, "POST", route, {**body, "expected_authority": malformed}, "bad")[0] == 422
            status, _ = request(daemon, token, "GET", read_route(route, malformed))
            assert status == (400 if malformed is None else 422)
        encoded = urlencode({"expected_authority": json.dumps(authority)})
        assert request(daemon, token, "GET", route + "?" + encoded + "&" + encoded)[0] == 400
        assert request(daemon, token, "POST", route + "?" + encoded, body, "bad")[0] == 400
        assert state(daemon) == before


READ_SCOPES = ["handshake", "projects:read", "projects:write", "tasks:read", "tasks:write"]
# Route template -> the service projection that a bound read must reproduce.
BOUND_READS = {
    "listProjects": ("/v1/projects", lambda service, ids, **query: service.list_projects(**query)),
    "listTimelines": ("/v1/projects/{project}/timelines",
                      lambda service, ids, **query: service.list_timelines(ids["project"], **query)),
    "listProjectTasks": ("/v1/projects/{project}/tasks",
                        lambda service, ids, **query: service.list_project_tasks(ids["project"], **query)),
    "listEvents": ("/v1/events", lambda service, ids, **query: service.events_page(None, **query)),
    "listRunEvents": ("/v1/runs/{run}/events",
                      lambda service, ids, **query: service.events_page(ids["run"], **query)),
    "taskEvents": ("/v1/tasks/{task}/events",
                   lambda service, ids, **query: service.events_page(ids["run"], **query)),
}


def seed_bound_reads(daemon):
    """Two rows in each enumerated home and two lifecycle events on the bound run."""
    service = daemon.service
    project = service.create_project({"slug": "bound", "name": "Bound"})
    service.create_project({"slug": "second", "name": "Second"})
    for name in ("main", "cutaway"):
        service.create_timeline(project["id"], name, name=name, idempotency_key="timeline-" + name)
    tasks = [service.create_task({"capability_id": "render.basic", "project": project["id"],
                                  "spec": {"params": {"prompt": prompt}}}) for prompt in ("first", "second")]
    task_id, run_id = tasks[0]["task"]["id"], tasks[0]["run"]["id"]
    with service.store._transaction():
        service.store._append_event(run_id, task_id, "task.progress", {"phase": "render"})
    return {"project": project["id"], "task": task_id, "run": run_id}


def read_state(daemon):
    with daemon.service.store._mutex:
        return {table: [tuple(row) for row in daemon.service.store.conn.execute(
            "SELECT * FROM " + table + " ORDER BY 1")]
                for table in ("projects", "timelines", "tasks", "runs", "events")}


@pytest.mark.parametrize("operation", sorted(BOUND_READS))
def test_enumeration_and_event_reads_bind_the_frozen_authority(tmp_path, operation):
    for name in ("first", "second"):
        RealmStore.initialize(tmp_path / name).close()
    with RuntimeDaemon(tmp_path / "first", support_root=tmp_path / "support-a") as a, \
            RuntimeDaemon(tmp_path / "second", support_root=tmp_path / "support-b") as b:
        alice, bob, other_alice = (daemon.credentials.provision(actor, READ_SCOPES)[0]
                                   for daemon, actor in ((a, "alice"), (a, "bob"), (b, "alice")))
        original = verified_authority(a, alice, "alice")
        bob_authority = verified_authority(a, bob, "bob")
        other_authority = verified_authority(b, other_alice, "alice")
        assert original["realm_id"] != other_authority["realm_id"]
        assert original["runtime_instance_id"] != other_authority["runtime_instance_id"]
        template, projection = BOUND_READS[operation]

        for daemon, token, authority in ((a, bob, bob_authority), (b, other_alice, other_authority)):
            ids = seed_bound_reads(daemon)
            route = template.format(**ids)
            before = read_state(daemon)

            # An omitted condition is refused before lookup. The enumeration
            # or event read never falls back to an ordinary authenticated read.
            for query in ("", "?limit=1"):
                status, error = request(daemon, token, "GET", route + query)
                assert status == 400 and error["code"] == "protocol_error"
                assert not ({"data", "items", "next_cursor"} & error.keys())

            # The bearer or the receiving Runtime really differs from the
            # verified authority, as a whole and one field at a time. A
            # missing selector is refused the same way, before its lookup.
            for stale in (original, *({**authority, field: "wrong-" + field} for field in authority)):
                status, error = request(daemon, token, "GET", read_route(route, stale, limit="1"))
                assert status == 409 and error["code"] == "conflict"
                assert error["details"] == {"reason": "generation_history_authority_mismatch"}
                assert not ({"data", "items", "next_cursor"} & error.keys())
                selector = next((ids[field] for field in ("project", "run", "task") if ids[field] in route), None)
                if selector is not None:
                    missing = request(daemon, token, "GET", read_route(route.replace(selector, "missing"), stale))
                    assert missing[0] == 409

            # Presence is not omission: malformed, empty and duplicate
            # conditions fail closed without disclosing anything.
            for malformed in (None, [], {}, {**authority, "actor_id": ""}):
                status, _ = request(daemon, token, "GET", read_route(route, malformed, limit="1"))
                assert status == (400 if malformed is None or malformed == [] else 422)
            assert request(daemon, token, "GET", route + "?expected_authority=")[0] == 400
            duplicate = read_route(route, authority) + "&" + urlencode({"expected_authority": json.dumps(authority)})
            assert request(daemon, token, "GET", duplicate)[0] == 400

            # The matching frozen authority reads exactly what the service
            # projects, page by page, with each cursor continuation bound too.
            items, cursor = [], None
            for _ in range(8):
                query = {"limit": "1", **({"cursor": cursor} if cursor else {})}
                page = without_request_id(request(daemon, token, "GET", read_route(route, authority, **query)))
                assert page == (200, projection(daemon.service, ids, **query))
                items.extend(page[1]["items"])
                cursor = page[1]["next_cursor"]
                if cursor is None:
                    break
            assert cursor is None and len(items) >= 2
            assert items == projection(daemon.service, ids)["items"]
            assert read_state(daemon) == before
