"""Real authenticated receiver retarget witnesses for private documents."""
from __future__ import annotations

import json
from urllib.parse import urlencode

import pytest

from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.store import RealmStore
from tests.test_app_state import provision, verified_authority
from tests.test_project_document_actor_ownership import PRIVATE_KINDS, request, state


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
