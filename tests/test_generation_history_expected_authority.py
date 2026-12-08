"""Authenticated receiving-authority witnesses for generation-history GETs."""
from __future__ import annotations

import json
from urllib.parse import urlencode

import pytest

from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.store import RealmStore
from tests.test_app_state import verified_authority
from tests.test_project_document_actor_ownership import request


def provision(daemon, actor):
    return daemon.credentials.provision(actor, [
        "handshake", "projects:read", "projects:write", "tasks:read",
    ])[0]


def route_with(route, **query):
    return route + "?" + urlencode(query)


def bound(route, authority, **query):
    return route_with(route, **query, expected_authority=json.dumps(authority))


def seed(daemon):
    service = daemon.service
    project = service.create_project({"slug": "history", "name": "History"})
    project_id = project["id"]
    task = service.create_task({"capability_id": "render.basic", "project": project_id,
                                "spec": {"params": {"prompt": "retained history"}}})
    # Historical rows are read fixtures, not a bypass of the public
    # settlement-only generation and variant publication boundary.
    stamp = "2026-10-01T00:00:00Z"
    with service.store._transaction():
        for generation in ("gen-a", "gen-b"):
            service.store.conn.execute(
                "INSERT INTO generations(id, project_id, metadata_json, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (generation, project_id, json.dumps({"gen": {"kind": "video"}}), stamp, stamp),
            )
        for variant in ("variant-a", "variant-b"):
            service.store.conn.execute(
                "INSERT INTO generation_variants(id, generation_id, object_id, variant_type, "
                "metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (variant, "gen-a", None, "original", "{}", stamp),
            )
    return {
        "getProject": (f"/v1/projects/{project_id}", {}, "project_id", project_id),
        "listGenerations": (f"/v1/projects/{project_id}/generations",
                            {"kind": "video", "limit": 1}, "generation_id", "gen-a"),
        "listVariants": ("/v1/generations/gen-a/variants", {"limit": 1}, "variant_id", "variant-a"),
        "getTask": (f"/v1/tasks/{task['task']['id']}", {}, "task_id", task["task"]["id"]),
    }


@pytest.mark.parametrize("operation", ["getProject", "listGenerations", "listVariants", "getTask"])
def test_history_receiver_refuses_retarget_before_disclosure(tmp_path, operation):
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
        routes_a, routes_b = seed(a), seed(b)

        for daemon, token, authority, routes in (
            (a, bob, bob_authority, routes_a), (b, other_alice, other_authority, routes_b)
        ):
            route, query, field, expected = routes[operation]
            ordinary = request(daemon, token, "GET", route_with(route, **query))
            assert ordinary[0] == 200
            payload = ordinary[1]
            is_page = operation.startswith("list")
            assert (payload["items"][0] if is_page else payload)[field] == expected
            assert request(daemon, token, "GET", bound(route, authority, **query)) == ordinary

            # Actually change the receiving bearer or daemon; also isolate
            # each field, so no single authority component can be ignored.
            for stale in (original, *({**authority, name: "wrong-" + name} for name in authority)):
                status, error = request(daemon, token, "GET", bound(route, stale, **query))
                assert status == 409 and error["code"] == "conflict"
                assert error["details"] == {"reason": "generation_history_authority_mismatch"}
                assert not ({"data", "items", "next_cursor", field, "spec", "metadata"} & error.keys())

            # A missing selector must be refused before lookup as well.
            missing = route.replace(expected, "missing") if not is_page else (
                "/v1/projects/missing/generations" if operation == "listGenerations"
                else "/v1/generations/missing/variants"
            )
            assert request(daemon, token, "GET", bound(missing, original, **query))[0] == 409

            if is_page:
                assert payload["next_cursor"]
                continuation = {**query, "cursor": payload["next_cursor"]}
                following = request(daemon, token, "GET", route_with(route, **continuation))
                assert following[0] == 200
                assert following[1]["next_cursor"] is None
                assert len(following[1]["items"]) == 1
                assert following[1]["items"][0][field] != expected
                assert request(daemon, token, "GET", bound(route, authority, **continuation)) == following
                assert request(daemon, token, "GET", bound(route, original, **continuation))[0] == 409

            # Presence is not omission: malformed, empty and duplicate
            # conditions fail closed, without changing ordinary semantics.
            for malformed in (None, [], {}, {**authority, "actor_id": ""}):
                status, _ = request(daemon, token, "GET", bound(route, malformed, **query))
                assert status == (400 if malformed is None or malformed == [] else 422)
            assert request(daemon, token, "GET", route_with(route, **query, expected_authority=""))[0] == 400
            duplicate = bound(route, authority, **query) + "&" + urlencode(
                {"expected_authority": json.dumps(authority)})
            assert request(daemon, token, "GET", duplicate)[0] == 400
