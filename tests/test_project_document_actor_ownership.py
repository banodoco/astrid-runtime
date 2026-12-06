"""Authenticated private project document authority and fresh-layout proofs."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

import pytest

from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.errors import RealmAdmissionError, ValidationError
from runtime_protocol.history_guards import history_guard_manifest
from runtime_protocol.service import RuntimeService
from runtime_protocol.store import RealmStore
from runtime_protocol.v33_manifest import canonical_manifest


PRIVATE_KINDS = ("ui.hidden-shots", "media.stroke-draft", "editor.effect-drafts", "join.pending-clips")
SCOPES = ["projects:read", "projects:write"]
WIRE_FIELDS = {"document_id", "project_id", "kind", "content", "version", "created_at", "updated_at"}
FRESH_FINGERPRINT = "44b8048f8eb4e71707aa64bafc4f01d28636737bfa672369b1f35dfb69081a7d"


def request(daemon, token, method, route, body=None, key=None):
    headers = {"Authorization": f"Bearer {token}"}
    if key is not None:
        headers["Idempotency-Key"] = key
    raw = None
    if body is not None:
        raw = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = Request(daemon.endpoint + route, data=raw, method=method, headers=headers)
    try:
        with urlopen(req, timeout=20) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        return error.code, json.load(error)


def without_request_id(result):
    status, payload = result
    return status, {k: v for k, v in payload.items() if k != "request_id"}


def state(daemon):
    with daemon.service.store._mutex:
        return tuple(
            [tuple(row) for row in daemon.service.store.conn.execute(sql)]
            for sql in (
                "SELECT * FROM project_documents ORDER BY id",
                "SELECT * FROM project_document_owners ORDER BY document_id",
                "SELECT * FROM command_idempotency ORDER BY command_kind, aggregate_id, idempotency_key",
            )
        )


@pytest.mark.parametrize("kind", PRIVATE_KINDS)
def test_authenticated_actor_private_document_routes(tmp_path, kind):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / "support") as daemon:
        project = daemon.service.create_project({"slug": "demo", "name": "Demo"})
        other = daemon.service.create_project({"slug": "other", "name": "Other"})
        route = f"/v1/projects/{project['id']}/documents"
        alice, _ = daemon.credentials.provision("alice", SCOPES)
        bob, _ = daemon.credentials.provision("bob", SCOPES)
        reader, _ = daemon.credentials.provision("reader", ["projects:read"])
        writer, _ = daemon.credentials.provision("writer", ["projects:write"])
        body = {"document_id": "alice-draft", "kind": kind, "content": {"draft": "alice"}}
        status, created = request(daemon, alice, "POST", route, body, "create")
        assert status == 201 and set(created["data"]) == WIRE_FIELDS
        assert created["data"]["version"] == 1 and created["receipt"]["project_id"] == project["id"]
        assert request(daemon, alice, "POST", route, body, "create") == (201, created)
        assert request(daemon, alice, "POST", route, body, "create-again")[1]["data"] == created["data"]
        assert request(daemon, alice, "POST", route, {**body, "content": "different"}, "collision")[0] == 409
        bob_body = {**body, "document_id": "bob-draft", "content": {"draft": "bob"}}
        assert request(daemon, bob, "POST", route, bob_body, "create")[0] == 201
        shared = {"document_id": "shared", "kind": "example.notes", "content": {"note": "shared"}}
        assert request(daemon, alice, "POST", route, shared, "shared")[0] == 201
        for token, own_id in ((alice, "alice-draft"), (bob, "bob-draft")):
            assert {d["document_id"] for d in request(daemon, token, "GET", route)[1]["items"]} == {own_id, "shared"}
            assert [d["document_id"] for d in request(daemon, token, "GET", route + "?kind=" + quote(kind))[1]["items"]] == [own_id]
        status, first = request(daemon, alice, "GET", route + "?limit=1")
        assert status == 200 and first["next_cursor"]
        status, second = request(daemon, alice, "GET", route + "?limit=1&cursor=" + quote(first["next_cursor"]))
        assert status == 200 and second["next_cursor"] is None
        assert {d["document_id"] for d in first["items"] + second["items"]} == {"alice-draft", "shared"}
        assert request(daemon, bob, "GET", route + "?cursor=" + quote(first["next_cursor"]))[0] == 400
        assert request(daemon, reader, "GET", route + "?kind=" + quote(kind))[1]["items"] == []
        assert request(daemon, alice, "GET", route + "/alice-draft") == (200, created["data"])
        patch = {"expected_version": 1, "content": {"draft": "updated"}}
        status, updated = request(daemon, alice, "PATCH", route + "/alice-draft", patch, "update")
        assert status == 200 and updated["data"]["version"] == 2
        assert request(daemon, alice, "PATCH", route + "/alice-draft", patch, "update") == (200, updated)
        assert request(daemon, alice, "PATCH", route + "/alice-draft", patch, "stale")[0] == 409
        before = state(daemon)
        missing = without_request_id(request(daemon, bob, "GET", route + "/missing"))
        assert missing == (404, {"code": "not_found", "message": "document not found"})
        assert without_request_id(request(daemon, bob, "GET", route + "/alice-draft")) == missing
        for key in ("update", "foreign-write"):
            assert without_request_id(request(daemon, bob, "PATCH", route + "/alice-draft", patch, key)) == missing
        assert without_request_id(request(daemon, bob, "POST", route, body, "create")) == missing
        assert without_request_id(request(daemon, bob, "POST", route, {**body, "kind": "example.notes"}, "foreign-create")) == missing
        other_route = f"/v1/projects/{other['id']}/documents"
        assert without_request_id(request(daemon, alice, "GET", other_route + "/alice-draft")) == missing
        assert without_request_id(request(daemon, alice, "PATCH", other_route + "/alice-draft", patch, "update")) == missing
        assert without_request_id(request(daemon, alice, "POST", other_route, body, "create")) == missing
        for field in ("actor_id", "actor", "owner", "realm_id", "owner_actor_id", "owner_realm_id"):
            assert request(daemon, bob, "GET", route + "?" + field + "=alice")[0] == 400
            assert request(daemon, bob, "GET", route + "/alice-draft?" + field + "=alice")[0] == 400
            assert request(daemon, bob, "POST", route, {**bob_body, field: "alice"}, "spoof")[0] == 400
            assert request(daemon, bob, "PATCH", route + "/alice-draft", {**patch, field: "alice"}, "spoof")[0] == 400
        assert request(daemon, reader, "POST", route, body, "reader-write")[0] == 401
        assert request(daemon, reader, "PATCH", route + "/shared", patch, "reader-write")[0] == 401
        assert request(daemon, writer, "GET", route)[0] == 401
        assert request(daemon, alice, "PATCH", route + "/alice-draft",
                       {"expected_version": 2, "kind": "example.notes"}, "publish-draft")[0] == 422
        assert request(daemon, bob, "PATCH", route + "/shared",
                       {"expected_version": 1, "kind": kind}, "seize-shared")[0] == 422
        assert state(daemon) == before
        # Shared documents retain project-wide read and write authority.
        assert request(daemon, bob, "GET", route + "/shared")[1]["content"] == shared["content"]
        assert request(daemon, bob, "PATCH", route + "/shared", patch, "edit-shared")[0] == 200
        assert request(daemon, alice, "GET", route + "/shared")[1]["version"] == 2
        with daemon.service.store._mutex:
            owners = [tuple(row) for row in daemon.service.store.conn.execute(
                "SELECT document_id, project_id, realm_id, actor_id FROM project_document_owners ORDER BY document_id"
            )]
        assert owners == [
            ("alice-draft", project["id"], project["realm_id"], "alice"),
            ("bob-draft", project["id"], project["realm_id"], "bob"),
        ]


def test_private_owner_and_replay_survive_sqlite_backup_restore(tmp_path):
    root, backup, restored = (tmp_path / name for name in ("realm", "backup", "restored"))
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / "support") as daemon:
        project = daemon.service.create_project({"slug": "demo", "name": "Demo"})
        route = f"/v1/projects/{project['id']}/documents"
        alice, _ = daemon.credentials.provision("alice", SCOPES)
        bob, _ = daemon.credentials.provision("bob", SCOPES)
        body = {"document_id": "draft", "kind": "editor.effect-drafts", "content": {"draft": "original"}}
        assert request(daemon, alice, "POST", route, body, "create")[0] == 201
        patch = {"expected_version": 1, "content": {"draft": "updated"}}
        status, updated = request(daemon, alice, "PATCH", route + "/draft", patch, "update")
        assert status == 200
        assert request(daemon, bob, "GET", route + "/draft")[0] == 404
        before = state(daemon)
        daemon.service.backup(backup)
        daemon.service.restore(backup, restored)
    with RuntimeDaemon(restored, support_root=tmp_path / "restored-support") as daemon:
        # Owner is the actor in the retained realm, not the old token/session.
        alice, _ = daemon.credentials.provision("alice", SCOPES)
        bob, _ = daemon.credentials.provision("bob", SCOPES)
        assert request(daemon, alice, "GET", route + "/draft") == (200, updated["data"])
        assert request(daemon, alice, "PATCH", route + "/draft", patch, "update") == (200, updated)
        assert request(daemon, bob, "GET", route)[1]["items"] == []
        assert request(daemon, bob, "GET", route + "/draft")[0] == 404
        assert request(daemon, bob, "PATCH", route + "/draft", patch, "update")[0] == 404
        assert state(daemon) == before


@pytest.mark.parametrize("mutation", [
    "DROP TABLE project_document_owners",
    "CREATE INDEX unexpected_owner_index ON project_document_owners(actor_id)",
])
def test_fresh_layout_admits_and_superseded_or_unknown_shape_refuses(tmp_path, mutation):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    with closing(RuntimeService(root)) as service:
        assert canonical_manifest(service.store.conn)["fingerprint"] == FRESH_FINGERPRINT
        assert history_guard_manifest(service.store.conn)["version"] == 1
        assert service.store.admission_report["ok"]
    with closing(sqlite3.connect(root / "realm.sqlite3")) as connection:
        connection.execute(mutation)
        connection.commit()
        with pytest.raises(ValidationError, match="unsupported canonical v33 manifest"):
            canonical_manifest(connection)
    with pytest.raises(RealmAdmissionError):
        RuntimeService(root)
    with closing(sqlite3.connect(root / "realm.sqlite3")) as connection:
        with pytest.raises(ValidationError, match="unsupported canonical v33 manifest"):
            canonical_manifest(connection)
