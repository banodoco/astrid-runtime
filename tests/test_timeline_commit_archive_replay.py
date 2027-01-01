"""Archived exact commit replay keeps authorization and rejects new writes."""
from __future__ import annotations

import copy
import hashlib
import io
import json
from types import SimpleNamespace
from typing import Any

import pytest
import test_timeline_commit_authentication as auth_tests
import test_timeline_commit_port as port_tests

from runtime_protocol.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    RuntimeErrorBase,
)
from runtime_protocol.server import RuntimeHandler
from runtime_protocol.timeline_commit_port import route_path

service = port_tests.service


def _archive(service):
    with service.store._transaction():
        service.store.conn.execute(
            "UPDATE timelines SET archived_at=? WHERE id=? AND project_id=?",
            ("2026-10-23T00:00:00Z", "main", service.test_project),
        )


def _snapshot(service):
    return list(service.store.conn.iterdump())


def _render_state(service):
    return (
        _snapshot(service),
        {
            str(path.relative_to(service.store.root)): path.read_bytes()
            for directory in (service.store.cas_root, service.store.staging_root)
            for path in directory.rglob("*")
            if path.is_file()
        },
    )


def _commit(service, body, *, key, publisher="editor", authorize=lambda: None):
    return service.commit_timeline(
        service.test_project,
        "main",
        body,
        idempotency_key=key,
        publisher=publisher,
        invocation_path=route_path(service.test_project, "main"),
        authorize=authorize,
    )


def _render_request(service, accepted, *, key):
    digest = "sha256:" + hashlib.sha256(b"rendering.render").hexdigest()
    service.register_capability({"capability_id": "rendering.render", "definition_digest": digest})
    service.register_executor({"executor_id": "render-worker", "capabilities": ["rendering.render"]})
    parent = accepted["data"]["canonical_document"]["parent_revision"]
    return {
        "project": service.test_project,
        "capability_id": "rendering.render",
        "capability_digest": digest,
        "input_object_ids": [],
        "idempotency_key": key,
        "spec": {
            "family": "render",
            "params": {
                "timeline_ref": "main",
                "selector": "rendering.remotion",
                "canonical_revision": {
                    "project_id": service.test_project,
                    "timeline_id": "main",
                    "revision_id": accepted["data"]["accepted_revision_id"],
                    "publication_id": accepted["receipt"]["receipt_id"],
                    "content_digest": parent["content_digest"],
                },
            },
        },
    }


def test_exact_complete_replay_after_archive_is_immutable_and_provider_free(service):
    auth_tests.provider(service)
    submitted = auth_tests.body(service)
    first = _commit(service, submitted, key="archive-replay")
    assert first["receipt"]["result"] == first["data"]
    provider_calls = service.test_provider.calls

    _archive(service)
    before = _snapshot(service)
    callbacks = []

    replay = _commit(
        service,
        submitted,
        key="archive-replay",
        authorize=lambda: callbacks.append("authorized"),
    )

    assert replay == first
    assert replay["data"] == first["data"]
    assert replay["receipt"] == first["receipt"]
    assert callbacks and len(callbacks) >= 2
    assert service.test_provider.calls == provider_calls
    assert _snapshot(service) == before

    service._timeline_commit_provider = None
    replay_without_provider = _commit(
        service,
        submitted,
        key="archive-replay",
        authorize=lambda: callbacks.append("authorized-without-provider"),
    )
    assert replay_without_provider == first
    assert service.test_provider.calls == provider_calls
    assert _snapshot(service) == before


def test_archived_new_key_fails_before_provider_and_writes(service):
    submitted = port_tests.request(service)
    first = _commit(service, submitted, key="archive-existing")
    assert first["data"]["status"] == "accepted"
    _archive(service)
    before = _snapshot(service)
    provider_calls = service.test_provider.calls

    with pytest.raises(NotFoundError):
        _commit(service, submitted, key="archive-new")

    assert service.test_provider.calls == provider_calls
    assert _snapshot(service) == before


@pytest.mark.parametrize("change", ["body", "publisher"])
def test_archived_changed_identity_cannot_replay_or_write(service, change):
    submitted = port_tests.request(service)
    _commit(service, submitted, key="archive-identity")
    _archive(service)
    before = _snapshot(service)
    service._timeline_commit_provider = None

    changed = json.loads(json.dumps(submitted))
    publisher = "editor"
    if change == "body":
        changed["commands"][0]["args"]["on"] = 99
    else:
        publisher = "different-authorized-actor"

    with pytest.raises(RuntimeErrorBase) as error:
        _commit(service, changed, key="archive-identity", publisher=publisher)

    assert error.value.details is not None
    assert error.value.details["reason"] == "idempotency_mismatch"
    assert _snapshot(service) == before


def test_archived_historical_render_replay_returns_original_admission(service):
    accepted = _commit(service, port_tests.request(service), key="archive-render-commit")
    request = _render_request(service, accepted, key="archive-render")
    first = service.create_task(request)

    _archive(service)
    before = _render_state(service)
    replay = service.create_task(copy.deepcopy(request))

    assert replay == first
    assert _render_state(service) == before


@pytest.mark.parametrize("field", ["publication_id", "content_digest"])
def test_archived_historical_render_forgery_refuses_without_writes(service, field):
    accepted = _commit(service, port_tests.request(service), key="archive-forgery-commit")
    request = _render_request(service, accepted, key="archive-forgery")
    service.create_task(request)
    _archive(service)
    forged = copy.deepcopy(request)
    forged["spec"]["params"]["canonical_revision"][field] = (
        "unpublished" if field == "publication_id" else "sha256:" + "0" * 64
    )
    before = _render_state(service)

    with pytest.raises(ConflictError):
        service.create_task(forged)

    assert _render_state(service) == before


class AuthHandler(RuntimeHandler):
    actor: str
    allowed_scopes: set[str]
    identity_calls: list[str]

    def _identity(self, scope):
        self.identity_calls.append(scope)
        if scope not in self.allowed_scopes:
            raise ForbiddenError("scope is not granted")
        return {"actor": self.actor, "scopes": sorted(self.allowed_scopes)}

    def _send(self, status, payload=None, **kwargs):
        self.reply = status, payload


def _http_handler(service, body, *, actor="editor", scopes=("projects:write",)):
    handler: Any = object.__new__(AuthHandler)
    handler.server = SimpleNamespace(runtime=service)
    handler.command = "POST"
    handler.path = f"/v1/projects/{service.test_project}/timelines/main/commit"
    raw = json.dumps(body, separators=(",", ":")).encode()
    handler.rfile = io.BytesIO(raw)
    handler.headers = {"Content-Length": str(len(raw)), "Idempotency-Key": "http-archive-replay"}
    handler.actor = actor
    handler.allowed_scopes = set(scopes)
    handler.identity_calls = []
    return handler


def test_http_bearer_scope_and_actor_binding_survive_archived_replay(service):
    submitted = port_tests.request(service)
    first_handler = _http_handler(service, submitted)
    first_handler._route()
    assert first_handler.reply[0] == 200
    first = first_handler.reply[1]

    _archive(service)
    before = _snapshot(service)
    service._timeline_commit_provider = None
    replay_handler = _http_handler(service, submitted)
    replay_handler._route()

    assert replay_handler.reply == (200, first)
    assert replay_handler.identity_calls
    assert set(replay_handler.identity_calls) == {"projects:write"}
    assert _snapshot(service) == before

    changed_actor = _http_handler(service, submitted, actor="other-actor")
    with pytest.raises(RuntimeErrorBase) as error:
        changed_actor._route()
    assert error.value.details is not None
    assert error.value.details["reason"] == "idempotency_mismatch"
    assert _snapshot(service) == before

    missing_scope = _http_handler(service, submitted, scopes=("projects:read",))
    with pytest.raises(ForbiddenError):
        missing_scope._route()
    assert _snapshot(service) == before


def test_archived_timeline_history_still_verifies_at_startup(service):
    """Archiving a timeline must not turn its accepted commits into "corrupt"
    records: startup admission verifies every timeline's history, archived or not."""
    from runtime_protocol.timeline_commit_store import TimelineCommitStore

    auth_tests.provider(service)
    _commit(service, auth_tests.body(service), key="archive-history-1")
    change = {"op": "set", "ref": "parent", "path": ["meta"],
              "before": {"state": "present", "value": {"org.example.timeline": {"note": "opening"}}},
              "value": {"org.example.timeline": {"note": "revised"}}}
    second = auth_tests.request(
        service, commands=[{"schema_version": 1, "op": "doc.patch", "version": "1", "select": None,
                            "args": {"changes": [change]}}],
        label="Revise note", merge="fields", reads=[],
        steps=[{"id": "note", "label": "Revised note", "intent": "Annotate", "tags": [],
                "command_ordinals": [0], "patch": [change]}])
    _commit(service, second, key="archive-history-2")
    assert TimelineCommitStore(service.store, validate_prepared=None).integrity_errors() == []

    _archive(service)

    assert TimelineCommitStore(service.store, validate_prepared=None).integrity_errors() == []


def test_archive_then_recover_keeps_history_verified_and_accepts_a_new_commit(service):
    """The real archive and recover commands (not a raw UPDATE) leave catalog
    events after the last commit; history must verify while archived, and the
    recovered timeline must accept its next commit."""
    from runtime_protocol.timeline_commit_store import TimelineCommitStore

    def revise(note, prior):
        change = {"op": "set", "ref": "parent", "path": ["meta"],
                  "before": {"state": "present", "value": {"org.example.timeline": {"note": prior}}},
                  "value": {"org.example.timeline": {"note": note}}}
        return auth_tests.request(
            service, commands=[{"schema_version": 1, "op": "doc.patch", "version": "1", "select": None,
                                "args": {"changes": [change]}}],
            label="Revise note", merge="fields", reads=[],
            steps=[{"id": "note", "label": note, "intent": "Annotate", "tags": [],
                    "command_ordinals": [0], "patch": [change]}])

    def version():
        return service.store.conn.execute("SELECT version FROM timelines WHERE id='main'").fetchone()[0]

    auth_tests.provider(service)
    _commit(service, auth_tests.body(service), key="recover-history-1")
    _commit(service, revise("revised", "opening"), key="recover-history-2")
    commits = TimelineCommitStore(service.store, validate_prepared=None)

    service.archive_timeline("main", {"expected_version": version()}, idempotency_key="archive-main")
    assert commits.integrity_errors() == []
    service.recover_timeline("main", {"expected_version": version()}, idempotency_key="recover-main")
    assert commits.integrity_errors() == []

    third = _commit(service, revise("third", "revised"), key="recover-history-3")
    assert third["data"]["status"] == "accepted"
    assert commits.integrity_errors() == []


# --- Ref-only scenes: readers, renderer and archive accept them before any writer emits one ---

from test_canonical_render_admission import (  # noqa: E402
    _accept_publication,
    _assert_rejected,
    _publication,
    _publish,
    _request as _scene_request,
    _snapshot as _scene_snapshot,
    _stored_state,
    canonical_scene,  # noqa: F401  (fixture)
)

from runtime_protocol import timeline_commit_store as commit_store  # noqa: E402
from runtime_protocol.timeline_commit import CommitRejected  # noqa: E402


def _ref_only(fixture):
    for key in ("packageBody", "html"):
        del fixture["envelope"][key]


def _archive_scene(fixture):
    with fixture["service"].store._transaction():
        fixture["service"].store.conn.execute(
            "UPDATE timelines SET archived_at=? WHERE id=? AND project_id=?",
            ("2026-10-23T00:00:00Z", "main", fixture["project"]),
        )


def test_ref_only_scene_renders_with_the_same_frozen_objects_as_legacy_inline(canonical_scene):
    f = canonical_scene
    _publish(f)
    inline = f["service"].create_task(_scene_request(f, key="inline"))["task"]["spec"]
    inline_snapshot = _scene_snapshot(f["service"], inline)
    # The legacy inline envelope is carried byte for byte through the render snapshot.
    assert inline_snapshot["config"]["clips"][0]["app"]["liveScene"] == f["envelope"]

    _ref_only(f)
    _publish(f, revision="parent-ref")
    ref = f["service"].create_task(_scene_request(f, head="parent-ref", key="ref"))["task"]["spec"]
    ref_snapshot = _scene_snapshot(f["service"], ref)
    scene = ref_snapshot["config"]["clips"][0]["app"]["liveScene"]
    assert set(scene) == {"revision", "source"}
    authority, legacy = ref["spec"]["inputs"]["timeline_authority"], inline["spec"]["inputs"]["timeline_authority"]
    assert authority["scene_objects"] == legacy["scene_objects"]
    assert authority["input_object_ids"] == legacy["input_object_ids"]
    assert set(ref["input_object_ids"][:-1]) == set(inline["input_object_ids"][:-1])


def test_ref_only_scene_archived_replay_is_immutable(canonical_scene):
    f = canonical_scene
    _ref_only(f)
    _publish(f)
    request = _scene_request(f)
    first = f["service"].create_task(request)
    _archive_scene(f)
    before = _stored_state(f["service"])
    assert f["service"].create_task(copy.deepcopy(request)) == first
    assert _stored_state(f["service"]) == before


@pytest.mark.parametrize("object_name", ["package", "entry"])
@pytest.mark.parametrize("damage", ["unowned", "missing", "corrupt"])
def test_ref_only_scene_object_defects_are_explicit_refusals(canonical_scene, object_name, damage):
    f = canonical_scene
    _ref_only(f)
    _publish(f)
    digest = f[object_name]["object_id"].removeprefix("sha256:")
    path = f["service"].cas.path_for(digest)
    if damage == "unowned":
        other = f["service"].create_project({"slug": "other", "name": "Other"}, idempotency_key="other")
        f["service"].ingest(other["id"], path.read_bytes(), idempotency_key="other-object")
        f["service"].store.conn.execute(
            "DELETE FROM project_objects WHERE project_id=? AND digest=?", (f["project"], digest)
        )
    elif damage == "missing":
        path.unlink()
    else:
        data = path.read_bytes()
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
    _assert_rejected(f, _scene_request(f), ConflictError)


def test_inline_copy_that_disagrees_with_the_reference_is_still_refused(canonical_scene):
    f = canonical_scene
    del f["envelope"]["html"]
    f["envelope"]["packageBody"] = "{}"
    _publish(f)
    _assert_rejected(f, _scene_request(f), ConflictError, "disagrees")


SMALL_CAP = 4096  # keeps fixture commits fast; the cap logic does not depend on its value


def _clip_cap_publication(fixture, revision, *, big, at=0):
    publication = _publication(fixture, revision=revision)
    clip = publication["parent_composition"]["clips"][0]
    clip["at"] = at
    if big:
        clip["app"]["opaque"] = {"inline": "x" * (SMALL_CAP + 1)}
    return publication


def _install(fixture, publication, key):
    return _accept_publication(fixture, publication, idempotency_key=key)


def test_clip_byte_cap_refuses_new_content_but_legacy_inline_clips_stay_movable_and_deletable(
    canonical_scene, monkeypatch,
):
    f = canonical_scene
    monkeypatch.setattr(commit_store, "CLIP_BYTE_CAP", SMALL_CAP)
    # Authoring a new oversized clip is refused and writes nothing.
    before = _stored_state(f["service"])
    with pytest.raises(CommitRejected) as refused:
        _install(f, _clip_cap_publication(f, "new-big", big=True), "new-big")
    assert refused.value.failure["details"]["reason"] == "clip_byte_cap"
    assert _stored_state(f["service"]) == before

    # A legacy inline clip (admitted before the cap existed) is already in history.
    with monkeypatch.context() as legacy:
        legacy.setattr(commit_store, "CLIP_BYTE_CAP", 1 << 30)
        _install(f, _clip_cap_publication(f, "legacy", big=True), "legacy")
    # Moving it, then deleting it, still commit under the real cap.
    _install(f, _clip_cap_publication(f, "moved", big=True, at=3), "moved")
    deleted = _clip_cap_publication(f, "deleted", big=False)
    deleted["parent_composition"]["clips"].pop(0)
    _install(f, deleted, "deleted")
    # Re-adding the oversized clip is new authoring again.
    with pytest.raises(CommitRejected) as again:
        _install(f, _clip_cap_publication(f, "readded", big=True), "readded")
    assert again.value.failure["details"]["reason"] == "clip_byte_cap"


def test_clip_byte_cap_never_blocks_undo_or_restore_of_accepted_state(canonical_scene, monkeypatch):
    f = canonical_scene
    monkeypatch.setattr(commit_store, "CLIP_BYTE_CAP", SMALL_CAP)
    store = commit_store.TimelineCommitStore(f["service"].store, validate_prepared=lambda value: value)
    big = {"id": "legacy", "app": {"inline": "x" * (SMALL_CAP + 1)}}
    for records in ({"undo_of": ["pub"], "restored_from": None},
                    {"undo_of": [], "restored_from": {"revision_id": "r"}}):
        prepared = {"canonical_document": {"parent_revision": {"payload": {"clips": [big]}}}, "records": records}
        store._check_clip_byte_cap({"request": {}}, prepared)
