"""CR-3d: the browser selector is frozen by Runtime, never by its caller."""

import copy
import json

import pytest

from runtime_protocol.door import classify
from runtime_protocol.errors import ConflictError, NotFoundError, ValidationError
from test_canonical_render_admission import canonical_scene, _publish


def test_clip_request_freezes_only_the_project_current_revision(canonical_scene):
    f = canonical_scene
    _publish(f)
    store = f["service"].store
    request = {"project": f["project"], "revision": "parent-1", "clip": "scene-a"}
    with store._mutex, store._transaction():
        snapshot, authority = store.freeze_clip_render_request(request)
    assert authority["project_id"] == f["project"]
    assert authority["timeline_id"] == "main"
    assert authority["parent_revision_id"] == "parent-1"
    assert snapshot["config"]["clips"][0]["id"] == "scene-a"
    saved = copy.deepcopy(snapshot)
    _publish(f, revision="parent-2", expected_head="parent-1")
    assert snapshot == saved
    with pytest.raises(ConflictError, match="canonical_head_revision_id"):
        store.freeze_clip_render_request(request)
    with pytest.raises(NotFoundError, match="not in the selected project"):
        store.freeze_clip_render_request({**request, "revision": "missing"})
    other = f["service"].create_project({"slug": "other", "name": "Other"}, idempotency_key="other")
    with pytest.raises(NotFoundError, match="not in the selected project"):
        store.freeze_clip_render_request({**request, "project": other["id"], "revision": "parent-2"})
    assert store.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 0


@pytest.mark.parametrize("field", ["timeline_snapshot", "timeline_snapshot_ref", "timeline_authority",
                                   "renderer_pack_digest", "expected_identity", "current", "inputs"])
def test_clip_request_refuses_client_authority(canonical_scene, field):
    f = canonical_scene
    _publish(f)
    request = {"project": f["project"], "revision": "parent-1", "clip": "scene-a", field: {"forged": True}}
    with pytest.raises(ValidationError, match="exactly project, revision and clip"):
        f["service"].store.freeze_clip_render_request(request)
    assert f["service"].store.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 0


@pytest.mark.parametrize("field", ["project", "revision", "clip"])
@pytest.mark.parametrize("value", [None, "", " ", 1, True])
def test_clip_request_requires_complete_saved_selector(canonical_scene, field, value):
    f = canonical_scene
    request = {"project": f["project"], "revision": "parent-1", "clip": "scene-a", field: value}
    with pytest.raises(ValidationError, match="exactly project, revision and clip"):
        f["service"].store.freeze_clip_render_request(request)
    request.pop(field)
    with pytest.raises(ValidationError, match="exactly project, revision and clip"):
        f["service"].store.freeze_clip_render_request(request)


def test_clip_request_is_exposed_only_through_product_routes():
    for path in ("/v1/clip-renders", "/v1/clip-renders/lookup"):
        assert classify("/api/runtime" + path, "POST").service == "runtime"
        assert classify("/api/runtime" + path, "GET") is None
    assert classify("/api/runtime/v1/tasks/claim", "POST") is None


def test_generated_clip_request_transports_only_selector_and_key():
    from astrid_runtime_client import WorkspaceClient
    client = WorkspaceClient("http://127.0.0.1:1234", "fixture")
    calls = []

    def request(method, path, *, body, headers, **kwargs):
        calls.append((method, path, json.loads(body), headers))
        return 200, {}, b'{"data":{"phase":"check"},"receipt":{"id":"receipt"}}'

    client._request = request
    for name in ("request_clip_render", "lookup_clip_render"):
        result = getattr(client, name)(project="p", revision="r", clip="c", idempotency_key="key")
        assert result["phase"] == "check"
    assert [row[1] for row in calls] == ["/v1/clip-renders", "/v1/clip-renders/lookup"]
    assert all(row[0] == "POST" and row[2] == {"project": "p", "revision": "r", "clip": "c"}
               and row[3]["Idempotency-Key"] == "key" for row in calls)


@pytest.mark.parametrize("quality", ["full", "preview"])
def test_clip_request_quality_does_not_change_frozen_snapshot_or_authority(canonical_scene, quality):
    f = canonical_scene
    _publish(f)
    store = f["service"].store
    request = {"project": f["project"], "revision": "parent-1", "clip": "scene-a"}
    with store._mutex, store._transaction():
        manual = store.freeze_clip_render_request(request)
        explicit = store.freeze_clip_render_request({**request, "quality": quality})
    assert explicit == manual
    assert store.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 0


@pytest.mark.parametrize("quality", [None, "", "unknown", "Preview", 1, True, [], {}])
def test_clip_request_rejects_unknown_quality(canonical_scene, quality):
    f = canonical_scene
    _publish(f)
    store = f["service"].store
    request = {"project": f["project"], "revision": "parent-1", "clip": "scene-a", "quality": quality}
    with pytest.raises(ValidationError, match="quality"):
        store.freeze_clip_render_request(request)
    assert store.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 0


@pytest.mark.parametrize("quality", ["preview", "full"])
def test_generated_clip_request_transports_explicit_quality(quality):
    from astrid_runtime_client import WorkspaceClient
    client = WorkspaceClient("http://127.0.0.1:1234", "fixture")
    calls = []

    def request(method, path, *, body, headers, **kwargs):
        calls.append((method, path, json.loads(body), headers))
        return 200, {}, b'{"data":{"phase":"check"},"receipt":{"id":"receipt"}}'

    client._request = request
    for name in ("request_clip_render", "lookup_clip_render"):
        result = getattr(client, name)(project="p", revision="r", clip="c", idempotency_key="key", quality=quality)
        assert result["phase"] == "check"
    assert [row[1] for row in calls] == ["/v1/clip-renders", "/v1/clip-renders/lookup"]
    assert all(row[0] == "POST" and row[2] == {"project": "p", "revision": "r", "clip": "c", "quality": quality}
               and row[3]["Idempotency-Key"] == "key" for row in calls)
