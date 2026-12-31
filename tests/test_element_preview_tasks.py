"""EA-2g: an accepted edit schedules one local preview per element clip.

The host half of the seam is a CPU stand-in: it prepares and admits ordinary
Runtime tasks exactly as the installed SDK's preview entry does, and it renders
nothing. What is under test here is Runtime's own half — when a preview is
scheduled, which clips are skipped, which superseded work is cancelled, and how
a replay, a restart or a refused host placement behaves.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json

import pytest

from runtime_protocol.errors import LeaseError, RuntimeErrorBase, ValidationError
from runtime_protocol.service import (
    CLIP_CHECK_CAPABILITY,
    CLIP_COPY_CAPABILITY,
    RuntimeService,
)
from runtime_protocol.store import (
    ELEMENT_PREVIEW_KEY_PREFIX,
    ELEMENT_PREVIEW_QUALITY,
    RealmStore,
    element_preview_admission_key,
    element_preview_clip_context,
    element_preview_render_identity,
)
from runtime_protocol.timeline_commit_port import digest, route_path
from runtime_protocol.util import canonical_json
from test_canonical_render_admission import _set_package as scene_set_package
from test_timeline_commit_port import PreparedProvider


def _digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _element_clip(clip_id, *, size=1, at=0):
    return {
        "id": clip_id, "clipType": "haus.astrid.element", "at": at, "from": 0, "to": 5,
        "speed": 1, "track": "visual",
        "elementRef": {"packId": "py_fixture", "kind": "effect", "id": "py-square",
                       "params": {"size": size}},
    }


def _browser_clip(clip_id, *, at=10):
    """A browser-drawn clip: no renderer adapter, so nothing is scheduled."""
    return {"id": clip_id, "clipType": "haus.astrid.computed", "at": at, "from": 0, "to": 3,
            "speed": 1, "track": "visual", "app": {"opaque": True}}


def _remotion_clip(clip_id, *, at=20):
    """A browser-rendered element: it names a pack but resolves to no pack renderer."""
    return {
        "id": clip_id, "clipType": "haus.astrid.element", "at": at, "from": 0, "to": 5,
        "speed": 1, "track": "visual",
        "elementRef": {"packId": "remotion_fixture", "kind": "effect", "id": "remotion-card",
                       "params": {}},
    }


def _pack_runner_only(*, clip, snapshot):
    """Resolved renderer eligibility: only the fixture's pack-runner owner qualifies."""
    assert "registry" in snapshot and "clips" not in snapshot
    return clip["elementRef"]["packId"] == "py_fixture"


class PreviewHostStandIn:
    """CPU stand-in for ``astrid.sdk.invocation.invoke_host_clip_preview``.

    It admits the preview check through the Runtime's authenticated task path
    and, once that check has settled, admits the copy for the identity the
    check produced — the same two stages the installed host drives.
    """

    def __init__(self):
        self.calls = []
        self.refusal = None

    def __call__(self, *, client, snapshot, authority, clip, quality, admission_key, submit):
        self.calls.append({"clip": clip, "quality": quality, "admission_key": admission_key})
        if self.refusal is not None:
            raise self.refusal
        assert quality == ELEMENT_PREVIEW_QUALITY
        inputs = {
            "clip": clip, "quality": quality, "renderer_pack": "py_fixture",
            "renderer_pack_digest": _digest(b"py_fixture"),
            "timeline_authority": copy.deepcopy(dict(authority)),
            "timeline_snapshot": {"config": copy.deepcopy(snapshot["config"]),
                                  "registry": copy.deepcopy(snapshot["registry"])},
        }
        check = submit(CLIP_CHECK_CAPABILITY, inputs, admission_key + ":check")
        # An exact retry replays its original admission, so the settled check is
        # read back from the task rather than inferred from that stale reply.
        settled = client.tasks.show(check["task_id"])
        if settled["state"] not in {"completed", "succeeded"}:
            return {"phase": "check", "task": check, "copy": None, "clip": clip}
        identity = _checked_identity(client, settled)
        rendered = submit(CLIP_COPY_CAPABILITY, {**inputs, "expected_identity": identity},
                          admission_key + ":copy")
        return {"phase": "copy", "task": rendered, "copy": None, "clip": clip}


def _checked_identity(client, settled):
    """The identity the settled preview check reported for those frozen bytes."""
    for row in (settled.get("result") or {}).get("outputs") or []:
        if row.get("output_port") == "clip_identity":
            return json.loads(client.media.read_bytes(row["digest"]).decode("utf-8"))["identity"]
    raise AssertionError("the preview check reported no identity")


class PreviewWorld:
    def __init__(self, tmp_path):
        self.root = tmp_path / "realm"
        RealmStore.initialize(self.root).close()
        self.service = RuntimeService(self.root)
        self.clips = [_element_clip("scene-a"), _element_clip("scene-b"), _browser_clip("computed-a")]
        self.host = PreviewHostStandIn()
        self.service.register_clip_hosts(preview=self.host)
        # The baseline publication needs a provider, so the project's timeline
        # is created after one is registered — an empty scene schedules nothing.
        self.provider = PreparedProvider(action=lambda context, port: self.accept(context, port))
        self.service.register_timeline_commit_provider(self.provider)
        self.project = self.service.create_project(
            {"slug": "previews", "name": "Previews"}, idempotency_key="project")["id"]
        self.service.create_timeline(self.project, "main", idempotency_key="timeline")
        for capability in (CLIP_CHECK_CAPABILITY, CLIP_COPY_CAPABILITY):
            self.service.register_capability(
                {"capability_id": capability, "definition_digest": _digest(capability.encode())})
        self.service.register_executor(
            {"executor_id": "local-worker",
             "capabilities": [CLIP_CHECK_CAPABILITY, CLIP_COPY_CAPABILITY]},
            idempotency_key="local-worker")
        self.scene = self._scene_fixture()

    def _scene_fixture(self):
        """Real scene package bytes, so the browser-drawn clips stay valid."""
        html = "<!doctype html><html><body>immutable scene</body></html>"
        entry = self.service.ingest(self.project, html.encode(), media_type="text/html",
                                    original_name="scene.html", idempotency_key="entry")["data"]
        audio = self.service.ingest(self.project, b"ordinary-audio", media_type="audio/wav",
                                    idempotency_key="audio")["data"]
        package_body = {
            "manifest": {"formatVersion": 1, "entry": "scene.html", "duration": 100, "authoredFps": 30},
            "entry": {"object_id": entry["object_id"], "digest": entry["digest"],
                      "media_type": "text/html", "size": len(html.encode()), "filename": "scene.html"},
            "assets": [],
        }
        fixture = {"service": self.service, "project": self.project, "html": html,
                   "entry": entry, "audio": audio, "package_body": package_body}
        scene_set_package(fixture, package_body)
        return fixture

    def _live_clip(self, clip_id, *, at, from_, to, speed=1, opaque=None):
        app = {"liveScene": copy.deepcopy(self.scene["envelope"])}
        if opaque is not None:
            app["opaque"] = opaque
        return {"id": clip_id, "clipType": "haus.astrid.liveScene", "at": at, "from": from_,
                "to": to, "speed": speed, "track": "visual", "app": app}

    def composition(self):
        """The accepted parent composition: browser-drawn clips plus the element clips."""
        return {
            "config": {"tracks": [{"id": "visual", "kind": "visual"}, {"id": "audio", "kind": "audio"}],
                       "effects": [], "app": {"sentinel": "canonical"}},
            "registry": {"assets": {}},
            "clips": [self._live_clip("scene-a", at=0, from_=55, to=65, speed=2, opaque={"keep": True}),
                      self._live_clip("scene-b", at=5, from_=65, to=75),
                      *copy.deepcopy(self.clips)],
            "occurrences": [],
        }

    def accept(self, context, port):
        payload = self.composition()
        head = port.head()
        document = port.revision_closure(head["revision_id"])
        before = copy.deepcopy(document["parent_revision"]["payload"])
        document["parent_revision"] = {
            "revision_id": "revision-" + str(context["idempotency_key"]), "payload": payload,
            "content_digest": digest(payload),
        }
        document["dependency_manifest"] = {"shots": [], "internal_timelines": [], "documents": [],
                                           "media": []}
        command = copy.deepcopy(context["request"]["commands"][0])
        record = {
            "ordinal": 0, "command": command,
            "writes": [{"ref": "parent", "path": [key],
                        "before": {"state": "present", "value": before[key]} if key in before else {"state": "absent"},
                        "after": {"state": "present", "value": value}}
                       for key, value in payload.items()],
            "reads": [], "selections": [], "bindings": [], "created": [], "dependencies": [],
            "derived_writes": [],
        }
        candidate = {
            "expected_head": head, "canonical_document": document, "document_digest": digest(document),
            "records": {"schema_version": 1, "commands": [record], "undo_of": [], "restored_from": None},
            "id_map": {}, "semantic_events": [], "provider_version": "preview-fixture",
            "compiler_version": "preview-fixture",
        }
        return port.accept(candidate)

    def request(self, timeline="main"):
        head = self.service.get_project_timeline(self.project, timeline)
        return {
            "api_version": 1, "project_id": self.project, "timeline_id": timeline,
            "base_revision_id": head["head_revision_id"],
            "base_publication_id": head["head_publication_id"],
            "commands": [{"schema_version": 1, "op": "clip.move", "version": "1",
                          "select": "parent/clip:scene-a", "args": {"on": 1.0}}],
        }

    def commit(self, key="edit-1", body=None, timeline="main"):
        body = copy.deepcopy(body) if body is not None else self.request(timeline)
        self.sent = (key, body, timeline)
        return self.service.commit_timeline(
            self.project, timeline, body, idempotency_key=key, publisher="editor",
            invocation_path=route_path(self.project, timeline), authorize=lambda: None)

    def replay(self):
        """Resend the exact request that was last accepted."""
        key, body, timeline = self.sent
        return self.commit(key, body, timeline)

    def previews(self, **filters):
        return self.service.store.element_preview_admissions(self.project, **filters)

    def task_count(self):
        return self.service.store.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]


@pytest.fixture
def world(tmp_path):
    fixture = PreviewWorld(tmp_path)
    try:
        yield fixture
    finally:
        fixture.service.close()


def _output(port, data, filename, media_type, ordinal=0):
    return {"name": port, "output_port": port, "filename": filename, "kind": "object",
            "digest": _digest(data), "media_type": media_type, "size": len(data),
            "data_base64": base64.b64encode(data).decode("ascii"),
            "role": "result", "durability": "durable", "ordinal": ordinal}


def _identity_output(marker):
    return [_output("clip_identity",
                    canonical_json({"identity": marker, "quality": "preview"}).encode(),
                    "identity.json", "application/json")]


def _copy_outputs(marker):
    return [_output("clip_copy", (marker + "-video").encode(), "clip.webm", "video/webm"),
            _output("contact_sheet", (marker + "-sheet").encode(), "contact-sheet.png",
                    "image/png", 1)]


def _claim(service, capability, *, worker="local-worker"):
    claim = service.claim_next({"executor_id": worker, "capability_ids": [capability],
                                "runtime_epoch": service.health()["runtime_epoch"]})
    assert claim is not None and claim.get("attempt_id"), claim
    return claim


def _settle(service, attempt, outputs, *, key):
    return service.settle_attempt(
        attempt["attempt_id"],
        {**{field: attempt[field] for field in ("lease_id", "fence", "runtime_epoch")},
         "outputs": outputs},
        idempotency_key=key)


def _with_clip(world, replacement):
    world.clips = [replacement, *[clip for clip in world.clips if clip["id"] != replacement["id"]]]


def _without_clip(world, clip_id):
    world.clips = [clip for clip in world.clips if clip["id"] != clip_id]


def _live_previews(world):
    """The preview tasks still live, keyed by clip and stage."""
    return {(row["clip"], row["stage"]): row for row in world.previews()
            if row["status"] in {"queued", "running", "cancel_requested"}}


def test_accepted_edit_schedules_one_preview_for_each_renderer_owned_clip(world):
    outcome = world.commit("edit-1")
    assert outcome["data"]["status"] == "accepted"
    previews = world.previews()
    assert {row["clip"] for row in previews} == {"scene-a", "scene-b"}
    assert {row["stage"] for row in previews} == {"check"}
    assert {row["quality"] for row in previews} == {"preview"}
    assert {row["capability_id"] for row in previews} == {CLIP_CHECK_CAPABILITY}
    assert {row["timeline_id"] for row in previews} == {"main"}
    assert all(row["admission_key"].startswith(ELEMENT_PREVIEW_KEY_PREFIX) for row in previews)
    assert all(row["status"] == "queued" for row in previews)
    # A native media clip and a browser-drawn clip never reach a renderer.
    assert world.task_count() == 2


def test_admission_key_is_the_identity_of_the_frozen_clip_and_quality(world):
    world.commit("edit-1")
    head = world.service.get_project_timeline(world.project, "main")
    row = world.service.store.conn.execute(
        "SELECT * FROM parent_composition_revisions WHERE id=? AND project_id=?",
        (head["head_revision_id"], world.project),
    ).fetchone()
    payload = json.loads(row["payload_json"])
    expected = {
        element_preview_admission_key(element_preview_render_identity(
            timeline_id="main", clip=clip, quality=ELEMENT_PREVIEW_QUALITY,
            context=element_preview_clip_context(clip, payload["config"], payload["registry"])))
        for clip in payload["clips"]
        if isinstance(clip.get("elementRef"), dict) and clip["elementRef"].get("packId")
    }
    assert expected
    assert {row["admission_key"] for row in world.previews()} == expected


def test_replay_of_the_same_commit_admits_no_new_preview(world):
    world.commit("edit-1")
    admitted = {row["task_id"] for row in world.previews()}
    assert len(admitted) == 2
    world.replay()
    assert {row["task_id"] for row in world.previews()} == admitted
    assert world.task_count() == 2


def test_unrelated_edit_leaves_an_unchanged_clip_preview_alone(world):
    world.commit("edit-1")
    admitted = {row["admission_key"]: row["task_id"] for row in world.previews()}
    world.clips = [*world.clips,
                   {"id": "sound", "clipType": "media", "at": 1, "from": 0, "to": 4,
                    "track": "audio", "asset": "beep"}]
    world.commit("edit-2")
    assert {row["admission_key"]: row["task_id"] for row in world.previews()} == admitted
    assert world.task_count() == 2


def test_native_only_edit_admits_no_preview(world):
    world.clips = [_browser_clip("computed-a")]
    assert world.commit("edit-native")["data"]["status"] == "accepted"
    assert world.previews() == []
    assert world.task_count() == 0


def test_second_relevant_edit_cancels_the_queued_preview_it_supersedes(world):
    world.commit("edit-1")
    first = {row["clip"]: row for row in world.previews()}
    _with_clip(world, _element_clip("scene-a", size=2))
    world.commit("edit-2")
    after = {row["clip"]: row for row in world.previews()}
    assert after["scene-b"]["task_id"] == first["scene-b"]["task_id"]
    assert after["scene-b"]["status"] == "queued"
    superseded = [row for row in world.previews()
                  if row["clip"] == "scene-a" and row["admission_key"] == first["scene-a"]["admission_key"]]
    assert [row["status"] for row in superseded] == ["cancelled"]
    current = [row for row in world.previews()
               if row["clip"] == "scene-a" and row["status"] == "queued"]
    assert len(current) == 1
    assert current[0]["admission_key"] != first["scene-a"]["admission_key"]


def test_settled_check_admits_the_copy_without_a_browser_poll(world):
    world.commit("edit-1")
    check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    marker = "a" * 64
    _settle(world.service, check, _identity_output(marker), key="settle-check")
    previews = {(row["clip"], row["stage"]): row for row in world.previews()}
    assert previews[("scene-a", "check")]["status"] == "completed"
    assert previews[("scene-a", "copy")]["status"] == "queued"
    task = world.service.store.conn.execute(
        "SELECT * FROM tasks WHERE id=?", (previews[("scene-a", "copy")]["task_id"],)).fetchone()
    spec = world.service.store._spec(task)
    assert spec["spec"]["inputs"]["expected_identity"] == marker
    assert spec["spec"]["inputs"]["quality"] == ELEMENT_PREVIEW_QUALITY
    assert world.task_count() == 3


def test_second_relevant_edit_cancels_the_claimed_preview_copy(world):
    world.commit("edit-1")
    check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    _settle(world.service, check, _identity_output("b" * 64), key="settle-check")
    copy_row = next(row for row in world.previews() if row["stage"] == "copy")
    running = _claim(world.service, CLIP_COPY_CAPABILITY)
    assert running["task_id"] == copy_row["task_id"]
    _with_clip(world, _element_clip("scene-a", size=3))
    world.commit("edit-2")
    states = {row["task_id"]: row["status"] for row in world.previews()}
    assert states[copy_row["task_id"]] in {"cancel_requested", "cancelled"}
    assert states[check["task_id"]] == "completed"
    assert [row for row in world.previews()
            if row["clip"] == "scene-a" and row["stage"] == "check" and row["status"] == "queued"]


def test_late_result_of_a_superseded_preview_cannot_settle(world):
    world.commit("edit-1")
    check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    _settle(world.service, check, _identity_output("c" * 64), key="settle-check")
    copy_row = next(row for row in world.previews() if row["stage"] == "copy")
    late = _claim(world.service, CLIP_COPY_CAPABILITY)
    _with_clip(world, _element_clip("scene-a", size=4))
    world.commit("edit-2")
    with pytest.raises(LeaseError):
        _settle(world.service, late, _copy_outputs("late"), key="late-settle")
    # The superseded preview produced nothing, and the current one is queued.
    assert world.service.store.conn.execute(
        "SELECT COUNT(*) FROM managed_output_associations WHERE task_id=?", (copy_row["task_id"],)).fetchone()[0] == 0
    assert [row for row in world.previews()
            if row["clip"] == "scene-a" and row["stage"] == "check" and row["status"] == "queued"]


def test_failed_preview_keeps_the_earlier_successful_copy(world):
    world.commit("edit-1")
    check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    _settle(world.service, check, _identity_output("d" * 64), key="settle-check")
    first_copy = next(row for row in world.previews() if row["stage"] == "copy")
    first = _claim(world.service, CLIP_COPY_CAPABILITY)
    _settle(world.service, first, _copy_outputs("first"), key="settle-first")
    published = world.service.store.conn.execute(
        "SELECT COUNT(*) FROM managed_output_associations WHERE task_id=?", (first_copy["task_id"],)).fetchone()[0]
    assert published >= 2
    # A relevant edit redraws the clip; that later preview fails.
    _with_clip(world, _element_clip("scene-a", size=5))
    world.commit("edit-2")
    later_check = [row for row in world.previews()
                   if row["clip"] == "scene-a" and row["stage"] == "check" and row["status"] == "queued"]
    assert later_check
    # Settle whatever preview checks are outstanding until the redraw is admitted.
    for _ in range(4):
        if any(row["clip"] == "scene-a" and row["stage"] == "copy" and row["status"] == "queued"
               for row in world.previews()):
            break
        pending = _claim(world.service, CLIP_CHECK_CAPABILITY)
        _settle(world.service, pending, _identity_output("e" * 64),
                key="settle-check-" + pending["attempt_id"])
    later_copy = next(row for row in world.previews()
                      if row["clip"] == "scene-a" and row["stage"] == "copy" and row["status"] == "queued")
    failing = _claim(world.service, CLIP_COPY_CAPABILITY)
    if failing["task_id"] != later_copy["task_id"]:
        # The untouched clip's check settled against the saved head too, so its
        # copy is admitted and runs first.
        _settle(world.service, failing, _copy_outputs("untouched"), key="settle-untouched-copy")
        failing = _claim(world.service, CLIP_COPY_CAPABILITY)
    assert failing["task_id"] == later_copy["task_id"]
    world.service.fail_attempt(failing["attempt_id"], {
        **{field: failing[field] for field in ("lease_id", "fence", "runtime_epoch")},
        "error": {"code": "executor_failed", "message": "cpu stand-in failure"}},
        idempotency_key="fail-later-copy")
    # The earlier good copy is untouched and the failed one published nothing.
    assert world.service.store.conn.execute(
        "SELECT COUNT(*) FROM managed_output_associations WHERE task_id=?", (first_copy["task_id"],)).fetchone()[0] == published
    assert world.service.store.conn.execute(
        "SELECT COUNT(*) FROM managed_output_associations WHERE task_id=?", (later_copy["task_id"],)).fetchone()[0] == 0


def test_restart_replays_the_same_preview_admissions(world):
    world.commit("edit-1")
    admitted = {row["admission_key"]: row["task_id"] for row in world.previews()}
    assert len(admitted) == 2
    world.service.close()
    restarted = RuntimeService(world.root)
    world.service = restarted
    restarted.register_clip_hosts(preview=world.host)
    restarted.register_timeline_commit_provider(PreparedProvider(action=world.accept))
    world.replay()
    assert {row["admission_key"]: row["task_id"]
            for row in restarted.store.element_preview_admissions(world.project)} == admitted
    assert restarted.store.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 2


def _start_daemon(world, monkeypatch, profile):
    """Open the realm's Runtime under ``profile`` with the CPU stand-in as the installed host."""
    import astrid.sdk.invocation as invocation
    from runtime_protocol.daemon import RuntimeDaemon

    # A pinned Agent older than Plan 125's preview entry exposes no
    # ``invoke_host_clip_preview`` for start-up to import; install the
    # same-signature CPU stand-in under that name instead.
    monkeypatch.setattr(invocation, "invoke_host_clip_preview", world.host, raising=False)
    daemon = RuntimeDaemon(world.root, support_root=world.root.parent / "support",
                           authoring_profile=profile)
    daemon.start()
    world.service = daemon.service
    return daemon


def test_astrid_profile_restores_the_preview_host_before_a_check_settles(world, monkeypatch):
    world.commit("edit-1")
    queued = {row["admission_key"]: row["task_id"] for row in world.previews()}
    world.service.close()
    world.host.calls.clear()
    daemon = _start_daemon(world, monkeypatch, "astrid")
    try:
        # No browser request has reached this process: the host is already installed.
        assert daemon.service._element_preview_host is not None
        check = _claim(daemon.service, CLIP_CHECK_CAPABILITY)
        _settle(daemon.service, check, _identity_output("a" * 64), key="settle-check")
        copies = [row for row in daemon.service.store.element_preview_admissions(world.project)
                  if row["stage"] == "copy"]
        assert [row["admission_key"] for row in copies] == [
            next(key for key, task in queued.items() if task == check["task_id"])]
        assert copies[0]["status"] == "queued"
        # The settlement itself admitted the copy: one host step, no poll or replay.
        assert [call["clip"] for call in world.host.calls] == ["scene-a"]
        copy_claim = _claim(daemon.service, CLIP_COPY_CAPABILITY)
        assert copy_claim["task_id"] == copies[0]["task_id"]
        _settle(daemon.service, copy_claim, _copy_outputs("settled"), key="settle-copy")
        assert [row["status"] for row in daemon.service.store.element_preview_admissions(world.project)
                if row["stage"] == "copy"] == ["completed"]
        assert daemon.service.recover_element_preview_handoffs() == []
    finally:
        daemon.stop()


def test_restart_between_check_settlement_and_copy_admission_admits_one_copy(world, monkeypatch):
    world.commit("edit-1")
    check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    # Settle with no host installed: the process "died" before the copy was admitted.
    world.service.register_clip_hosts(preview=None)
    _settle(world.service, check, _identity_output("a" * 64), key="settle-check")
    assert not [row for row in world.previews() if row["stage"] == "copy"]
    world.service.close()
    world.host.calls.clear()
    daemon = _start_daemon(world, monkeypatch, "astrid")
    try:
        service = daemon.service
        copies = [row for row in service.store.element_preview_admissions(world.project)
                  if row["stage"] == "copy"]
        assert len(copies) == 1 and copies[0]["status"] == "queued"
        # Only the interrupted handoff advanced: the other clip's check is still waiting.
        assert {call["clip"] for call in world.host.calls} == {"scene-a"}
        copy_claim = _claim(service, CLIP_COPY_CAPABILITY)
        assert copy_claim["task_id"] == copies[0]["task_id"]
        _settle(service, copy_claim, _copy_outputs("recovered"), key="settle-copy")
        assert [row["status"] for row in service.store.element_preview_admissions(world.project)
                if row["stage"] == "copy"] == ["completed"]
        # A further recovery pass finds nothing left to hand off.
        assert service.recover_element_preview_handoffs() == []
        assert service.store.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 3
    finally:
        daemon.stop()


def test_neutral_profile_admits_no_copy_on_start_or_settlement(world, monkeypatch):
    world.commit("edit-1")
    check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    world.service.register_clip_hosts(preview=None)
    _settle(world.service, check, _identity_output("a" * 64), key="settle-check")
    world.service.close()
    world.host.calls.clear()
    daemon = _start_daemon(world, monkeypatch, "neutral")
    try:
        assert daemon.service._element_preview_host is None
        assert daemon.service.recover_element_preview_handoffs() == []
        assert [row for row in daemon.service.store.element_preview_admissions(world.project)
                if row["stage"] == "copy"] == []
        assert world.host.calls == []
        assert daemon.service.store.conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 2
    finally:
        daemon.stop()


def test_a_manual_clip_render_and_a_film_export_are_never_cancelled(world):
    world.commit("edit-1")
    manual = world.service.create_task({
        "project": world.project, "capability_id": CLIP_COPY_CAPABILITY,
        "capability_digest": _digest(CLIP_COPY_CAPABILITY.encode()), "input_object_ids": [],
        "idempotency_key": "clip-render-" + "f" * 64,
        "spec": {"inputs": {"clip": "scene-a", "quality": "preview"}},
    }, enforce_readiness=True)
    export = world.service.create_task({
        "project": world.project, "capability_id": "rendering.render",
        "capability_digest": _digest(b"rendering.render"), "input_object_ids": [],
        "idempotency_key": "film-export-" + "e" * 64, "spec": {"inputs": {"quality": "full"}},
    })
    manual_id, export_id = manual["task"]["id"], export["task"]["id"]
    # Neither is a preview admission: only the keys Runtime wrote are.
    assert {row["task_id"] for row in world.previews()}.isdisjoint({manual_id, export_id})
    _with_clip(world, _element_clip("scene-a", size=6))
    world.commit("edit-2")
    states = {row["id"]: row["status"]
              for row in world.service.store.conn.execute("SELECT id, status FROM tasks")}
    assert states[manual_id] == "queued"
    assert states[export_id] == "queued"


def test_a_refused_commit_enqueues_no_preview_work(world):
    def refusing(context, port):
        port.shot_closure("undeclared", "revision")
        raise AssertionError("the port must refuse the undeclared pin")

    world.provider.action = refusing
    with pytest.raises(RuntimeErrorBase) as error:
        world.commit("refused-1")
    assert error.value.details["reason"] == "dependency_unavailable"
    assert world.previews() == []
    assert world.task_count() == 0
    # The refused edit left the head alone, so the next accepted edit schedules.
    world.provider.action = lambda context, port: world.accept(context, port)
    world.commit("edit-1")
    assert {row["clip"] for row in world.previews()} == {"scene-a", "scene-b"}


def test_untrusted_or_non_local_placement_refuses_without_scheduling(world):
    world.host.refusal = ValidationError(
        "clip renderer owner 'py_fixture' is not an admitted source pack")
    outcome = world.commit("edit-1")
    assert outcome["data"]["status"] == "accepted"
    assert world.previews() == []
    assert world.task_count() == 0
    # A later, admissible edit still schedules: one refusal is not a poisoned host.
    world.host.refusal = None
    world.commit("edit-2")
    assert {row["clip"] for row in world.previews()} == {"scene-a", "scene-b"}


def test_an_installed_sdk_refusal_neither_fails_the_commit_nor_stops_other_clips(world):
    from astrid.sdk.exceptions import CapabilityValidationError

    def host(**kwargs):
        if kwargs["clip"] == "scene-a":
            raise CapabilityValidationError("clip renderer owner 'py_fixture' is not an admitted source pack")
        return world.host(**kwargs)

    world.service.register_clip_hosts(preview=host)
    outcome = world.commit("edit-1")
    assert outcome["data"]["status"] == "accepted"
    assert {row["clip"] for row in world.previews()} == {"scene-b"}
    # The refused edit's receipt is durable: an exact replay returns it, and the head moved.
    assert world.replay()["data"]["status"] == outcome["data"]["status"]
    assert world.service.get_project_timeline(world.project, "main")["head_revision_id"] == "revision-edit-1"


def test_an_installed_sdk_refusal_after_settlement_leaves_the_settlement_committed(world):
    from astrid.sdk.exceptions import CapabilityValidationError

    world.commit("edit-1")

    def refusing(**kwargs):
        raise CapabilityValidationError("clip renderer owner 'py_fixture' is not an admitted source pack")

    world.service.register_clip_hosts(preview=refusing)
    check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    _settle(world.service, check, _identity_output("a" * 64), key="settle-check")
    previews = {(row["clip"], row["stage"]): row for row in world.previews()}
    assert previews[("scene-a", "check")]["status"] == "completed"
    assert ("scene-a", "copy") not in previews


def test_neutral_runtime_schedules_nothing(world):
    world.service.register_clip_hosts(preview=None)
    assert world.commit("edit-1")["data"]["status"] == "accepted"
    assert world.previews() == []
    assert world.task_count() == 0


def test_replaying_a_superseded_commit_leaves_the_saved_head_previews_alone(world):
    """A replayed request is history: the head it superseded keeps its preview."""
    body = world.request()
    world.commit("edit-1", body)
    superseded = {row["clip"]: row for row in world.previews()}
    _with_clip(world, _element_clip("scene-a", size=2))
    world.commit("edit-2")
    current = {row["clip"]: row for row in world.previews() if row["status"] == "queued"}
    assert current["scene-a"]["task_id"] != superseded["scene-a"]["task_id"]
    # Replay A's original body and key once the saved head is B's revision.
    world.commit("edit-1", body)
    assert {row["task_id"] for row in world.previews() if row["status"] == "queued"} == {
        current["scene-a"]["task_id"], current["scene-b"]["task_id"]}
    assert [row["status"] for row in world.previews()
            if row["task_id"] == superseded["scene-a"]["task_id"]] == ["cancelled"]
    assert world.task_count() == 3


def test_a_late_check_of_a_superseded_revision_cancels_nothing(world):
    """The settlement path is fenced too: a stale check never retires the head's."""
    world.commit("edit-1")
    late_check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    _with_clip(world, _element_clip("scene-a", size=3))
    world.commit("edit-2")
    current = {row["clip"]: row for row in world.previews() if row["status"] == "queued"}
    assert current["scene-a"]["task_id"] != late_check["task_id"]
    with pytest.raises(LeaseError):
        _settle(world.service, late_check, _identity_output("c" * 64), key="late-check")
    task = world.service.store.conn.execute(
        "SELECT * FROM tasks WHERE id=?", (late_check["task_id"],)).fetchone()
    assert world.service._advance_preview_after_settlement(task, project_id=world.project) is None
    assert {row["task_id"] for row in world.previews() if row["status"] == "queued"} == {
        current["scene-a"]["task_id"], current["scene-b"]["task_id"]}
    assert world.task_count() == 3


def test_a_deleted_element_retires_its_queued_preview(world):
    """Deleting the only element must not leave its preview queued forever."""
    world.commit("edit-1")
    first = {row["clip"]: row for row in world.previews()}
    _without_clip(world, "scene-a")
    world.commit("edit-2")
    states = {row["task_id"]: row["status"] for row in world.previews()}
    assert states[first["scene-a"]["task_id"]] == "cancelled"
    assert states[first["scene-b"]["task_id"]] == "queued"
    assert set(_live_previews(world)) == {("scene-b", "check")}
    assert world.task_count() == 2


def test_a_deleted_element_retires_a_claimed_check_and_its_queued_copy(world):
    world.commit("edit-1")
    check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    _settle(world.service, check, _identity_output("1" * 64), key="settle-check")
    copy_row = next(row for row in world.previews() if row["stage"] == "copy")
    _without_clip(world, "scene-a")
    world.commit("edit-2")
    states = {row["task_id"]: row["status"] for row in world.previews()}
    assert states[check["task_id"]] == "completed"
    assert states[copy_row["task_id"]] == "cancelled"
    assert set(_live_previews(world)) == {("scene-b", "check")}


def test_a_deleted_element_retires_a_claimed_copy(world):
    world.commit("edit-1")
    check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    _settle(world.service, check, _identity_output("2" * 64), key="settle-check")
    copy_row = next(row for row in world.previews() if row["stage"] == "copy")
    assert _claim(world.service, CLIP_COPY_CAPABILITY)["task_id"] == copy_row["task_id"]
    _without_clip(world, "scene-a")
    world.commit("edit-2")
    states = {row["task_id"]: row["status"] for row in world.previews()}
    assert states[copy_row["task_id"]] in {"cancel_requested", "cancelled"}
    assert set(_live_previews(world)) == {("scene-b", "check")}


def test_an_element_converted_to_a_live_clip_retires_its_preview(world):
    """A clip the head no longer draws to a renderer keeps no live preview."""
    world.commit("edit-1")
    first = {row["clip"]: row for row in world.previews()}
    _with_clip(world, world._live_clip("scene-a", at=0, from_=55, to=65, speed=2, opaque={"keep": True}))
    world.commit("edit-2")
    states = {row["task_id"]: row["status"] for row in world.previews()}
    assert states[first["scene-a"]["task_id"]] == "cancelled"
    assert states[first["scene-b"]["task_id"]] == "queued"
    assert set(_live_previews(world)) == {("scene-b", "check")}
    assert world.task_count() == 2


def test_a_caller_task_shaped_like_a_preview_is_not_reconciled(world):
    """Reconciliation names clips; a look-alike key with no clip is not one."""
    world.commit("edit-1")
    look_alike = world.service.create_task({
        "project": world.project, "capability_id": CLIP_COPY_CAPABILITY,
        "capability_digest": _digest(CLIP_COPY_CAPABILITY.encode()), "input_object_ids": [],
        "idempotency_key": ELEMENT_PREVIEW_KEY_PREFIX + "0" * 64 + ":check",
        "spec": {"inputs": {"quality": ELEMENT_PREVIEW_QUALITY}},
    }, enforce_readiness=True)["task"]["id"]
    _without_clip(world, "scene-a")
    world.commit("edit-2")
    states = {row["id"]: row["status"]
              for row in world.service.store.conn.execute("SELECT id, status FROM tasks")}
    assert states[look_alike] == "queued"
    assert set(_live_previews(world)) == {("scene-b", "check"), (None, "check")}


def test_a_removed_clip_keeps_its_successful_copy_and_the_manual_tasks_beside_it(world):
    """Reconciliation retires live preview work only, never published results."""
    world.commit("edit-1")
    check = _claim(world.service, CLIP_CHECK_CAPABILITY)
    _settle(world.service, check, _identity_output("3" * 64), key="settle-check")
    copy_row = next(row for row in world.previews() if row["stage"] == "copy")
    running = _claim(world.service, CLIP_COPY_CAPABILITY)
    assert running["task_id"] == copy_row["task_id"]
    _settle(world.service, running, _copy_outputs("kept"), key="settle-copy")
    published = world.service.store.conn.execute(
        "SELECT COUNT(*) FROM managed_output_associations WHERE task_id=?", (copy_row["task_id"],)).fetchone()[0]
    assert published >= 2
    manual = world.service.create_task({
        "project": world.project, "capability_id": CLIP_COPY_CAPABILITY,
        "capability_digest": _digest(CLIP_COPY_CAPABILITY.encode()), "input_object_ids": [],
        "idempotency_key": "clip-render-" + "d" * 64,
        "spec": {"inputs": {"clip": "scene-a", "quality": "preview"}},
    }, enforce_readiness=True)["task"]["id"]
    # A redraw queues a newer preview for the same clip the manual render names.
    _with_clip(world, _element_clip("scene-a", size=4))
    world.commit("edit-2")
    redrawn = next(row for row in world.previews()
                   if row["clip"] == "scene-a" and row["stage"] == "check" and row["status"] == "queued")
    _without_clip(world, "scene-a")
    world.commit("edit-3")
    states = {row["id"]: row["status"]
              for row in world.service.store.conn.execute("SELECT id, status FROM tasks")}
    assert states[redrawn["task_id"]] == "cancelled"
    assert states[copy_row["task_id"]] == "completed"
    assert states[manual] == "queued"
    assert world.service.store.conn.execute(
        "SELECT COUNT(*) FROM managed_output_associations WHERE task_id=?", (copy_row["task_id"],)).fetchone()[0] == published
    assert set(_live_previews(world)) == {("scene-b", "check")}


def _unrelated_media_edit(world, name):
    """Add the audio clip that plays one more asset: nothing an element draws."""
    world.clips = [*world.clips, {"id": "clip-" + name, "clipType": "media", "at": 1, "from": 0,
                                  "to": 4, "track": "audio", "asset": name}]


def _task_inputs(world, task_id):
    row = world.service.store.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    return world.service.store._spec(row)["spec"]["inputs"]


def _head_revision(world, timeline="main"):
    return world.service.get_project_timeline(world.project, timeline)["head_revision_id"]


def _live_by_scope(world, timeline="main"):
    """Live preview tasks keyed by clip and stage; a second live one fails the test."""
    live = {}
    for row in world.previews(timeline_id=timeline):
        if row["status"] in {"queued", "running", "cancel_requested"}:
            assert (row["clip"], row["stage"]) not in live, row
            live[(row["clip"], row["stage"])] = row
    return live


def _settle_check(world, marker, *, key):
    claim = _claim(world.service, CLIP_CHECK_CAPABILITY)
    _settle(world.service, claim, _identity_output(marker), key=key)
    return claim


def _settle_checks(world, marker):
    """Settle every queued preview check, whichever clip it belongs to."""
    while any(row["stage"] == "check" and row["status"] == "queued" for row in world.previews()):
        claim = _claim(world.service, CLIP_CHECK_CAPABILITY)
        _settle(world.service, claim, _identity_output(marker), key="settle-" + claim["attempt_id"])


def test_unrelated_media_edit_before_the_check_settles_still_admits_its_copy(world):
    world.commit("edit-1")
    first = {row["clip"]: row for row in world.previews()}
    claim = _claim(world.service, CLIP_CHECK_CAPABILITY)
    claimed = next(row["clip"] for row in first.values() if row["task_id"] == claim["task_id"])
    other = "scene-b" if claimed == "scene-a" else "scene-a"
    _unrelated_media_edit(world, "beep")
    world.commit("edit-2")
    # No other clip was redrawn: every preview is still the one admitted before.
    assert {row["task_id"] for row in world.previews()} == {row["task_id"] for row in first.values()}
    assert world.task_count() == 2
    marker = "5" * 64
    _settle(world.service, claim, _identity_output(marker), key="settle-check")
    live = _live_by_scope(world)
    copy_row = live[(claimed, "copy")]
    inputs = _task_inputs(world, copy_row["task_id"])
    assert inputs["expected_identity"] == marker
    assert inputs["timeline_authority"]["parent_revision_id"] == _head_revision(world)
    assert copy_row["admission_key"] == first[claimed]["admission_key"]
    assert live[(other, "check")]["task_id"] == first[other]["task_id"]
    assert world.task_count() == 3
    # The copy settles and is the one usable current copy of that clip.
    running = _claim(world.service, CLIP_COPY_CAPABILITY)
    assert running["task_id"] == copy_row["task_id"]
    _settle(world.service, running, _copy_outputs("late"), key="settle-copy")
    done = [row for row in world.previews() if row["clip"] == claimed and row["stage"] == "copy"]
    assert [row["status"] for row in done] == ["completed"]


def test_unrelated_media_edit_after_the_check_settles_keeps_the_one_copy(world):
    world.commit("edit-1")
    claim = _settle_check(world, "6" * 64, key="settle-check")
    copy_row = next(row for row in world.previews() if row["stage"] == "copy")
    _unrelated_media_edit(world, "beep")
    world.commit("edit-2")
    assert {row["task_id"] for row in world.previews() if row["stage"] == "copy"} == {copy_row["task_id"]}
    assert world.task_count() == 3
    running = _claim(world.service, CLIP_COPY_CAPABILITY)
    assert running["task_id"] == copy_row["task_id"]
    _settle(world.service, running, _copy_outputs("kept"), key="settle-copy")
    _unrelated_media_edit(world, "boop")
    world.commit("edit-3")
    states = {row["task_id"]: row["status"] for row in world.previews()}
    assert states[copy_row["task_id"]] == "completed"
    assert states[claim["task_id"]] == "completed"
    assert world.task_count() == 3
    assert set(_live_by_scope(world)) == {("scene-b", "check")}


def test_only_what_the_clip_names_enters_its_identity():
    config = {"fps": 30, "tracks": [{"id": "visual"}, {"id": "audio"}], "clips": [{"id": "x"}]}
    clip = _element_clip("scene-a")
    clip["elementRef"]["params"]["mediaBindings"] = {"backdrop": "beep"}

    def key(clip=clip, config=config, assets=None, timeline="main"):
        context = element_preview_clip_context(clip, config, {"assets": assets or {}})
        return element_preview_render_identity(
            timeline_id=timeline, clip=clip, context=context, quality=ELEMENT_PREVIEW_QUALITY)

    named = key(assets={"beep": {"object_id": "1"}})
    assert key(assets={"beep": {"object_id": "1"}, "other": {"object_id": "9"}}) == named
    assert key(assets={"beep": {"object_id": "2"}}) != named
    assert key(config={**config, "clips": [{"id": "x"}, {"id": "y"}],
                       "tracks": [*config["tracks"], {"id": "other"}]},
               assets={"beep": {"object_id": "1"}}) == named
    assert key(config={**config, "fps": 24}, assets={"beep": {"object_id": "1"}}) != named
    assert key(timeline="other", assets={"beep": {"object_id": "1"}}) != named


def test_undo_to_a_cancelled_check_admits_a_fresh_one_for_the_head(world):
    world.commit("edit-1")
    first = {row["clip"]: row for row in world.previews()}
    original = list(world.clips)
    _with_clip(world, _element_clip("scene-a", size=2))
    world.commit("edit-2")
    assert [row["status"] for row in world.previews()
            if row["task_id"] == first["scene-a"]["task_id"]] == ["cancelled"]
    world.clips = original
    world.commit("edit-3")
    live = _live_by_scope(world)
    current = live[("scene-a", "check")]
    assert current["task_id"] != first["scene-a"]["task_id"]
    assert current["admission_key"] != first["scene-a"]["admission_key"]
    assert _task_inputs(world, current["task_id"])["timeline_authority"]["parent_revision_id"] == _head_revision(world)
    # The redraw for size 2 is retired and the untouched clip never reran.
    assert live[("scene-b", "check")]["task_id"] == first["scene-b"]["task_id"]
    assert set(live) == {("scene-a", "check"), ("scene-b", "check")}
    # The fresh check settles into one copy for the head.
    _settle_checks(world, "7" * 64)
    copies = [row for row in _live_by_scope(world).values() if row["stage"] == "copy"]
    assert {row["clip"] for row in copies} == {"scene-a", "scene-b"}
    assert all(_task_inputs(world, row["task_id"])["timeline_authority"]["parent_revision_id"]
               == _head_revision(world) for row in copies if row["clip"] == "scene-a")


def test_undo_to_a_cancelled_copy_admits_a_fresh_attempt(world):
    world.commit("edit-1")
    original = list(world.clips)
    _settle_check(world, "8" * 64, key="settle-check")
    first_copy = next(row for row in world.previews() if row["stage"] == "copy")
    _with_clip(world, _element_clip(first_copy["clip"], size=2))
    world.commit("edit-2")
    assert [row["status"] for row in world.previews()
            if row["task_id"] == first_copy["task_id"]] == ["cancelled"]
    world.clips = original
    world.commit("edit-3")
    live = _live_by_scope(world)
    fresh = live[(first_copy["clip"], "check")]
    assert fresh["admission_key"] != first_copy["admission_key"]
    _settle_checks(world, "9" * 64)
    copies = [row for row in _live_by_scope(world).values()
              if row["clip"] == first_copy["clip"] and row["stage"] == "copy"]
    assert len(copies) == 1 and copies[0]["admission_key"] == fresh["admission_key"]


def test_identical_clips_in_two_timelines_are_separate_previews(world):
    world.service.create_timeline(world.project, "other", idempotency_key="timeline-other")
    world.commit("edit-main")
    world.commit("edit-other", timeline="other")
    main = {row["clip"]: row for row in world.previews(timeline_id="main")}
    other = {row["clip"]: row for row in world.previews(timeline_id="other")}
    assert set(main) == set(other) == {"scene-a", "scene-b"}
    assert {row["admission_key"] for row in main.values()}.isdisjoint(
        {row["admission_key"] for row in other.values()})
    assert world.task_count() == 4
    # An edit to one timeline retires nothing in the other.
    _with_clip(world, _element_clip("scene-a", size=2))
    world.commit("edit-other-2", timeline="other")
    assert {row["task_id"] for row in world.previews(timeline_id="main")} == {
        row["task_id"] for row in main.values()}
    assert set(_live_by_scope(world, "main")) == {("scene-a", "check"), ("scene-b", "check")}
    assert [row["status"] for row in world.previews(timeline_id="other")
            if row["task_id"] == other["scene-a"]["task_id"]] == ["cancelled"]
    # A settled check admits its copy only into its own timeline.
    claim = _settle_check(world, "a" * 64, key="settle-check")
    scope = _task_inputs(world, claim["task_id"])["timeline_authority"]["timeline_id"]
    copies = [row for row in world.previews() if row["stage"] == "copy"]
    assert [row["timeline_id"] for row in copies] == [scope]


def test_a_failed_check_is_retried_on_the_next_scheduling(world):
    world.commit("edit-1")
    first = {row["clip"]: row for row in world.previews()}
    claim = _claim(world.service, CLIP_CHECK_CAPABILITY)
    world.service.fail_attempt(claim["attempt_id"], {
        **{field: claim[field] for field in ("lease_id", "fence", "runtime_epoch")},
        "error": {"code": "executor_failed", "message": "cpu stand-in failure"}},
        idempotency_key="fail-check")
    failed = next(row for row in first.values() if row["task_id"] == claim["task_id"])
    assert not any(row["task_id"] == failed["task_id"] for row in _live_by_scope(world).values())
    _unrelated_media_edit(world, "beep")
    world.commit("edit-2")
    retried = _live_by_scope(world)[(failed["clip"], "check")]
    assert retried["task_id"] != failed["task_id"]
    assert retried["admission_key"] != failed["admission_key"]
    other = "scene-b" if failed["clip"] == "scene-a" else "scene-a"
    assert _live_by_scope(world)[(other, "check")]["task_id"] == first[other]["task_id"]
    # The retry settles into one copy.
    while (failed["clip"], "copy") not in _live_by_scope(world):
        pending = _claim(world.service, CLIP_CHECK_CAPABILITY)
        _settle(world.service, pending, _identity_output("b" * 64), key="s-" + pending["attempt_id"])
    assert _task_inputs(world, _live_by_scope(world)[(failed["clip"], "copy")]["task_id"])[
        "expected_identity"] == "b" * 64


def test_a_failed_copy_is_retried_without_touching_the_earlier_good_copy(world):
    world.commit("edit-1")
    _settle_check(world, "c" * 64, key="settle-check")
    copy_row = next(row for row in world.previews() if row["stage"] == "copy")
    failing = _claim(world.service, CLIP_COPY_CAPABILITY)
    assert failing["task_id"] == copy_row["task_id"]
    world.service.fail_attempt(failing["attempt_id"], {
        **{field: failing[field] for field in ("lease_id", "fence", "runtime_epoch")},
        "error": {"code": "executor_failed", "message": "cpu stand-in failure"}},
        idempotency_key="fail-copy")
    world.replay()
    fresh = _live_by_scope(world)[(copy_row["clip"], "check")]
    assert fresh["admission_key"] != copy_row["admission_key"]
    _settle_checks(world, "d" * 64)
    retried = _live_by_scope(world)[(copy_row["clip"], "copy")]
    assert retried["task_id"] != copy_row["task_id"]
    assert retried["admission_key"] == fresh["admission_key"]
    assert [row["status"] for row in world.previews() if row["task_id"] == copy_row["task_id"]] == ["failed"]


def test_browser_rendered_element_is_skipped_before_any_task_is_admitted(world):
    world.service.register_clip_hosts(preview=world.host, eligibility=_pack_runner_only)
    world.clips = [*world.clips, _remotion_clip("remotion-a")]
    assert world.commit("edit-1")["data"]["status"] == "accepted"
    assert {row["clip"] for row in world.previews()} == {"scene-a", "scene-b"}
    assert "remotion-a" not in {call["clip"] for call in world.host.calls}
    assert world.task_count() == 2


def test_clip_no_longer_eligible_retires_its_live_preview(world):
    world.commit("edit-1")
    first = {row["clip"]: row for row in world.previews()}
    world.service.register_clip_hosts(
        preview=world.host,
        eligibility=lambda *, clip, snapshot: clip["id"] != "scene-a")
    world.commit("edit-2")
    states = {row["task_id"]: row["status"] for row in world.previews()}
    assert states[first["scene-a"]["task_id"]] == "cancelled"
    assert states[first["scene-b"]["task_id"]] == "queued"
    assert set(_live_previews(world)) == {("scene-b", "check")}


def test_an_unresolvable_renderer_is_not_an_eligible_one(world):
    def resolver(*, clip, snapshot):
        if clip["id"] == "scene-a":
            raise LookupError("element is not in the registry")
        return "yes"

    world.service.register_clip_hosts(preview=world.host, eligibility=resolver)
    assert world.commit("edit-1")["data"]["status"] == "accepted"
    # An exception skips one clip; anything but an explicit True is also ineligible.
    assert world.previews() == []
    assert world.task_count() == 0
