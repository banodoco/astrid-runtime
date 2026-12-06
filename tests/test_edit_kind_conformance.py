"""CC-13: real persisted edit-kind conformance, without rendering or fake receipts.

This initial matrix uses the two CC-7 shape inputs, imports real media and an
actual closure through Runtime, and builds recorded history through the real
Agent provider. Each row opens an independent copy of that admitted realm.
The App row captures on the very same persisted head; its wire bytes are
replayed without rewriting IDs, guards, order, or the idempotency key.

The committed JSON contains literal request recipes, not fabricated capture
or acceptance data. Runtime-assigned identities are bound at proof time.
Run in the integration lane with the exact Agent and App candidate checkouts;
no published pin is changed here. A missing checkout is a failure, not a skip.
"""
from __future__ import annotations

import copy
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import uuid
import wave
import zlib

import pytest

from runtime_protocol.service import RuntimeService
from runtime_protocol.store import RealmStore
from runtime_protocol.timeline_commit_provider import load_timeline_commit_provider
from tests.astrid_checkout import astrid_checkout
from test_timeline_clip_replacement import _media_bytes
from test_timeline_commit_integration import assert_json_equal

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "conformance/requests/cc13-edit-kinds.json"
MATRIX = json.loads(FIXTURE.read_bytes())
SEEDS = MATRIX["seeds"]
AGENT_ROWS = MATRIX["agent"]
ACTOR = "cc13-capture"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(op, select, args):
    return {"schema_version": 1, "op": op, "version": "1",
            "select": select, "args": copy.deepcopy(args)}


def bind(value, bindings):
    """Only explicit fixture slots may bind; never substitute a stale request."""
    if isinstance(value, dict):
        if set(value) == {"$bind"}:
            return copy.deepcopy(bindings[value["$bind"]])
        return {key: bind(item, bindings) for key, item in value.items()}
    if isinstance(value, list):
        return [bind(item, bindings) for item in value]
    return copy.deepcopy(value)


def item(rows, key, value):
    matches = [row for row in rows if row[key] == value]
    assert len(matches) == 1, (key, value, len(matches))
    return matches[0]


def png(rgb):
    # A complete, independently encoded RGB PNG (no GPU or fake digest).
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress((b"\0" + bytes(rgb) * 16) * 16))
            + chunk(b"IEND", b""))


def audio_bytes(serial, seconds):
    # Every distinct corpus audio source has distinct genuine PCM bytes.
    out = io.BytesIO()
    with wave.open(out, "wb") as stream:
        stream.setparams((1, 2, 8000, 0, "NONE", "not compressed"))
        stream.writeframes(struct.pack("<h", serial) + b"\0\0" * (8000 * seconds - 1))
    return out.getvalue()


def import_image(service, project, name, data):
    result = service.import_media(
        project, data, media_type="image/png", original_name=name + ".png",
        actor_id=ACTOR, duration_seconds=None, idempotency_key="cc13-managed-" + name,
    )["data"]
    pin = service.get_project_media_selection(project, {
        "asset": result["variant_id"], "generation_id": result["generation_id"],
        "variant_id": result["variant_id"],
    }, authorize=lambda: None)
    verified = service.get_project_verified_media(project, pin, authorize=lambda: None)
    assert pin["object_id"] == "sha256:" + sha(data)
    assert verified["selection"] == pin
    assert service.cas.path_for(pin["object_id"].removeprefix("sha256:")).read_bytes() == data
    return pin


class Route:
    """Actual service commit admission and stored closure/history; no fake port."""
    def __init__(self, root, project, timeline):
        self.service = RuntimeService(root)
        self.service.register_timeline_commit_provider(load_timeline_commit_provider("astrid"))
        self.project, self.timeline = project, timeline
        self.path = f"/v1/projects/{project}/timelines/{timeline}/commit"

    def head(self):
        value = self.service.get_project_timeline(self.project, self.timeline)
        return {"revision_id": value["head_revision_id"],
                "publication_id": value["head_publication_id"]}

    def document(self, revision=None):
        return self.service._timeline_commits()[0].revision_closure(
            self.project, self.timeline, revision or self.head()["revision_id"],
        )

    def history(self):
        cursor, entries, head = None, [], self.head()
        while True:
            page = self.service.list_timeline_commits(
                self.project, self.timeline, cursor=cursor, authorize=lambda: None,
            )
            assert page["head"] == head
            entries.extend(page["items"])
            cursor = page["next_cursor"]
            if cursor is None:
                break
        assert len({entry["publication_id"] for entry in entries}) == len(entries)
        return {"head": head, "items": entries, "next_cursor": None}

    def body(self, commands, label):
        base = self.head()
        return {
            "api_version": 1, "project_id": self.project, "timeline_id": self.timeline,
            "base_revision_id": base["revision_id"],
            "base_publication_id": base["publication_id"],
            "commands": copy.deepcopy(commands), "source": {"via": "python"},
            "label": label, "dry_run": False,
            "merge": "atomic" if any(call["op"] == "doc.patch" for call in commands) else "fields",
            "steps": [
                {"id": label + "-" + str(index), "label": label, "intent": label,
                 "tags": ["cc13"], "command_ordinals": [index],
                 "patch": copy.deepcopy(call["args"]["changes"]) if call["op"] == "doc.patch" else []}
                for index, call in enumerate(commands)
            ],
        }

    def commit(self, body, key):
        return self.service.commit_timeline(
            self.project, self.timeline, body, idempotency_key=key,
            publisher=ACTOR, invocation_path=self.path, authorize=lambda: None,
        )

    def assert_readback(self, response, body, key):
        data, receipt = response["data"], response["receipt"]
        assert data["status"] == "accepted", response
        assert receipt["command_kind"] == "timeline.commit"
        assert receipt["idempotency_key"] == key
        assert receipt["result"] == data
        assert data["base_revision_id"] == body["base_revision_id"]
        assert data["base_publication_id"] == body["base_publication_id"]
        assert data["previous_revision_id"] == body["base_revision_id"]
        assert data["previous_publication_id"] == body["base_publication_id"]
        assert data["publisher"] == ACTOR
        document = data["canonical_document"]
        revision = document["parent_revision"]["revision_id"]
        assert data["accepted_revision_id"] == revision
        assert data["document_digest"] == self.service._revision_digest(document)
        assert self.head() == {"revision_id": revision, "publication_id": receipt["receipt_id"]}
        assert_json_equal(self.document(revision), document)
        entry = item(self.history()["items"], "publication_id", receipt["receipt_id"])
        assert entry["receipt"] == receipt
        assert entry["intent"] == "recorded"
        assert entry["revision_id"] == revision
        assert entry["previous"] == {
            "revision_id": body["base_revision_id"], "publication_id": body["base_publication_id"],
        }
        assert entry["records"]["commands"]
        assert entry["steps"] == entry["records"]["steps"] == data["steps"]
        assert len(receipt["event_ids"]) == 1
        event = self.service.store.conn.execute(
            "SELECT kind, payload_json FROM timeline_events WHERE id=?", (receipt["event_ids"][0],),
        ).fetchone()
        assert event["kind"] == "timeline.commit.accepted"
        assert json.loads(event["payload_json"])["revision_id"] == revision
        parent = self.service.get_project_parent_composition_revision(self.project, self.timeline, revision)
        assert parent["payload"] == document["parent_revision"]["payload"]
        assert parent["content_digest"] == document["parent_revision"]["content_digest"]
        assert document["parent_revision"]["content_digest"] == self.service._revision_digest(parent["payload"])
        for family, table in (("shot_revisions", "shot_revisions"),
                              ("internal_timeline_revisions", "internal_timeline_revisions")):
            for image in document[family]:
                row = self.service.store.conn.execute(
                    f"SELECT payload_json FROM {table} WHERE id=?", (image["revision_id"],),
                ).fetchone()
                assert json.loads(row[0]) == image["payload"]
                assert image["content_digest"] == self.service._revision_digest(image["payload"])
        return document


def corpus_input(agent_root, seed):
    data = (agent_root / "tests/fixtures/long_lived" / (seed["id"] + ".json")).read_bytes()
    assert sha(data) == seed["sha256"]
    raw = json.loads(data)
    assert len(raw["parent_revision"]["payload"]["clips"]) == seed["parent_clips"]
    assert len(raw["shot_revisions"]) == seed["shots"]
    assert sum(len(image["payload"]["clips"]) for image in raw["internal_timeline_revisions"]) == seed["child_clips"]
    return raw


def import_seed(route, raw, seed):
    """Build a legitimate import request; the CC-7 JSON is not a stored head.

    Keep clip/shot counts, identities, order, source windows and distinct audio
    sources. The input's invented media hashes are all replaced with genuine
    ingested objects. A text clip, 30 fps/translation-only maps and no synthetic
    transcript anchor make this a supported test seed, not a claim of exact
    CC-7 closure bytes or historical transcript qualification.
    """
    service = route.service
    old_png, new_png = png((211, 31, 17)), png((17, 91, 211))
    old_image = import_image(service, route.project, "old-image", old_png)
    new_image = import_image(service, route.project, "new-image", new_png)
    assert old_image["object_id"] != new_image["object_id"]
    video = _media_bytes(duration=90, kind="video")
    media_ids, audio_ids, converted = set(), set(), {}
    audio_serial = 0

    def ingest(data, mime, key):
        expected = "sha256:" + sha(data)
        result = service.ingest(
            route.project, data, media_type=mime, original_name=key,
            expected_digest=expected, idempotency_key="cc13-ingest-" + key,
        )["data"]
        assert result["object_id"] == expected
        assert service.cas.path_for(expected[7:]).read_bytes() == data
        return expected

    video_id = ingest(video, "video/mp4", "video.mp4")
    output = {"resolution": "1280x720", "fps": 30, "file": "output.mp4",
              "background": None, "background_scale": None}

    def materialize(payload, *, child=False):
        nonlocal audio_serial
        assets = payload["registry"]["assets"]
        for alias, entry in assets.items():
            synthetic = entry["media_id"]
            kind = entry["type"]
            if kind == "image":
                # Both real image objects are present in the imported closure.
                # parent-001 and child-000-000 intentionally use the old one.
                object_id = new_image["object_id"] if alias == "root-003" else old_image["object_id"]
            elif kind == "video":
                object_id = video_id
                entry["duration"] = 90
            else:
                assert kind == "audio"
                seconds = 90 if child else 2
                if synthetic not in converted:
                    audio_serial += 1
                    converted[synthetic] = ingest(audio_bytes(audio_serial, seconds),
                                                  "audio/wav", f"audio-{audio_serial}.wav")
                object_id = converted[synthetic]
                audio_ids.add(object_id)
                entry["duration"] = seconds
            assert object_id != synthetic
            entry["media_id"] = object_id
            media_ids.add(object_id)
        tracks = payload["tracks"] if child else payload["config"]["tracks"]
        for track in tracks:
            if track["kind"] == "visual":
                track["app"] = {"scaleAppliesToPositionedClips": True, "clipPlacementVersion": 1}
        if child:
            payload["output"] = copy.deepcopy(output)

    parent = copy.deepcopy(raw["parent_revision"]["payload"])
    internals = copy.deepcopy(raw["internal_timeline_revisions"])
    shots = copy.deepcopy(raw["shot_revisions"])
    materialize(parent)
    for image in internals:
        materialize(image["payload"], child=True)
        # Import endpoint requires each internal revision to belong to the
        # destination timeline, not the corpus's synthetic source timeline ID.
        image["timeline_id"] = route.timeline
        image["content_digest"] = service._revision_digest(image["payload"])
    for image in shots:
        image["payload"].get("metadata", {}).pop("transcript_anchor", None)
        image["content_digest"] = service._revision_digest(image["payload"])
    for occurrence in parent["occurrences"]:
        occurrence["source_offset"] = 0
        occurrence["speed"] = 1
    parent["config"]["output"] = copy.deepcopy(output)
    rows = parent["clips"]
    item(rows, "id", "parent-001")["cc13_opaque"] = {"keep": [None, False]}
    text_index = next(i for i, row in enumerate(rows) if row["id"] == "parent-002")
    original_text_slot = rows[text_index]
    rows[text_index] = {"id": "parent-002", "track": "overlay",
                        "clipType": "text-card", "at": original_text_slot["at"],
                        "hold": 1, "params": {"content": "CC13 before"}}
    parent["config"]["clips"] = copy.deepcopy(rows)
    assert len(audio_ids) == seed["audio_sources"]
    manifest = {
        "shots": [{key: row[key] for key in ("shot_id", "revision_id", "internal_timeline_revision_id", "content_digest")}
                  for row in shots],
        "internal_timelines": [{key: row[key] for key in ("timeline_id", "revision_id", "content_digest")}
                               for row in internals],
        "media": [{"media_id": identity, "content_digest": identity} for identity in sorted(media_ids)],
    }
    publication = {
        "project_id": route.project, "timeline_id": route.timeline, "expected_head": None,
        "parent_revision_id": "cc13-import-" + seed["id"],
        "content_digest": service._revision_digest(parent),
        "parent_composition": parent,
        "internal_timeline_revisions": internals, "shot_revisions": shots,
        "dependency_manifest": manifest,
    }
    prepared = {
        "timeline_id": route.timeline, "name": "CC13 " + seed["id"],
        "publication": publication, "transcripts": [], "text_bindings": [],
        "differences": {"missing_effects": [], "different_effects": []},
        "source": {"via": "python"},
    }
    imported = service.import_timeline(route.project, prepared, idempotency_key="cc13-import")
    assert imported["data"]["accepted_revision_id"] == route.head()["revision_id"]
    assert imported["data"]["new_publication_id"] == route.head()["publication_id"]
    imported_document = route.document()
    assert_json_equal(imported_document["parent_revision"]["payload"], parent)
    assert len(imported_document["shot_revisions"]) == seed["shots"]
    assert sum(len(row["payload"]["clips"]) for row in imported_document["internal_timeline_revisions"]) == seed["child_clips"]
    assert {row["media_id"] for row in imported_document["dependency_manifest"]["media"]} == media_ids

    # Genuine recorded history, created only through the actual provider.
    history = route.history()["items"]
    assert len(history) == 1
    for ordinal in range(1, 4):
        call = command("track.set", "parent/track:overlay",
                       {"values": {"label": f"CC13 history {ordinal}"}, "clear": []})
        body = route.body([call], f"cc13-history-{ordinal}")
        result = route.commit(body, f"cc13-history-{ordinal}")
        route.assert_readback(result, body, f"cc13-history-{ordinal}")
        assert route.history()["items"][:-1] == history
        history = route.history()["items"]
    assert len(history) == 4
    return old_image, new_image


@pytest.fixture(scope="module")
def seed_states(tmp_path_factory):
    # The worker proof venue selects the exact Agent checkout. Fail visibly on
    # a stale stock pin; the CC-7 bytes and imported provider source are checked.
    agent_root = astrid_checkout()
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(agent_root))
        from astrid.sdk.timeline.commit import bundle_from_document, create_runtime_commit_service
        from astrid.sdk.timeline.commands import execute
        for function in (bundle_from_document, create_runtime_commit_service, execute):
            assert Path(inspect.getfile(function)).resolve().is_relative_to(agent_root.resolve())
        print("CC-13 Agent checkout:", agent_root, subprocess.check_output(
            ["git", "-C", str(agent_root), "rev-parse", "HEAD"], text=True).strip())
        print("CC-13 Runtime checkout:", ROOT, subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip())
        print("CC-13 request recipe SHA256:", sha(FIXTURE.read_bytes()))
        states = {}
        for seed in SEEDS:
            raw = corpus_input(agent_root, seed)
            root = tmp_path_factory.mktemp("cc13-" + seed["id"]) / "realm"
            RealmStore.initialize(root).close()
            # The project must exist before registering/importing the timeline.
            service = RuntimeService(root)
            try:
                project = service.create_project({"slug": "cc13", "name": "CC13"})["id"]
            finally:
                service.close()
            route = Route(root, project, "film-" + seed["id"])
            try:
                old_image, new_image = import_seed(route, raw, seed)
                before, history = route.document(), route.history()
                assert len(before["parent_revision"]["payload"]["clips"]) == seed["parent_clips"]
                assert history["items"][-1]["receipt"]["result"]["canonical_document"] == before
                states[seed["id"]] = {
                    "root": root, "project": project, "timeline": route.timeline,
                    "realm_id": route.service.realm["id"], "actor_id": ACTOR,
                    "before": before, "history": history, "old_image": old_image,
                    "new_image": new_image, "seed": seed,
                }
            finally:
                route.service.close()
        yield states


@pytest.fixture
def open_seed(seed_states, tmp_path):
    opened = []

    def open_one(seed_id):
        state = seed_states[seed_id]
        root = tmp_path / "realm"
        shutil.copytree(state["root"], root)
        route = Route(root, state["project"], state["timeline"])
        opened.append((route, root))
        assert route.service.realm["id"] == state["realm_id"]
        assert_json_equal(route.document(), state["before"])
        assert route.history() == state["history"]
        return state, route

    try:
        yield open_one
    finally:
        for route, root in opened:
            route.service.close()
            shutil.rmtree(root)


def request_bindings(state, route):
    parent = route.document()["parent_revision"]["payload"]
    registry = parent["registry"]["assets"]
    clips = parent["clips"]
    video = next(row for row in clips if registry.get(row.get("asset"), {}).get("type") == "video")
    return {
        "project_id": route.project, "timeline_id": route.timeline,
        **route.head(), "deleted_row": item(clips, "id", "parent-001"),
        "clip_order": [row["id"] for row in clips], "video_target": "parent/clip:" + video["id"],
        "old_image": state["old_image"], "new_image": state["new_image"],
        "new_image_alias": state["new_image"]["asset"],
    }


def _owner(document, select):
    if select == "parent" or select.startswith("parent/"):
        return document["parent_revision"]["payload"], None
    occurrence_id = select.split("/", 1)[0].removeprefix("occurrence:")
    occurrence = item(document["parent_revision"]["payload"]["occurrences"], "occurrence_id", occurrence_id)
    shot = item(document["shot_revisions"], "shot_id", occurrence["shot_id"])
    internal = item(document["internal_timeline_revisions"], "revision_id", shot["internal_timeline_revision_id"])
    return internal["payload"], (occurrence, shot, internal)


def _rows(payload, family, child):
    return payload[family] if child or family == "clips" else payload["config"][family]


def expected_payload(before, spec, call, verified_new=None):
    """Independent literal edit oracle; never use Agent execution as expected."""
    expected = copy.deepcopy(before)
    parent = expected["parent_revision"]["payload"]
    select = call["select"] or "parent"
    payload, child = _owner(expected, select)
    clips, tracks = _rows(payload, "clips", child), _rows(payload, "tracks", child)
    args, oracle = call["args"], spec["oracle"]
    if oracle == "parent-delete":
        clips.remove(item(clips, "id", select.rsplit(":", 1)[-1]))
    elif oracle == "clip-add":
        clips.append(copy.deepcopy(args["row"]))
    elif oracle == "track-create":
        tracks.append(copy.deepcopy(args["row"]))
    elif oracle == "shot-name":
        assert child is not None
        child[1]["payload"]["name"] = args["values"]["name"]
    elif oracle == "patch":
        change, = args["changes"]
        op, path = change["op"], change["path"]
        if op in ("set", "remove"):
            assert path[0] == "clips" and len(path) == 3
            row = item(clips, "id", path[1].removeprefix("id:"))
            if op == "set":
                assert path[2] not in row
                row[path[2]] = copy.deepcopy(change["value"])
            else:
                assert row.pop(path[2]) == change["before"]["value"]
        else:
            assert path == ["clips"]
            assert [row["id"] for row in clips] == change["order_before"]
            if op == "list.insert":
                row = copy.deepcopy(change["value"])
            else:
                row = item(clips, "id", change["id"])
                assert row == change["before"]["value"]
                clips.remove(row)
            if op != "list.remove":
                anchor = change["after_id"]
                index = 0 if anchor is None else clips.index(item(clips, "id", anchor)) + 1
                clips.insert(index, row)
    elif oracle == "add-media":
        clips.append(copy.deepcopy(args["row"]))
    else:
        collection = tracks if "/track:" in select else clips
        row = item(collection, "id", select.rsplit(":", 1)[-1])
        if oracle == "move":
            origin = 0 if child is None else child[0]["placement"]["start_ms"] / 1000
            row["at"] = args["on"] - origin
            row.setdefault("app", {}).setdefault("astrid", {}).update(fixed_start=True, **{"for": row["hold"]})
        elif oracle == "trim":
            row.update({"from": args["in_s"], "to": args["out_s"], "hold": args["out_s"] - args["in_s"]})
        elif oracle == "split":
            right = copy.deepcopy(row)
            elapsed = args["on"] - row["at"]
            right.update(id=args["right_id"], at=args["on"], hold=row["hold"] - elapsed)
            row["hold"] = elapsed
            clips.insert(clips.index(row) + 1, right)
        elif oracle in ("scalar", "params"):
            target = row if oracle == "scalar" else row["params"]
            target.update(copy.deepcopy(args["values"]))
            for key in args["clear"]:
                del target[key]
        elif oracle == "swap-media":
            row["asset"] = args["media"]["asset"]
        else:
            raise AssertionError("unimplemented independent oracle: " + oracle)
    if oracle in ("add-media", "swap-media"):
        pin = args["media"]
        assert verified_new["selection"] == pin
        entry = {"media_id": pin["object_id"], "type": "image",
                 "generationId": pin["generation_id"], "variantId": pin["variant_id"]}
        width, height = verified_new.get("width"), verified_new.get("height")
        if type(width) is int and type(height) is int and width > 0 and height > 0:
            entry["resolution"] = f"{width}x{height}"
        assert pin["asset"] not in payload["registry"]["assets"]
        payload["registry"]["assets"][pin["asset"]] = entry
    if child is None:
        assert before["parent_revision"]["payload"]["clips"] == before["parent_revision"]["payload"]["config"]["clips"]
        parent["config"]["clips"] = copy.deepcopy(parent["clips"])
    return expected, child


def assert_forward(route, before, actual, expected, child):
    """Compare every authored value. Bind only server-assigned revision IDs.

    Closure arrays are compared by exact revision identity (not incidental
    envelope array order). All payload arrays, including clips and occurrences,
    remain ordered and are compared without normalization.
    """
    digest = route.service._revision_digest
    parent = expected["parent_revision"]
    actual_parent = actual["parent_revision"]
    assert actual_parent["revision_id"] != before["parent_revision"]["revision_id"]
    parent["revision_id"] = actual_parent["revision_id"]
    if child is not None:
        occurrence, shot, internal = child
        actual_shot = item(actual["shot_revisions"], "shot_id", shot["shot_id"])
        actual_internal = item(actual["internal_timeline_revisions"], "revision_id",
                               actual_shot["internal_timeline_revision_id"])
        old_shot_id, old_internal_id = shot["revision_id"], internal["revision_id"]
        old_shot = item(before["shot_revisions"], "shot_id", shot["shot_id"])
        old_internal = item(before["internal_timeline_revisions"], "revision_id", old_internal_id)
        if internal["payload"] != old_internal["payload"]:
            assert actual_internal["revision_id"] != old_internal_id
        else:
            assert actual_internal["revision_id"] == old_internal_id
        internal["revision_id"] = actual_internal["revision_id"]
        internal["content_digest"] = digest(internal["payload"])
        shot["internal_timeline_revision_id"] = internal["revision_id"]
        shot["payload"]["internal_timeline_revision_id"] = internal["revision_id"]
        assert shot["payload"] != old_shot["payload"]
        assert actual_shot["revision_id"] != old_shot_id
        shot["revision_id"] = actual_shot["revision_id"]
        shot["content_digest"] = digest(shot["payload"])
        occurrence["shot_revision_id"] = shot["revision_id"]
        manifest = expected["dependency_manifest"]
        pin = item(manifest["shots"], "revision_id", old_shot_id)
        pin.update(revision_id=shot["revision_id"], internal_timeline_revision_id=internal["revision_id"],
                   content_digest=shot["content_digest"])
        pin = item(manifest["internal_timelines"], "revision_id", old_internal_id)
        pin.update(revision_id=internal["revision_id"], content_digest=internal["content_digest"])
    parent["content_digest"] = digest(parent["payload"])
    if child is None:
        assert_json_equal(actual, expected)
    else:
        # Exact identity/payload membership after verified replacement of the
        # selected physical images; don't discard any sibling or dependency.
        a, b = copy.deepcopy(actual), copy.deepcopy(expected)
        for document in (a, b):
            for family in ("shot_revisions", "internal_timeline_revisions"):
                document[family].sort(key=lambda row: row["revision_id"])
            for family in ("shots", "internal_timelines"):
                document["dependency_manifest"][family].sort(key=lambda row: row["revision_id"])
        assert_json_equal(a, b)


def accepted_and_undone(route, before, body, key, expected, child=None):
    history_before = route.history()["items"]
    exact_body = copy.deepcopy(body)
    accepted = route.commit(body, key)
    after = route.assert_readback(accepted, body, key)
    assert_forward(route, before, after, expected, child)
    assert body == exact_body
    history_after = route.history()["items"]
    assert history_after[:-1] == history_before
    assert history_after[-1]["publication_id"] == accepted["receipt"]["receipt_id"]
    # Retry exact bytes with the same key; history and durable receipt cannot
    # advance. Then invert that actual accepted publication, never an invented ID.
    assert route.commit(body, key) == accepted
    assert route.history()["items"] == history_after
    inverse = command("timeline.inverse", None, {"publications": [accepted["receipt"]["receipt_id"]]})
    undo = route.body([inverse], key + "-undo")
    undone = route.commit(undo, key + "-undo")
    restored = route.assert_readback(undone, undo, key + "-undo")
    assert_json_equal(restored, before)
    assert route.history()["items"][:-1] == history_after
    assert route.history()["items"][-1]["records"]["undo_of"] == [accepted["receipt"]["receipt_id"]]
    assert_json_equal(route.document(), before)


@pytest.mark.parametrize("seed", SEEDS, ids=lambda seed: seed["id"])
@pytest.mark.parametrize("spec", AGENT_ROWS, ids=lambda row: row["id"])
def test_agent_edit_kind_real_route(open_seed, seed, spec):
    from astrid.sdk.timeline.commit import bundle_from_document
    from astrid.sdk.timeline.commands import execute

    state, route = open_seed(seed["id"])
    before = route.document()
    bound = bind(spec["command"], request_bindings(state, route))
    verified = [route.service.get_project_verified_media(route.project, pin, authorize=lambda: None)
                for pin in (state["old_image"], state["new_image"])]
    # Only the literal input and independent oracle come from the fixture.
    # Native capture is the actual Agent executor, not a mocked provider.
    calls = [bound] if bound["op"] == "doc.patch" else execute(
        bundle_from_document(before), [bound], verified_media=verified,
    ).commands
    expected, child = expected_payload(before, spec, bound, verified[1])
    body = route.body(calls, spec["id"])
    accepted_and_undone(route, before, body, spec["id"], expected, child)


@pytest.fixture(scope="module")
def captured_app(seed_states, tmp_path_factory):
    # The manager's proof-only checkout may be placed beside this Runtime
    # checkout; the stock worker wrapper intentionally clears arbitrary env.
    app = Path(os.environ.get("CC13_APP_CHECKOUT") or ROOT.parent / "astrid-app").resolve()
    assert (app / "src/tools/video-editor/commands/editKinds.test.ts").is_file(), (
        "exact CC-13 App checkout required at " + str(app))
    assert (app / "node_modules").is_dir(), "CC-13 needs the already prepared App environment"
    print("CC-13 App checkout:", app, subprocess.check_output(
        ["git", "-C", str(app), "rev-parse", "HEAD"], text=True).strip())
    scratch = tmp_path_factory.mktemp("cc13-app")
    seed_file, captured_file = scratch / "persisted-seeds.json", scratch / "captured-requests.json"
    seed_file.write_text(json.dumps({"schema_version": 1, "seeds": [
        {"id": seed["id"], "corpus_sha256": seed["sha256"], "before": seed_states[seed["id"]]["before"],
         "realm_id": seed_states[seed["id"]]["realm_id"], "actor_id": seed_states[seed["id"]]["actor_id"],
         "head": seed_states[seed["id"]]["history"]["head"], "history": seed_states[seed["id"]]["history"]}
        for seed in SEEDS
    ]}), encoding="utf-8")
    env = os.environ.copy()
    env.pop("CC13_REQUEST_FIXTURE", None)
    env.update(CC13_CORPUS_DIR=str(astrid_checkout() / "tests/fixtures/long_lived"),
               CC13_PERSISTED_INPUT=str(seed_file), CC13_CAPTURE_OUTPUT=str(captured_file))
    subprocess.run(
        ["npm", "run", "test:app", "--", "src/tools/video-editor/commands/editKinds.test.ts"],
        cwd=app, env=env, check=True,
    )
    raw = captured_file.read_bytes()
    print("CC-13 persisted-input capture SHA256:", sha(raw))
    result = json.loads(raw)
    assert result["schema_version"] == 1
    assert [row["id"] for row in result["rows"]] == [seed["id"] + ":parent-delete" for seed in SEEDS]
    return result["rows"]


@pytest.mark.parametrize("seed", SEEDS, ids=lambda seed: seed["id"])
def test_app_mounted_parent_delete_real_route(open_seed, captured_app, seed):
    state, route = open_seed(seed["id"])
    row = item(captured_app, "id", seed["id"] + ":parent-delete")
    assert row["capture_basis_kind"] == "runtime-persisted"
    assert row["corpus_sha256"] == seed["sha256"]
    assert row["parent_clip_count"] == seed["parent_clips"]
    before = route.document()
    assert_json_equal(row["before"], before)
    # Bind the template from the real persisted seed and the captured step ID.
    # The original captured request body and key are sent unchanged.
    body = json.loads(row["request_body"])
    step_id = body["steps"][0]["id"]
    assert str(uuid.UUID(step_id)) == step_id
    bindings = request_bindings(state, route)
    bindings["step_id"] = step_id
    spec, = MATRIX["app"]
    assert spec["id"] == "parent-delete"
    assert_json_equal(body, bind(spec["request"], bindings))
    assert isinstance(row["idempotency_key"], str) and row["idempotency_key"]
    expected, child = expected_payload(before, {"oracle": "patch"}, body["commands"][0])
    assert child is None
    # App's optimistic document must equal the independent complete edit
    # oracle, before any server-generated revision/digest is supplied.
    assert_json_equal(row["after"], expected)
    accepted_and_undone(route, before, body, row["idempotency_key"], expected, child)


def test_cc13_fixture_inventory():
    assert MATRIX["schema_version"] == 1
    assert MATRIX["kind"] == "cc13-bound-request-recipes"
    assert [(row["parent_clips"], row["child_clips"], row["shots"]) for row in SEEDS] == [
        (300, 14, 7), (616, 188, 49),
    ]
    assert len({row["id"] for row in AGENT_ROWS}) == len(AGENT_ROWS) == 20
    assert {change["op"] for row in AGENT_ROWS if row["command"]["op"] == "doc.patch"
            for change in row["command"]["args"]["changes"]} == {
        "set", "remove", "list.insert", "list.remove", "list.move",
    }
    assert [row["id"] for row in MATRIX["app"]] == ["parent-delete"]
