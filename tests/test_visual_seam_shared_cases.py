from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from runtime_protocol.visual_seam import evaluate_closure

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "conformance/fixtures/visual-seam-cases-v1.json"


def test_shared_visual_seam_cases():
    cases = json.loads(FIXTURE.read_text())["cases"]
    assert len(cases) >= 6
    for case in cases:
        timeline = case["timeline"]
        config = {key: value for key, value in timeline.items() if key != "clips"}
        parent = {"config": config, "registry": {"assets": {}}, "clips": timeline["clips"], "occurrences": []}
        shots, internals = {}, {}
        if "occurrence" in case:
            occurrence = case["occurrence"]
            parent["clips"] = []
            parent["occurrences"] = [{
                "occurrence_id": occurrence["id"], "shot_id": "shared-shot", "shot_revision_id": "shared-rev",
                "placement": {"start_ms": occurrence["start_ms"]}, "duration_ms": occurrence["duration_ms"],
                "track": occurrence["track"], "speed": 1,
            }]
            shots = {("shared-shot", "shared-rev"): {"internal_timeline_revision_id": "shared-internal"}}
            internals = {"shared-internal": {"payload": timeline}}
        report, _ = evaluate_closure(parent, shots, internals, timeline_id="shared-case")
        actual = []
        for issue in report["structuralIssues"]:
            paths = issue.get("paths", [])
            actual.append({
                "code": issue["code"],
                "frame": issue.get("frame"),
                "clips": [path[-1] for path in paths],
            })
        assert actual == case["expected"], case["name"]
        expected_warnings = case.get("expectedWarnings")
        if expected_warnings is not None:
            assert sum(cue["kind"] == "activation" for cue in report["cues"]) == expected_warnings["activation"], case["name"]
            assert len(report["opaqueElements"]) == expected_warnings["opaque"], case["name"]


# RS1.11: use the same film fixture and declaration in all three repositories.
def _status_placement_case(renders=True):
    cases = json.loads(FIXTURE.with_name("shot-layering-v1.json").read_text())["cases"]
    source = next(case["input"] for case in cases if case["id"] == "film-picture-over-type")
    child = source["shot_revisions"][0]["internal_timeline_revision"]["timeline"]
    declaration = {"id": "x-final", "label": "Final", "colour": "#123456", "renders": renders, "description": "Final picture"}
    child["meta"] = {"astrid": {"statuses": [declaration]}}
    next(clip for clip in child["clips"] if clip["id"] == "vision-plate")["status"] = "x-final"
    original = source["occurrences"][0]
    repeated = copy.deepcopy(original)
    repeated.update(occurrence_id="occ-repeat", at_ms=40000, ordinal=1)
    for key in ("stable_deep_link", "output_identity"):
        repeated[key] = repeated[key].replace("occ-vision", "occ-repeat")
    source["occurrences"].append(repeated)
    return source, child, declaration


def _status_placement_projection(source):
    from runtime_protocol.visual_seam import normalize_closure

    config = source["parent_composition"]["config"]
    parent = {"config": config, "registry": config["registry"],
              "occurrences": [{**occurrence, "shot_revision_id": occurrence["revision_id"]}
                              for occurrence in source["occurrences"]]}
    shots = {(revision["shot_id"], revision["revision_id"]): {
        "internal_timeline_revision_id": revision["internal_timeline_revision"]["revision_id"], "payload": revision,
    } for revision in source["shot_revisions"]}
    internals = {revision["internal_timeline_revision"]["revision_id"]: {
        "payload": revision["internal_timeline_revision"]["timeline"],
    } for revision in source["shot_revisions"]}
    return normalize_closure(parent, shots, internals, timeline_id="film", materialize=True)


@pytest.mark.parametrize("renders", [True, False])
def test_child_status_declaration_survives_repeated_placement(renders):
    from runtime_protocol.store import RealmStore

    source, child, declaration = _status_placement_case(renders)
    parent = source["parent_composition"]["config"]
    parent["meta"] = {"astrid": {"retained": "parent"}, "other": {"value": 1}}
    before = copy.deepcopy(source)
    standalone, _ = RealmStore._project_output_timeline(child, {"assets": {}})
    expected = {clip["id"] for clip in standalone["clips"]}
    assert ("vision-plate" in expected) == renders
    projected = _status_placement_projection(source)
    config = projected["render_config"]
    assert config["meta"] == {"astrid": {"retained": "parent", "statuses": [declaration]}, "other": {"value": 1}}
    output, _ = RealmStore._project_output_timeline(config, projected["render_registry"])
    actual = {clip["id"] for clip in output["clips"]}
    for occurrence in ("occ-vision", "occ-repeat"):
        assert {clip_id.split(":", 1)[1] for clip_id in actual if clip_id.startswith(occurrence + ":")} == expected
    assert "clip-0" in actual
    assert source == before


@pytest.mark.parametrize("owner", ["parent", "sibling", "undeclared-parent"])
def test_child_status_declaration_conflicts_are_explicit(owner):
    from runtime_protocol.errors import ValidationError

    source, child, declaration = _status_placement_case()
    parent = source["parent_composition"]["config"]
    conflict = {**declaration, "renders": False}
    message = "conflicting timeline status declaration: x-final"
    if owner == "parent":
        parent["meta"] = {"astrid": {"statuses": [conflict]}}
    elif owner == "sibling":
        sibling = copy.deepcopy(source["shot_revisions"][0])
        sibling["revision_id"] = "vision-rev-2"
        sibling["internal_timeline_revision"]["revision_id"] = "vision-timeline-2"
        sibling["internal_timeline_revision"]["timeline"]["meta"]["astrid"]["statuses"] = [conflict]
        source["shot_revisions"].append(sibling)
        repeated = source["occurrences"][1]
        repeated["revision_id"] = "vision-rev-2"
        repeated["stable_deep_link"] = repeated["stable_deep_link"].replace("vision-rev-1", "vision-rev-2")
    else:
        parent["clips"][0]["status"] = "x-final"
        message = "conflicting timeline status ownership: x-final"
    before = copy.deepcopy(source)
    with pytest.raises(ValidationError, match=message):
        _status_placement_projection(source)
    assert source == before
