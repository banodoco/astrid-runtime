"""Paired visual-seam status resolution cases, shared byte-for-byte with the App.

The App reads this same fixture (visualSeamStatusCases.test.ts) so both seam
implementations assert one recorded outcome for the same authored input.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from runtime_protocol.errors import ValidationError
from runtime_protocol.store import RealmStore
from runtime_protocol.visual_seam import admit_closure

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "conformance/fixtures/visual-seam-status-cases-v1.json"
REQUIRED = {
    "explicit-output-clip-on-a-guide-lane",
    "draft-clip-on-an-output-lane",
    "draft-occurrence",
    "colliding-guide-child-lane",
    "declared-renders-true-custom-lane",
}


def status_cases():
    return json.loads(FIXTURE.read_text())["cases"]


def test_status_fixture_covers_every_required_case():
    ids = [case["id"] for case in status_cases()]
    assert len(ids) == len(set(ids))
    assert REQUIRED <= set(ids)


@pytest.mark.parametrize("case", status_cases(), ids=lambda case: case["id"])
def test_seam_status_extent_and_export_agree(case):
    parent, child, expect = case["parent"], case["child"], case["expect"]
    parent, child = json.loads(json.dumps((parent, child)))
    if "parentStatuses" in case:
        parent["config"]["meta"] = {"astrid": {"statuses": case["parentStatuses"]}}
    authored = json.dumps(child, sort_keys=True)
    shots = {("s-0", "sr-0"): {"internal_timeline_revision_id": "ir-0"}}
    report, metadata = admit_closure(parent, shots, {"ir-0": {"payload": child}}, timeline_id="main", materialize=True)

    # Retained IDs, extent and diagnostics are the fixture's recorded outcome.
    assert [[s["path"][-1], s["startFrame"], s["endFrame"], s["primary"], s["coversFrame"]]
            for s in metadata["spans"]] == expect["spans"]
    assert metadata["occurrences"][-1]["rawEndFrame"] == expect["occurrenceEndFrame"]
    assert [[i["code"], i.get("startFrame"), i.get("endFrame")] for i in report["structuralIssues"]] == expect["issues"]

    # The seam's classification is exactly what the export boundary keeps.
    if "refused" in expect:
        with pytest.raises(ValidationError, match=expect["refused"]):
            RealmStore._project_output_timeline(metadata["render_config"], metadata["render_registry"])
    else:
        projected = RealmStore._project_output_timeline(metadata["render_config"], metadata["render_registry"])[0]
        assert [[c["id"], c["hold"]] for c in projected["clips"]] == expect["retained"]
    # Admission never rewrites the authored child.
    assert json.dumps(child, sort_keys=True) == authored
    assert report["blocked"] is bool(expect["issues"])
