"""Open timeline status: built-ins and x- custom values validate; role and unknown values do not."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator, Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "contract/schemas/timeline-config.schema.json").read_text(encoding="utf-8"))
BUILTIN = ["output", "reference", "previs", "guide", "draft"]


def _errors(config):
    return list(Draft7Validator(SCHEMA).iter_errors(config))


def _config(track=None, clip=None):
    return {
        "tracks": [{"id": "v1", "kind": "visual", "label": "Video", **(track or {})}],
        "clips": [{"id": "c1", "at": 0, "track": "v1", **(clip or {})}],
    }


def test_absent_status_is_valid_and_has_no_default():
    assert not _errors(_config())
    assert "default" not in SCHEMA["properties"]["tracks"]["items"]["properties"]["status"]
    assert "default" not in SCHEMA["definitions"]["TimelineStatus"]
    assert "default" not in SCHEMA["definitions"]["TimelineClip"]["properties"]["status"]


@pytest.mark.parametrize("status", BUILTIN + ["x-temp-vo", "x-a", "x-1-2"])
def test_builtin_and_custom_statuses_validate_on_tracks_and_clips(status):
    assert not _errors(_config(track={"status": status}))
    assert not _errors(_config(clip={"status": status}))
    assert not _errors(_config(track={"status": status}, clip={"status": status}))


@pytest.mark.parametrize("bad", ["source", "bogus", "temp-vo", "X-upper", "x-", "x--", "x-Caps", "x-a_b", "x-a b", "", "Output", None, 3, ["output"]])
def test_unprefixed_unknown_and_malformed_statuses_are_refused(bad):
    assert _errors(_config(track={"status": bad}))
    assert _errors(_config(clip={"status": bad}))


@pytest.mark.parametrize("legacy", ["output", "source", "reference", "draft", "x-temp-vo"])
def test_legacy_role_is_refused_without_alias(legacy):
    assert _errors(_config(track={"role": legacy}))
    assert _errors(_config(clip={"role": legacy}))
    assert "role" not in SCHEMA["properties"]["tracks"]["items"]["properties"]
    assert "role" not in SCHEMA["definitions"]["TimelineClip"]["properties"]


def test_raw_composition_schema_refuses_role_and_checks_status():
    schema = json.loads((ROOT / "contract/schemas/shot-composition.json").read_text(encoding="utf-8"))
    for name in ("RawTrack", "RawClip", "Occurrence"):
        assert schema["$defs"][name]["properties"]["role"] is False
        assert schema["$defs"][name]["properties"]["status"] == {
            "$ref": "timeline-config.schema.json#/definitions/TimelineStatus"
        }


def test_runtime_row_validator_matches_schema():
    from runtime_protocol.errors import ValidationError
    from runtime_protocol.timeline_status import validate_row_status

    for status in BUILTIN + ["x-temp-vo"]:
        validate_row_status({"id": "t", "status": status}, "track")
    validate_row_status({"id": "t"}, "clip")
    for row in ({"role": "output"}, {"role": "source"}, {"status": "bogus"}, {"status": "x-"}):
        with pytest.raises(ValidationError):
            validate_row_status(copy.deepcopy(row), "track")


def _occurrence_parent(fields):
    occurrence = {
        "occurrence_id": "occ-1",
        "shot_id": "shot-1",
        "shot_revision_id": "shot-rev-1",
        "placement": {"at": 0},
        "duration_ms": 1000,
        "track": "v1",
        **fields,
    }
    return {"config": {}, "registry": {}, "clips": [], "occurrences": [occurrence]}


def _composition_errors(parent):
    schema = json.loads((ROOT / "contract/schemas/shot-composition.json").read_text(encoding="utf-8"))
    registry = Registry().with_resource(
        "https://astrid.haus/workspace/v1/schemas/timeline-config.schema.json",
        Resource.from_contents(SCHEMA),
    )
    publication = {
        "project_id": "project-1",
        "timeline_id": "main",
        "expected_head": None,
        "parent_composition": parent,
    }
    return list(Draft202012Validator(schema, registry=registry).iter_errors(publication))


@pytest.mark.parametrize("fields", [{}] + [{"status": status} for status in BUILTIN + ["x-temp-vo"]])
def test_occurrence_status_validates_and_is_preserved(fields):
    from runtime_protocol.service import RuntimeService

    parent = _occurrence_parent(fields)
    assert not _composition_errors(parent)
    assert RuntimeService._complete_parent_payload(parent) == parent


@pytest.mark.parametrize("fields", [
    {"status": "bogus"},
    {"status": "source"},
    {"status": "x-"},
    {"status": None},
    {"role": "source"},
    {"role": "output", "status": "output"},
])
def test_occurrence_status_and_role_are_refused(fields):
    from runtime_protocol.errors import ValidationError
    from runtime_protocol.service import RuntimeService

    parent = _occurrence_parent(fields)
    errors = _composition_errors(parent)
    assert errors
    assert any(list(error.absolute_path)[:3] == ["parent_composition", "occurrences", 0] for error in errors)
    with pytest.raises(ValidationError, match=r"timeline occurrence (status|role)"):
        RuntimeService._complete_parent_payload(parent)


@pytest.mark.parametrize("fields", [{}] + [{"status": status} for status in BUILTIN + ["x-temp-vo"]])
def test_commit_parent_composition_accepts_occurrence_status(fields):
    # The legacy publishParentComposition route is retired at this base.
    # The installed commit schema is the live Runtime validation boundary.
    from runtime_protocol.timeline_commit_validation import validate_commit_value

    validate_commit_value(_occurrence_parent(fields), "ParentComposition")


@pytest.mark.parametrize("fields", [{"status": "bogus"}, {"role": "source"}])
def test_commit_parent_composition_refuses_invalid_occurrence(fields):
    from runtime_protocol.errors import ValidationError
    from runtime_protocol.timeline_commit_validation import validate_commit_value

    with pytest.raises(ValidationError, match="invalid ParentComposition"):
        validate_commit_value(_occurrence_parent(fields), "ParentComposition")


def test_contract_digests_are_regenerated():
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/artifact_manifest.py"), "--check"],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr
