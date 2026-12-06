"""Open timeline status: built-ins and x- custom values validate; role and unknown values do not."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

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
    for name in ("RawTrack", "RawClip"):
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


def test_contract_digests_are_regenerated():
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/artifact_manifest.py"), "--check"],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr
