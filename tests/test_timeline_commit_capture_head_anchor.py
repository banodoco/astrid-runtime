"""Focused checks for the head-anchored dependency pin in the private capture carrier.

`AG-B16b` C53: an `update_parent_element` flight whose capture was prepared at the request
base is landed after the review head moves.  The command record's `dependencies` pin names the
evaluated head's own parent image, so that pin legitimately differs between the original
(request base) and landing (moved head) executions of one authenticated rebase even though the
command identity is unchanged.  `_capture_records` normalises exactly that per-side anchor and
must still refuse every other difference.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from runtime_protocol import timeline_commit_auth as auth
from runtime_protocol.timeline_commit import CommitRejected

_FIXTURE = Path(__file__).parent / "fixtures/timeline_sequential_capture.json"

SIDE_HEAD = ("authoring-parent-revision-original-side", "digest-original-side")
PREPARED_HEAD = ("authoring-parent-revision-landing-side", "digest-landing-side")
FOREIGN_HEAD = ("authoring-parent-revision-unrelated", "digest-unrelated")


def _fixture():
    return json.loads(_FIXTURE.read_text())


def _pin(head):
    return {"revision_id": head[0], "content_digest": head[1]}


def _records_with_dependency(records, head):
    """A schema-valid Recorder whose first command pins ``head``'s parent image."""
    records = copy.deepcopy(records)
    records["commands"][0]["dependencies"] = [
        {"key": "scalar.images", "kind": "media", "pin": {"parent": _pin(head)}, "policy": "exact"},
    ]
    return records


def test_capture_head_anchored_flattens_only_its_own_head():
    own = _pin(SIDE_HEAD)
    foreign = _pin(FOREIGN_HEAD)
    anchor = {"revision_id": auth._CAPTURE_HEAD_ANCHOR, "content_digest": auth._CAPTURE_HEAD_ANCHOR}
    assert auth._capture_head_anchored({"parent": own}, SIDE_HEAD) == {"parent": anchor}
    assert auth._capture_head_anchored({"parent": foreign}, SIDE_HEAD) == {"parent": foreign}
    assert auth._capture_head_anchored([own, {"nested": [foreign]}], SIDE_HEAD) == [anchor, {"nested": [foreign]}]


def test_capture_records_accepts_a_per_side_head_anchored_dependency_pin():
    data = _fixture()
    prepared = _records_with_dependency(data["prepared"]["records"], PREPARED_HEAD)
    records = _records_with_dependency(data["prepared"]["records"], SIDE_HEAD)
    auth._capture_records(records, prepared, data["request"], SIDE_HEAD, PREPARED_HEAD)


def test_capture_records_refuses_a_dependency_pin_naming_another_revision():
    data = _fixture()
    prepared = _records_with_dependency(data["prepared"]["records"], PREPARED_HEAD)
    records = _records_with_dependency(data["prepared"]["records"], FOREIGN_HEAD)
    with pytest.raises(CommitRejected):
        auth._capture_records(records, prepared, data["request"], SIDE_HEAD, PREPARED_HEAD)


def test_capture_records_refuses_a_record_difference_outside_dependencies():
    data = _fixture()
    prepared = _records_with_dependency(data["prepared"]["records"], PREPARED_HEAD)
    records = _records_with_dependency(data["prepared"]["records"], SIDE_HEAD)
    records["commands"][0]["reads"] = []
    with pytest.raises(CommitRejected):
        auth._capture_records(records, prepared, data["request"], SIDE_HEAD, PREPARED_HEAD)
