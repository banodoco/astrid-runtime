"""Plan 126 RS1.9: Runtime and the Agent keep the same clips for one document.

Each case in the shared fixture is projected by Runtime's output boundary and
by the Agent's export projection. Both must keep the fixture's clip ids, or
both must refuse the document.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from runtime_protocol.errors import ValidationError
from runtime_protocol.store import RealmStore

FIXTURE = Path(__file__).with_name("fixtures") / "timeline_status_declaration_parity.json"


def _cases():
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    for case in fixture["cases"]:
        meta = None if case["declarations"] is None else {"astrid": {"statuses": copy.deepcopy(case["declarations"])}}
        yield meta, case


def _timeline(meta):
    timeline = copy.deepcopy(json.loads(FIXTURE.read_text(encoding="utf-8"))["document"])
    if meta is not None:
        timeline["meta"] = meta
    return timeline


def _runtime_kept(timeline):
    projected, _ = RealmStore._project_output_timeline(timeline, {"assets": {}})
    return [clip["id"] for clip in projected["clips"]]


def _agent_kept(timeline):
    from astrid.core.timeline.banodoco_composer import Timeline

    return [clip["id"] for clip in Timeline(timeline).for_render().to_json_data()["clips"]]


def _outcome(project, timeline):
    """The kept clip ids, or None when the projection refuses the document.

    The Agent export boundary refuses a malformed declaration with ValueError.
    """
    try:
        return project(timeline)
    except (ValidationError, ValueError):
        return None


def _require_status_vocabulary(astrid_importable):
    """Fail, with the cause, when the paired Agent predates the open status vocabulary.

    Runtime's focused proof pairs the Agent at ``tests/astrid-agent.pin``; a
    revision from before the vocabulary refuses every clip carrying ``status``
    at the schema, so agreement with it cannot be measured.
    """
    try:
        from astrid.core.timeline import status_vocabulary
    except ImportError:
        status_vocabulary = None
    assert status_vocabulary is not None and hasattr(status_vocabulary, "load_status_vocabulary"), (
        f"the Agent checkout at {astrid_importable} predates the open timeline status "
        "vocabulary and cannot be the parity partner; move tests/astrid-agent.pin "
        "forward to an Agent revision that has it"
    )


@pytest.mark.parametrize("meta,case", list(_cases()), ids=[case["id"] for _, case in _cases()])
def test_runtime_keeps_the_fixture_clips(meta, case):
    kept = _outcome(_runtime_kept, _timeline(meta))
    if case.get("refused"):
        assert kept is None, "Runtime must refuse the malformed declaration"
    else:
        assert kept == case["kept"]
    # RS1.7 is unchanged: rendering permission comes only from the document.
    assert _outcome(_runtime_kept, _timeline(None)) == ["output-clip"]


def test_runtime_and_agent_agree_on_every_case(astrid_importable):
    _require_status_vocabulary(astrid_importable)
    for meta, case in _cases():
        timeline = _timeline(meta)
        runtime = _outcome(_runtime_kept, timeline)
        agent = _outcome(_agent_kept, timeline)
        assert (runtime is None) == (agent is None), (case["id"], runtime, agent)
        assert runtime == agent, case["id"]
