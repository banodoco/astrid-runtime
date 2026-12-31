"""The Runtime's own proof of the update helper protocol (Plan 30 UR-16a).

These tests check the JSON Schema in ``astrid_runtime.helper_protocol`` against
the Runtime reader (``astrid_runtime.update``) and the pinned Agent helper
(``astrid.installer.update_job``). The Agent repository proves the replies its
helper prints; this file proves the requests the Runtime sends and the replies
its own checks read.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from jsonschema import Draft202012Validator
import pytest

from astrid_runtime import helper_protocol as protocol
from astrid_runtime import update
from tests.astrid_checkout import astrid_checkout
from tests.test_update_jobs import _admission_fixture


def _generic_failure(action):
    """The Runtime's own reason when a failed reply is not a reason it keeps."""
    return "update-record-failed" if action == "accept" else "inputs-unavailable"


def test_schema_is_a_json_schema_outside_the_contract():
    Draft202012Validator.check_schema(protocol.SCHEMA)
    assert json.loads(json.dumps(protocol.SCHEMA)) == protocol.SCHEMA
    assert protocol.SCHEMA["$schema"] == protocol.DIALECT
    assert protocol.SCHEMA["$id"] == protocol.SCHEMA_ID
    assert not protocol.SCHEMA_ID.startswith("https://astrid.haus/workspace/")
    assert Path(protocol.__file__).resolve().parent.name == "astrid_runtime"

    from generators.generate import contract_digest
    from runtime_protocol.contract_metadata import SCHEMA_DIGEST

    assert contract_digest() == SCHEMA_DIGEST
    contract = Path(__file__).resolve().parents[1] / "contract"
    for path in contract.rglob("*"):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert protocol.SCHEMA_ID not in text
        assert "helper-protocol" not in text


def _reasons(base):
    """`base`'s refusal reason and every subclass's: what the helper answers with exit 1."""
    reasons, pending = set(), [base]
    while pending:
        cls = pending.pop()
        reasons.add(cls.reason)
        pending.extend(cls.__subclasses__())
    return reasons


def test_enums_match_the_runtime_reader_and_the_pinned_helper(astrid_importable):
    from astrid.installer import update_job as agent

    assert set(protocol.RUNTIME_ACTIONS) == update._SELF_UPDATE_ACTIONS
    assert protocol.HELPER_ACTIONS == agent.SUPPORTED_ACTIONS
    assert set(protocol.JOB_STATES) == agent.JOB_STATES
    assert protocol.JOB_FORMAT == agent.JOB_FORMAT
    assert set(update._STATUS_REASONS) <= set(protocol.REFUSAL_REASONS)
    assert set(protocol.ROUTE_DISPOSITIONS) == agent._ROUTE_DISPOSITIONS
    assert set(protocol.ATTEMPT_PHASES) == agent._ATTEMPT_PHASES
    assert set(protocol.ATTEMPT_SUBMITS) == agent._ATTEMPT_SUBMITS
    # Every reason the pinned helper refuses with, and both it reports as unavailable.
    assert (_reasons(agent._BusyRefusal) | _reasons(agent._UnsupportedServiceManager)
            == set(protocol.REFUSAL_REASONS))
    assert _reasons(agent._UnsupportedServiceManager) == set(protocol.UNAVAILABLE_REASONS)


def test_module_loads_by_path_without_the_runtime_package(tmp_path):
    # The Agent repository loads this one file by path (see the module docstring), so the module
    # must import nothing from the rest of astrid_runtime.
    copy = tmp_path / "helper_protocol.py"
    copy.write_bytes(Path(protocol.__file__).read_bytes())
    spec = importlib.util.spec_from_file_location("helper_protocol_by_path", copy)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module.validate_reply("availability", {"available": True}) == protocol.RESULT
    assert module.reply_kind("launch", {"available": True}) == protocol.MALFORMED


def _canned_reply(payload):
    """A successful helper reply for one Runtime request, on the real wire path."""
    action = payload.get("action", "prepare")
    if action == "availability":
        return {"available": True, "actions": list(protocol.HELPER_ACTIONS)}
    if action == "reconcile":
        return {"disposition": "prepare-new"}
    if action == "prepare":
        directory = Path(payload["directory"])
        directory.mkdir(exist_ok=True)
        manifest, bootstrap = directory / "manifest", directory / "bootstrap"
        manifest.write_bytes(b'{"release":5}')
        bootstrap.write_bytes(b"bootstrap")
        update.platform.owner_only(manifest)
        update.platform.owner_only(bootstrap)
        return {"manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                "bootstrap_sha256": hashlib.sha256(bootstrap.read_bytes()).hexdigest(), "release": 5}
    if action == "accept":
        return {"format": protocol.JOB_FORMAT, "operation_id": payload["operation_id"], "state": "accepted"}
    if action == "launch":
        return {"format": protocol.JOB_FORMAT, "operation_id": payload["operation_id"],
                "state": "active", "launch_status": "acknowledged"}
    raise AssertionError("unexpected action " + repr(action))


def test_every_request_the_runtime_sends_is_in_the_schema(tmp_path, monkeypatch):
    admission, _accepted, _prepared = _admission_fixture(tmp_path, monkeypatch, None)
    real = admission._helper
    recorded = []

    def recording_helper(python, agent, runtime, payload, **kwargs):
        recorded.append(payload)
        if payload.get("action") == "availability":
            return {"available": True, "actions": list(protocol.HELPER_ACTIONS)}
        if payload.get("action") == "launch":
            return {"format": protocol.JOB_FORMAT, "operation_id": payload["operation_id"],
                    "state": "active", "launch_status": "acknowledged"}
        return real(python, agent, runtime, payload, **kwargs)

    admission._helper = recording_helper
    admission.request()
    admission._probe_availability(Path("/python"), Path("/agent"), Path("/runtime"))

    actions = [protocol.validate_request(json.loads(json.dumps(payload))) for payload in recorded]
    assert set(actions) == set(protocol.RUNTIME_ACTIONS)

    # The real wire path: the Runtime's own _helper writes JSON to the helper's stdin.
    admission._helper = update.UpdateAdmission._helper.__get__(admission)
    wire = []

    def fake_run(_argv, **kwargs):
        payload = json.loads(kwargs["input"])
        action = payload.get("action", "prepare")
        wire.append((action, kwargs["input"]))
        return subprocess.CompletedProcess([], 0, json.dumps(_canned_reply(payload)), "")

    monkeypatch.setattr(update.subprocess, "run", fake_run)
    admission.request()
    admission._probe_availability(Path("/python"), Path("/agent"), Path("/runtime"))

    assert {action for action, _ in wire} == set(protocol.RUNTIME_ACTIONS)
    for action, payload in wire:
        assert protocol.validate_request(json.loads(payload)) == action


def _availability_cases():
    actions = list(protocol.HELPER_ACTIONS)
    observed = {"operation_id": "a" * 32, "state": "failed", "message": "Worker exited 2.",
                "persisted": False, "worker_exit_code": 2}
    return [
        pytest.param({"available": True, "actions": actions}, protocol.RESULT, True, id="available"),
        pytest.param({"available": False, "reason": "unsupported-service-manager", "actions": actions},
                     protocol.RESULT, True, id="unavailable"),
        pytest.param({"available": True, "actions": actions, "observed_job": observed},
                     protocol.RESULT, True, id="observed-job"),
        pytest.param({"available": "yes"}, protocol.MALFORMED, False, id="non-bool-string"),
        pytest.param({}, protocol.MALFORMED, False, id="missing-available"),
        pytest.param({"available": 1}, protocol.MALFORMED, False, id="non-bool-int"),
        pytest.param({"available": True, "actions": "accept"}, protocol.MALFORMED, True, id="bad-actions"),
    ]


@pytest.mark.parametrize("reply, kind, settled", _availability_cases())
def test_availability_replies_read_the_same_on_both_sides(reply, kind, settled):
    admission = update.UpdateAdmission(SimpleNamespace())
    admission._helper = lambda *_args: reply

    assert protocol.reply_kind("availability", reply) == kind
    answer, got_settled = admission._probe_availability(Path("/python"), Path("/agent"), Path("/runtime"))
    assert got_settled is settled
    if kind == protocol.RESULT:
        assert answer["available"] == reply["available"]
        assert answer["self_update"] == (set(protocol.RUNTIME_ACTIONS) <= set(reply.get("actions") or []))
        if "observed_job" in reply:
            assert answer["observed_job"] == reply["observed_job"]
        else:
            assert "observed_job" not in answer
    elif reply.get("available") is True:
        # The reader is deliberately more lenient than the schema: a malformed `actions`
        # still settles as available, only self_update is lost.
        assert answer == {"available": True, "self_update": False}
    else:
        assert answer == {"available": False}


WITHHELD_REFUSAL = {"state": "recovery-needed", "reason": "acknowledgement-unknown", "message": "x",
                    "disposition": "acknowledgement-unknown", "blocker": "held",
                    "operation_id": "a" * 32, "next_action": "observe"}


def _failed_cases():
    cases = []
    for reason in sorted(update._STATUS_REASONS):
        reply = {"reason": reason, "message": "no"}
        cases.append(pytest.param(reply, json.dumps(reply), protocol.REFUSED, reason, id="refusal-" + reason))
    cases.append(pytest.param(WITHHELD_REFUSAL, json.dumps(WITHHELD_REFUSAL), protocol.UNKNOWN, None, id="withheld"))
    unknown = {"reason": "brand-new", "message": "x"}
    cases.append(pytest.param(unknown, json.dumps(unknown), protocol.MALFORMED, None, id="unknown-reason"))
    # The Runtime keeps a reason it knows even when the message is missing, so the schema is
    # stricter than the reader here: the reply is malformed yet still refuses with "busy".
    cases.append(pytest.param({"reason": "busy"}, json.dumps({"reason": "busy"}), protocol.MALFORMED, "busy",
                              id="missing-message"))
    cases.append(pytest.param("[]", "[]", protocol.MALFORMED, None, id="json-array"))
    cases.append(pytest.param("not json", "not json", protocol.MALFORMED, None, id="invalid-json"))
    return cases


@pytest.mark.parametrize("action", protocol.RUNTIME_ACTIONS)
@pytest.mark.parametrize("reply, stdout, kind, runtime_reason", _failed_cases())
def test_failed_replies_are_refusals_or_malformed_on_both_sides(
        monkeypatch, action, reply, stdout, kind, runtime_reason):
    admission = update.UpdateAdmission(SimpleNamespace())
    monkeypatch.setattr(update.subprocess, "run",
                        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 1, stdout, ""))

    assert protocol.reply_kind(action, reply, failed=True) == kind
    with pytest.raises(update.UpdateRefusal) as error:
        admission._helper(Path("/python"), Path("/agent"), Path("/runtime"), {"action": action})
    assert error.value.details["reason"] == (runtime_reason or _generic_failure(action))


def _launch(payload, **fields):
    return {"format": protocol.JOB_FORMAT, "operation_id": payload["operation_id"], "state": "active", **fields}


def _prepare_without_manifest(payload):
    directory = Path(payload["directory"])
    directory.mkdir(exist_ok=True)
    manifest, bootstrap = directory / "manifest", directory / "bootstrap"
    manifest.write_bytes(b'{"release":5}')
    bootstrap.write_bytes(b"bootstrap")
    update.platform.owner_only(manifest)
    update.platform.owner_only(bootstrap)
    return {"bootstrap_sha256": hashlib.sha256(bootstrap.read_bytes()).hexdigest(), "release": 5}


_REQUEST_CASES = [
    pytest.param("reconcile", {"disposition": "prepare-new"}, protocol.RESULT,
                 {"accepted": True, "state": "accepted"}, id="reconcile-prepare-new"),
    pytest.param("reconcile", {"disposition": "continued-existing", "job": {
        "format": protocol.JOB_FORMAT, "operation_id": "b" * 32, "state": "launching"}}, protocol.RESULT,
        {"accepted": True, "operation_id": "b" * 32, "message": "Update continued."}, id="reconcile-continued"),
    pytest.param("reconcile", {"disposition": "made-up"}, protocol.MALFORMED, {"refusal": "busy"},
                 id="reconcile-made-up"),
    pytest.param("reconcile", {"disposition": "continued-existing"}, protocol.MALFORMED, {"refusal": "busy"},
                 id="reconcile-no-job"),
    pytest.param("launch", lambda p: _launch(p, launch_status="acknowledged"), protocol.RESULT,
                 {"accepted": True}, id="launch-acknowledged"),
    pytest.param("launch", lambda p: _launch(p, launch_status="unknown"), protocol.UNKNOWN,
                 {"refusal": "launch-acknowledgement-unknown"}, id="launch-unknown"),
    pytest.param("launch", lambda p: _launch(p, launch_status="launching"), protocol.UNKNOWN,
                 {"refusal": "launch-acknowledgement-unknown"}, id="launch-launching"),
    pytest.param("launch", lambda p: _launch(p, state="failed", launch_status="refused",
                                             launch_error="saved autostart is off"),
                 protocol.RESULT, {"refusal": "launch-failed"}, id="launch-refused"),
    # The reader only treats the enumerated unacknowledged statuses as unproven, so a status
    # outside the schema is malformed yet still reads as accepted.
    pytest.param("launch", lambda p: _launch(p, launch_status="started"), protocol.MALFORMED,
                 {"accepted": True}, id="launch-started"),
    pytest.param("prepare", _prepare_without_manifest, protocol.MALFORMED,
                 {"refusal": "selection-or-inputs-invalid"}, id="prepare-no-manifest"),
    pytest.param("accept", {"format": protocol.JOB_FORMAT, "operation_id": "c" * 32, "state": "updated"},
                 protocol.RESULT, {"refusal": "acknowledgement-unknown"}, id="accept-other-terminal"),
]


def _run_request(tmp_path, monkeypatch, action, reply):
    admission, _accepted, _prepared = _admission_fixture(tmp_path, monkeypatch, None)
    real = admission._helper
    used = []

    def helper(python, agent, runtime, payload, **kwargs):
        name = payload.get("action", "prepare")
        if name == action:
            value = reply(payload) if callable(reply) else reply
            used.append(value)
            return value
        if name == "launch":
            return _launch(payload, launch_status="acknowledged")
        return real(python, agent, runtime, payload, **kwargs)

    admission._helper = helper
    try:
        outcome = admission.request()
    except update.UpdateRefusal as refusal:
        outcome = refusal
    return used[0], outcome


@pytest.mark.parametrize("action, reply, kind, expected", _REQUEST_CASES)
def test_request_path_reads_reconcile_accept_and_launch_replies_as_the_schema_sorts_them(
        tmp_path, monkeypatch, action, reply, kind, expected):
    used, outcome = _run_request(tmp_path, monkeypatch, action, reply)
    assert protocol.reply_kind(action, used) == kind
    if "refusal" in expected:
        assert isinstance(outcome, update.UpdateRefusal)
        assert outcome.details["reason"] == expected["refusal"]
    else:
        assert isinstance(outcome, dict)
        for key, value in expected.items():
            assert outcome[key] == value


def test_real_pinned_helper_replies_validate(tmp_path, monkeypatch, astrid_importable):
    agent_root = astrid_checkout()
    runtime_root = Path(__file__).resolve().parents[1]
    admission = update.UpdateAdmission(SimpleNamespace())

    reply = admission._helper(sys.executable, agent_root, runtime_root, {"action": "availability"})
    assert protocol.validate_reply("availability", reply) == protocol.RESULT
    assert set(reply["actions"]) == set(protocol.HELPER_ACTIONS)

    real_run = update.subprocess.run
    calls = []

    def recording_run(*args, **kwargs):
        result = real_run(*args, **kwargs)
        calls.append((result.returncode, result.stdout))
        return result

    monkeypatch.setattr(update.subprocess, "run", recording_run)

    with pytest.raises(update.UpdateRefusal) as error:
        admission._helper(sys.executable, agent_root, runtime_root, {"action": "nope"})
    assert error.value.details["reason"] == "inputs-unavailable"
    assert not calls[-1][1].lstrip().startswith("{")

    for action, payload in [
        ("reconcile", {"action": "reconcile", "root": str(tmp_path / "missing")}),
        ("launch", {"action": "launch", "root": str(tmp_path / "missing"), "operation_id": "a" * 32}),
    ]:
        try:
            reply = admission._helper(sys.executable, agent_root, runtime_root, payload)
        except update.UpdateRefusal as refusal:
            _returncode, stdout = calls[-1]
            try:
                value = json.loads(stdout)
            except (TypeError, json.JSONDecodeError):
                value = None
            if isinstance(value, dict):
                assert protocol.validate_reply(action, value, failed=True) == protocol.REFUSED
                reason = value["reason"]
                expected = reason if reason in update._STATUS_REASONS else _generic_failure(action)
            else:
                expected = _generic_failure(action)
            assert refusal.details["reason"] == expected
        else:
            # Only launch must refuse a missing root; reconcile may answer prepare-new at exit 0.
            assert action == "reconcile"
            assert protocol.validate_reply(action, reply) == protocol.RESULT
