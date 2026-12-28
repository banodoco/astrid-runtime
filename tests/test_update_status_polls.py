"""Status polls must not launch the update helper while nothing changes (UR-R2.4).

Status is read every few seconds. Starting a helper (and, on Windows, PowerShell) on each
read is a cost with no state change behind it, so repeated polls reuse the last answer.
"""
from pathlib import Path
from types import SimpleNamespace
import json
import subprocess
import sys

import pytest

from astrid_runtime import update

ALL_ACTIONS = sorted(update._SELF_UPDATE_ACTIONS | {"availability"})


def _no_pointer_admission(monkeypatch, tmp_path, platform, *, login_task, choices=None):
    """Status through the real _selection for an install with no program/current pointer.

    Nothing in the selection is stubbed except identity normalization. The Windows
    sign-in task query (PowerShell) and the helper are fakes that record their launches.
    """
    home, data, realm = tmp_path / "home", tmp_path / "data", tmp_path / "realm"
    agent, runtime, program = tmp_path / "agent", tmp_path / "runtime", tmp_path / "program"
    for folder in (home, data, realm, agent, runtime, program):
        folder.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    monkeypatch.setattr(update.sys, "platform", platform)
    monkeypatch.setattr(update, "normalize_startup_identity", lambda _value: {"release": 0, "managed_by": None})
    (program / "install.json").write_text(
        json.dumps({"owner": update.INSTALL_RECORD_OWNER, "data_root": str(data)}), encoding="utf-8")
    record = update._install_record_path(home)
    record.parent.mkdir(parents=True, exist_ok=True)
    selected = {
        "owner": update.INSTALL_RECORD_OWNER, "program_root": str(program), "data_root": str(data),
        "realm_root": str(realm), "realm_id": "realm-1"}
    if choices is not None:
        selected["choices"] = choices
    record.write_text(json.dumps(selected), encoding="utf-8")
    daemon = SimpleNamespace(
        startup_identity={}, startup_identity_instance_id=1, instance_id=1, root=realm,
        support_root=data / "runtime", service=SimpleNamespace(realm={"id": "realm-1"}),
        _identity_agent_checkout=str(agent), _identity_runtime_checkout=str(runtime))
    admission = update.UpdateAdmission(daemon)
    launches, queries = [], []

    def run(argv, **_kwargs):
        if str(argv[0]).endswith("powershell.exe"):
            queries.append(argv[0])
            return subprocess.CompletedProcess(argv, 0, stdout="ASTRID_TASK_COUNT=%d\n" % int(login_task), stderr="")
        launches.append(argv[0])
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(
            {"available": False, "reason": "windows-upgrade-unsupported", "actions": ALL_ACTIONS}), stderr="")

    monkeypatch.setattr(update.subprocess, "run", run)
    return admission, launches, queries


def test_win32_r0_no_current_pointer_with_login_task_reports_windows_upgrade_unsupported_once(tmp_path, monkeypatch):
    """Windows R0 with no program/current pointer and the sign-in task: the helper answers, once (Plan 29 card 4)."""
    admission, launches, queries = _no_pointer_admission(monkeypatch, tmp_path, "win32", login_task=True)
    for _ in range(20):
        status = admission.status()
        assert status["available"] is False
        assert status["reason"] == "windows-upgrade-unsupported"
    assert len(launches) == 1, "the helper must be launched once across steady polls"
    assert len(queries) == 1, "the sign-in task query must not run on every poll"


def test_win32_no_current_pointer_without_login_task_stays_needs_repair(tmp_path, monkeypatch):
    admission, launches, queries = _no_pointer_admission(monkeypatch, tmp_path, "win32", login_task=False)
    for _ in range(20):
        assert admission.status()["reason"] == "needs-repair"
    assert launches == []
    assert len(queries) <= 1, "the negative sign-in task answer must be reused, not queried per poll"


def test_win32_no_current_pointer_with_pending_journal_stays_needs_repair(tmp_path, monkeypatch):
    admission, launches, _queries = _no_pointer_admission(monkeypatch, tmp_path, "win32", login_task=True)
    (tmp_path / "program" / "update-transaction.json").write_text('{"step": "switched"}', encoding="utf-8")
    assert admission.status()["reason"] == "needs-repair"
    assert launches == []


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_non_windows_no_current_pointer_stays_needs_repair(tmp_path, monkeypatch, platform):
    admission, launches, queries = _no_pointer_admission(monkeypatch, tmp_path, platform, login_task=True)
    for _ in range(3):
        assert admission.status()["reason"] == "needs-repair"
    assert launches == [] and queries == []


def test_status_refuses_saved_autostart_off_choice_before_the_windows_handoff(tmp_path, monkeypatch):
    """choices.autostart false refuses status with autostart-off, ahead of the R0 handoff (Plan 29 R12)."""
    admission, launches, queries = _no_pointer_admission(
        monkeypatch, tmp_path, "win32", login_task=True, choices={"autostart": False})
    for _ in range(3):
        assert admission.status()["reason"] == "autostart-off"
    assert launches == [] and queries == []


@pytest.mark.parametrize("value", ["off", 0, None], ids=["string-off", "zero", "null"])
def test_status_reports_needs_repair_for_a_non_boolean_autostart_choice(tmp_path, monkeypatch, value):
    """The Agent's validator accepts only booleans. A malformed saved value is needs-repair, never a silent on."""
    admission, launches, _queries = _no_pointer_admission(
        monkeypatch, tmp_path, "win32", login_task=True, choices={"autostart": value})
    for _ in range(3):
        assert admission.status()["reason"] == "needs-repair"
    assert launches == []


@pytest.mark.parametrize("choices", [None, {"autostart": True}], ids=["absent", "on"])
def test_status_does_not_refuse_an_absent_or_on_autostart_choice(tmp_path, monkeypatch, choices):
    """With the guard passed, the Windows R0 handoff answers as before (Plan 29 R12)."""
    admission, launches, _queries = _no_pointer_admission(
        monkeypatch, tmp_path, "win32", login_task=True, choices=choices)
    assert admission.status()["reason"] == "windows-upgrade-unsupported"
    assert len(launches) == 1


def _admission(monkeypatch, tmp_path, platform):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    monkeypatch.setattr(update.sys, "platform", platform)
    program = tmp_path / "program"
    program.mkdir()
    (program / "install.json").write_text('{"owner": "installer"}', encoding="utf-8")
    record = update._install_record_path(home)
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text('{"program_root": "%s"}' % program, encoding="utf-8")
    admission = update.UpdateAdmission(SimpleNamespace())
    admission._selection = lambda **_kwargs: (None, {}, Path("/python"), Path("/agent"), Path("/runtime"), 1)
    launches = []

    def run(argv, **_kwargs):
        launches.append(argv[0])
        return subprocess.CompletedProcess(argv, 0, stdout='{"available": true, "actions": %s}'
                                           % ALL_ACTIONS.__repr__().replace("'", '"'), stderr="")

    monkeypatch.setattr(update.subprocess, "run", run)
    return admission, launches


@pytest.mark.parametrize("platform", ["darwin", "win32", "linux"])
def test_repeated_status_polls_without_state_change_launch_no_helper(tmp_path, monkeypatch, platform):
    admission, launches = _admission(monkeypatch, tmp_path, platform)
    first = admission.status()
    assert first["available"] is True
    after_first = len(launches)
    for _ in range(20):
        assert admission.status()["available"] is True
    assert len(launches) == after_first, "status polls launched a helper without a state change"


def test_install_state_change_refreshes_the_answer(tmp_path, monkeypatch):
    admission, launches = _admission(monkeypatch, tmp_path, "darwin")
    admission.status()
    marker = tmp_path / "program" / "install.json"
    marker.write_text('{"owner": "installer", "changed": true}', encoding="utf-8")
    admission.status()
    assert len(launches) == 2


def test_unresolved_job_is_observed_at_most_every_thirty_seconds(tmp_path, monkeypatch):
    admission, launches = _admission(monkeypatch, tmp_path, "win32")
    marker = tmp_path / "program" / "install.json"
    marker.write_text('{"owner": "installer", "update_job": {"operation_id": "x", "state": "active"}}', encoding="utf-8")
    clock = [1000.0]
    monkeypatch.setattr(update.time, "monotonic", lambda: clock[0])
    admission.status()
    clock[0] += 29.0
    for _ in range(10):
        admission.status()
    assert len(launches) == 1
    clock[0] += 2.0
    admission.status()
    assert len(launches) == 2


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_failed_probe_is_not_cached_and_clears_on_the_next_poll(tmp_path, monkeypatch, platform):
    admission, launches = _admission(monkeypatch, tmp_path, platform)
    healthy = subprocess.CompletedProcess([], 0, stdout='{"available": true, "actions": %s}'
                                          % ALL_ACTIONS.__repr__().replace("'", '"'), stderr="")
    attempts = []

    def run(argv, **_kwargs):
        attempts.append(argv[0])
        if len(attempts) == 1:
            raise OSError("helper could not start")
        return healthy

    monkeypatch.setattr(update.subprocess, "run", run)
    first = admission.status()
    assert first["available"] is False
    second = admission.status()
    assert second["available"] is True and second["self_update"] is True
    assert len(attempts) == 2


def test_settled_job_uses_the_long_refresh(tmp_path, monkeypatch):
    admission, launches = _admission(monkeypatch, tmp_path, "darwin")
    marker = tmp_path / "program" / "install.json"
    marker.write_text('{"owner": "installer", "update_job": {"operation_id": "x", "state": "succeeded"}}',
                      encoding="utf-8")
    clock = [1000.0]
    monkeypatch.setattr(update.time, "monotonic", lambda: clock[0])
    admission.status()
    clock[0] += 60.0
    admission.status()
    assert len(launches) == 1, "a settled job must not be re-observed every 30 seconds"
    clock[0] += 241.0
    admission.status()
    assert len(launches) == 2


WINDOWS_REFUSAL = ("Upgrading from an earlier Windows version isn't supported yet. "
                   "Your data was kept; reinstall to get the new version.")


def _windows_unsupported_reply(kind):
    import json
    if kind == "availability":
        return 0, json.dumps({"available": False, "reason": "windows-upgrade-unsupported", "actions": ALL_ACTIONS})
    return 1, json.dumps({"reason": "windows-upgrade-unsupported", "message": WINDOWS_REFUSAL})


@pytest.mark.parametrize("kind", ["availability", "refusal"])
def test_status_reports_windows_upgrade_unsupported_from_the_helper(tmp_path, monkeypatch, kind):
    """The App shows a line with no retry command only when status.reason says so (Plan 29 R11 card 4)."""
    admission, launches = _admission(monkeypatch, tmp_path, "win32")
    code, stdout = _windows_unsupported_reply(kind)

    def run(argv, **_kwargs):
        launches.append(argv[0])
        return subprocess.CompletedProcess(argv, code, stdout=stdout, stderr="")

    monkeypatch.setattr(update.subprocess, "run", run)
    status = admission.status()
    assert status["available"] is False
    assert status["reason"] == "windows-upgrade-unsupported"
    for _ in range(20):
        assert admission.status()["reason"] == "windows-upgrade-unsupported"
    assert len(launches) == 1, "a steady windows-upgrade-unsupported answer must not start a helper per poll"


def test_explicit_update_keeps_the_windows_upgrade_unsupported_reason(monkeypatch):
    admission = update.UpdateAdmission(SimpleNamespace())
    code, stdout = _windows_unsupported_reply("refusal")
    monkeypatch.setattr(update.subprocess, "run",
                        lambda argv, **_kwargs: subprocess.CompletedProcess(argv, code, stdout=stdout, stderr=""))
    with pytest.raises(update.UpdateRefusal) as refusal:
        admission._helper(Path("/python"), Path("/agent"), Path("/runtime"), {"action": "launch"})
    assert refusal.value.details["reason"] == "windows-upgrade-unsupported"


# R13b. The App shows recovery copy whenever status says state recovery-needed. Status works out
# that state from install.json and the journal, apart from the refusal reason, so it could say
# recovery-needed with autostart-off. M-INT's ruling: for each recovery-needed cause, GET says what
# POST says. POST normalizes a recovery refusal to reason busy with remediation M1
# (runtime_protocol/server.py _update_refusal); it refuses an unreadable install.json or journal
# as selection-or-inputs-invalid, whose GET counterpart is needs-repair.

_POLICY_REASONS = ["autostart-off", "unsupported-service-manager", "windows-upgrade-unsupported",
                   "managed-elsewhere", "source"]


@pytest.mark.parametrize("platform", ["win32", "linux"])
def test_interrupted_terminal_update_with_autostart_off_reads_recovery_needed_and_busy(tmp_path, monkeypatch, platform):
    """A user with autostart off updates from a terminal and the install-line update is interrupted.

    That leaves a non-terminal journal and no app job. Status says recovery-needed with reason
    busy and remediation M1, as POST does, never autostart-off.
    """
    monkeypatch.setattr(update.sys, "platform", platform)
    admission, root = _real_install(tmp_path, monkeypatch, {"autostart": False})
    (root / "update-transaction.json").write_text(json.dumps({"step": "switched"}), encoding="utf-8")
    status = admission.status()
    assert status["state"] == "recovery-needed"
    assert status["reason"] == "busy"
    assert status["remediation"] == "M1"


def test_no_pointer_install_with_a_pending_journal_reads_needs_repair_like_post(tmp_path, monkeypatch):
    """With no version pointer POST cannot select a version, so status says needs-repair, not busy."""
    admission, _launches, _queries = _no_pointer_admission(
        monkeypatch, tmp_path, "win32", login_task=True, choices={"autostart": False})
    (tmp_path / "program" / "update-transaction.json").write_text(json.dumps({"step": "switched"}), encoding="utf-8")
    status = admission.status()
    assert (status["state"], status["reason"], status.get("remediation")) == ("recovery-needed", "needs-repair", None)


def _real_install(tmp_path, monkeypatch, choices):
    """An installed release-4 Astrid that the real _selection accepts, for GET and POST alike."""
    home, data, realm, root = (tmp_path / name for name in ("home", "data", "realm", "program"))
    folder = root / "versions" / "old"
    agent, runtime, python = folder / "agent", folder / "runtime", folder / "bin" / "python"
    for path in (home, data, realm, agent, runtime, python.parent):
        path.mkdir(parents=True)
    python.write_text("", encoding="utf-8")
    identity = {"release": 4, "managed_by": None}

    def write(path, value):
        path.write_text(json.dumps(value), encoding="utf-8")

    write(folder / "profile.json", {"profile": "astrid", "source_checkout": str(agent), "runtime_checkout": str(runtime)})
    write(folder / "version.json", {"root": str(folder), "python": str(python),
                                    "profile": str(folder / "profile.json"), "identity": identity})
    write(folder / "manifest.json", {"release": 4})
    (root / "current").write_text("old\n", encoding="utf-8")
    write(root / "install.json", {"owner": update.INSTALL_RECORD_OWNER, "data_root": str(data)})
    selected = {"owner": update.INSTALL_RECORD_OWNER, "program_root": str(root), "data_root": str(data),
                "realm_root": str(realm), "realm_id": "realm-1"}
    if choices is not None:
        selected["choices"] = choices
    record = update._install_record_path(home)
    record.parent.mkdir(parents=True, exist_ok=True)
    write(record, selected)
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    daemon = SimpleNamespace(
        startup_identity=identity, startup_identity_instance_id=1, instance_id=1, root=realm,
        support_root=data / "runtime", service=SimpleNamespace(realm={"id": "realm-1"}),
        _identity_agent_checkout=str(agent), _identity_runtime_checkout=str(runtime))
    admission = update.UpdateAdmission(daemon)
    # The Agent's availability answer does not read the journal; it says an update is possible.
    admission._status_availability = lambda *_args, **_kwargs: {"available": True, "self_update": True}

    def agent_helper(_python, _agent, _runtime, payload, **_kwargs):
        # The Agent's locked reconciler refuses any unresolved job or unfinished journal with
        # reason busy (astrid/installer/update_job.py reconcile); Runtime's _helper raises it so.
        assert payload.get("action") == "reconcile", "POST must not get past reconciliation here"
        raise update.UpdateRefusal("busy", "The installer must recover its pending update first.")

    admission._helper = agent_helper
    return admission, root


def _post_answer(admission):
    """POST /v1/update's public refusal, through the route's own normalization."""
    from runtime_protocol.errors import ConflictError
    from runtime_protocol.server import RuntimeHandler
    route = SimpleNamespace(_update_operation_id=RuntimeHandler._update_operation_id,
                            _update_uncertain=lambda *_args: pytest.fail("not an uncertain result"))
    with pytest.raises(ConflictError) as refused:
        try:
            admission.request()
        except ConflictError as refusal:
            RuntimeHandler._update_refusal(route, refusal)
    details = refused.value.details
    # selection-or-inputs-invalid is POST's own reason; status says needs-repair for that cause.
    reason = "needs-repair" if details["reason"] == "selection-or-inputs-invalid" else details["reason"]
    return reason, details.get("remediation")


def _cause(root, name):
    def write(path, value):
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    install = json.loads((root / "install.json").read_text(encoding="utf-8"))
    job = {"operation_id": "a" * 32, "format": "astrid-update-job/v1"}
    if name == "unfinished-journal":
        write(root / "update-transaction.json", {"step": "switched"})
    elif name == "journal-without-step":
        write(root / "update-transaction.json", {"format": "astrid-install-update/v1"})
    elif name == "unreadable-journal":
        write(root / "update-transaction.json", "{not json")
    elif name == "unacknowledged-job":
        write(root / "install.json", {**install, "update_job": {**job, "state": "accepted"}})
    elif name == "unknown-job-state":
        write(root / "install.json", {**install, "update_job": {**job, "state": "mystery"}})
    elif name == "unreadable-install-record":
        write(root / "install.json", "{not json")
    elif name == "mismatched-install-record":
        write(root / "install.json", {**install, "data_root": str(root / "elsewhere")})
    elif name == "unreadable-selection":
        # Neither status nor POST can select a version; the journal still says recovery-needed.
        (root / "current").unlink()
        write(root / "update-transaction.json", {"step": "switched"})
    else:
        raise AssertionError(name)


_CAUSES = {
    "unfinished-journal": ("busy", "M1"),
    "journal-without-step": ("busy", "M1"),
    "unknown-job-state": ("busy", "M1"),
    "unacknowledged-job": ("busy", "M1"),
    "unreadable-journal": ("needs-repair", None),
    "unreadable-install-record": ("needs-repair", None),
    "mismatched-install-record": ("needs-repair", None),
    "unreadable-selection": ("needs-repair", None),
}


@pytest.mark.parametrize("choices", [None, {"autostart": False}], ids=["autostart-unset", "autostart-off"])
@pytest.mark.parametrize("cause", sorted(_CAUSES))
def test_status_says_what_post_says_for_each_recovery_needed_cause(tmp_path, monkeypatch, cause, choices):
    admission, root = _real_install(tmp_path, monkeypatch, choices)
    _cause(root, cause)
    status = admission.status()
    assert status["state"] == "recovery-needed"
    assert (status["reason"], status.get("remediation")) == _post_answer(admission) == _CAUSES[cause]


def _pending_journal_install(tmp_path):
    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    for folder in (home, root, data):
        folder.mkdir()
    record = update._install_record_path(home)
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text(json.dumps({"owner": update.INSTALL_RECORD_OWNER, "program_root": str(root),
                                  "data_root": str(data)}), encoding="utf-8")
    (root / "install.json").write_text(json.dumps({"owner": update.INSTALL_RECORD_OWNER, "data_root": str(data)}),
                                       encoding="utf-8")
    (root / "update-transaction.json").write_text(json.dumps({"step": "stopping"}), encoding="utf-8")
    return home


# source and managed-elsewhere are identity refusals POST gives before recovery; they are echoed
# (test_an_install_another_tool_updates_echoes_posts_reason_even_when_recovery_is_needed).
@pytest.mark.parametrize("reason", [*(r for r in _POLICY_REASONS if r not in {"source", "managed-elsewhere"}),
                                    "busy", "needs-repair", None])
@pytest.mark.parametrize("available", [False, True])
def test_recovery_needed_status_reads_busy_m1_whatever_reason_it_was_given(tmp_path, reason, available):
    home = _pending_journal_install(tmp_path)
    status = update.read_update_status(home, available=available, reason=reason)
    assert status["state"] == "recovery-needed"
    assert (status["reason"], status["remediation"]) == ("busy", "M1")


def test_recovery_needed_status_waits_while_an_update_request_is_being_prepared(tmp_path):
    # POST answers update-busy (remediation wait) while another request holds the lock.
    home = _pending_journal_install(tmp_path)
    status = update.read_update_status(home, available=False, reason="busy", remediation="wait")
    assert (status["state"], status["reason"], status["remediation"]) == ("recovery-needed", "busy", "wait")


@pytest.mark.parametrize("reason", _POLICY_REASONS)
def test_a_policy_reason_is_kept_when_no_recovery_is_needed(tmp_path, reason):
    home = tmp_path / "home"
    home.mkdir()
    status = update.read_update_status(home, available=False, reason=reason)
    assert status["state"] == "none"
    assert status["reason"] == reason
    assert "remediation" not in status


@pytest.mark.parametrize("managed_by, post_reason, get_reason", [
    ("source", "source", "source"),
    ("pinokio", "pinokio", "managed-elsewhere"),
], ids=["source", "pinokio"])
def test_an_install_another_tool_updates_echoes_posts_reason_even_when_recovery_is_needed(
        tmp_path, monkeypatch, managed_by, post_reason, get_reason):
    """M-INT ruling: POST refuses a source or Pinokio Runtime by identity before any recovery.

    Status echoes that reason (managed-elsewhere is GET's name for pinokio) with no remediation,
    even when an unfinished journal makes the state recovery-needed.
    """
    admission, root = _real_install(tmp_path, monkeypatch, None)
    monkeypatch.setattr(update, "normalize_startup_identity",
                        lambda _value: {"release": 0, "managed_by": managed_by})
    (root / "update-transaction.json").write_text(json.dumps({"step": "switched"}), encoding="utf-8")
    from runtime_protocol.errors import ConflictError
    with pytest.raises(ConflictError) as refused:
        admission.request()
    assert refused.value.details["reason"] == post_reason
    status = admission.status()
    assert status["state"] == "recovery-needed"
    assert status["reason"] == get_reason
    assert "remediation" not in status


# Plan 30 LA-5. The dev:local launcher (astrid-app scripts/dev-local-workspace.mjs runtimeCommand)
# starts the Runtime with its own `astrid-runtime up/restart` command. A source Runtime it started
# must be offered `npm run update`, never the hosted Update now, so GET names the launcher while
# POST keeps refusing by identity with source.
LAUNCHER = ["astrid-runtime", "up", "--profile", "astrid", "--data-root", "/data",
            "--source-manifest", "/manifest.json", "--hosted-origin", "https://astrid.haus", "--json"]
TERMINAL = ["astrid-runtime", "up", "--profile", "astrid", "--json"]


def _source_runtime(tmp_path, monkeypatch):
    """A source Runtime the launcher started: real _selection, identity forced to source."""
    monkeypatch.setattr(update, "_parent_command_line", lambda: LAUNCHER)
    admission, root = _real_install(tmp_path, monkeypatch, None)
    monkeypatch.setattr(update, "normalize_startup_identity",
                        lambda _value: {"release": 0, "managed_by": "source"})
    return admission, root


@pytest.mark.parametrize("argv, expected", [
    (["astrid-runtime", "up", "--profile", "astrid", "--data-root", "/data",
      "--hosted-origin", "https://astrid.haus", "--json"], True),
    (["astrid-runtime", "restart", "--profile", "astrid", "--data-root", "/data",
      "--source-manifest", "/manifest.json", "--hosted-origin", "https://astrid.haus", "--json"], True),
    (["astrid-runtime", "up", "--profile", "astrid", "--json"], False),
    (["astrid-runtime", "run", "--profile", "astrid", "--data-root", "/data",
      "--hosted-origin", "off", "--json"], False),
    (["astrid-runtime", "up", "--profile", "pinokio", "--data-root", "/data",
      "--hosted-origin", "https://astrid.haus", "--json"], False),
    (None, False),
    ([], False),
], ids=["up", "restart-with-manifest", "terminal-up", "service-manager-run", "other-profile", "none", "empty"])
def test_the_launchers_start_command_alone_names_a_local_launcher(argv, expected):
    """Only dev:local's runtimeCommand (up/restart with its own flags) reads as the launcher (Plan 30 LA-5)."""
    assert update._launcher_command(argv) is expected


@pytest.mark.parametrize("journal", [False, True], ids=["settled", "pending-journal"])
def test_a_source_runtime_the_launcher_started_reports_local_launcher_while_post_keeps_source(
        tmp_path, monkeypatch, journal):
    """GET names the launcher that owns this source Runtime; POST still refuses it with source (Plan 30 LA-5)."""
    admission, root = _source_runtime(tmp_path, monkeypatch)
    if journal:
        (root / "update-transaction.json").write_text(json.dumps({"step": "switched"}), encoding="utf-8")
    status = admission.status()
    assert status["state"] == ("recovery-needed" if journal else "none")
    assert status["available"] is False
    assert status["reason"] == "local-launcher"
    assert "remediation" not in status
    assert _post_answer(admission) == ("source", None)


def _launcher_reader(first, later):
    calls = []

    def read():
        calls.append(1)
        return first if len(calls) == 1 else later()

    return read, calls


def _parent_gone():
    raise OSError("the launcher's up CLI has exited")


@pytest.mark.parametrize("first, later, expected", [
    (LAUNCHER, _parent_gone, "local-launcher"),
    (TERMINAL, lambda: LAUNCHER, "source"),
], ids=["launcher-first-then-gone", "terminal-first-then-launcher"])
def test_launcher_evidence_is_read_when_the_daemon_starts_never_on_a_poll(
        tmp_path, monkeypatch, first, later, expected):
    """The launcher's up CLI exits once the owner is ready, so its command line is read once, at start."""
    read, calls = _launcher_reader(first, later)
    monkeypatch.setattr(update, "_parent_command_line", read)
    admission, _root = _real_install(tmp_path, monkeypatch, None)
    monkeypatch.setattr(update, "normalize_startup_identity",
                        lambda _value: {"release": 0, "managed_by": "source"})
    assert admission.status()["reason"] == expected
    assert admission.status()["reason"] == expected
    assert len(calls) == 1


def test_launcher_evidence_never_rewrites_a_pinokio_runtime(tmp_path, monkeypatch):
    """A Pinokio Runtime the launcher started still reports managed-elsewhere/POST pinokio (Plan 30 LA-5)."""
    # A control: it holds before the reason exists too, so the reader is optional here.
    monkeypatch.setattr(update, "_parent_command_line", lambda: LAUNCHER, raising=False)
    admission, _root = _real_install(tmp_path, monkeypatch, None)
    monkeypatch.setattr(update, "normalize_startup_identity",
                        lambda _value: {"release": 0, "managed_by": "pinokio"})
    assert admission.status()["reason"] == "managed-elsewhere"
    assert _post_answer(admission) == ("pinokio", None)


def test_launcher_evidence_never_rewrites_an_installed_runtime(tmp_path, monkeypatch):
    """An installed release the launcher started still reports available with reason none (Plan 30 LA-5)."""
    monkeypatch.setattr(update, "_parent_command_line", lambda: LAUNCHER, raising=False)
    admission, _root = _real_install(tmp_path, monkeypatch, None)
    status = admission.status()
    assert (status["available"], status["reason"]) == (True, "none")


def test_local_launcher_is_a_status_reason_only_and_survives_recovery_needed(tmp_path):
    """local-launcher is a GET-only reason: POST never says it, and recovery keeps it (Plan 30 LA-5)."""
    assert "local-launcher" in update._REPORTED_REASONS
    assert "local-launcher" not in update._STATUS_REASONS
    home = _pending_journal_install(tmp_path)
    status = update.read_update_status(home, available=False, reason="local-launcher")
    assert (status["state"], status["reason"], status.get("remediation")) == ("recovery-needed", "local-launcher", None)
    empty = tmp_path / "empty-home"
    empty.mkdir()
    status = update.read_update_status(empty, available=False, reason="local-launcher")
    assert (status["state"], status["reason"], status.get("remediation")) == ("none", "local-launcher", None)


def test_the_parent_command_line_is_the_process_that_started_this_one():
    """_parent_command_line reads the process that started it, whatever process runs pytest (Plan 30 LA-5)."""
    if sys.platform == "win32":
        pytest.skip("Windows publishes no parent command line this can read")
    # A parent of this test's own starts the child that reads it. Its last arguments are the
    # comparison, so an xdist worker or any pytest invocation gives the same answer.
    child = "import json; from astrid_runtime import update; print(json.dumps(update._parent_command_line()))"
    parent = ("import subprocess, sys; result = subprocess.run([sys.executable, '-c', sys.argv[1]],"
              "cwd=sys.argv[2], capture_output=True, text=True, check=True); sys.stdout.write(result.stdout)")
    marker = ["la5-parent", "--json"]
    result = subprocess.run([sys.executable, "-c", parent, child, str(Path(__file__).resolve().parents[1]), *marker],
                            capture_output=True, text=True, check=True, timeout=60)
    command = json.loads(result.stdout)
    assert command[-len(marker):] == marker
