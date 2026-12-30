"""F1b/F1c Runtime acceptance, launcher and fresh-process status tests."""
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import re
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from astrid_runtime import update
from tests.door_helpers import DoorWorld, HOSTED, create_realm, start_door_world
from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.door import DoorConfig


def _write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))
    return path


@pytest.mark.integration
def test_production_daemon_door_advertises_and_executes_selected_updater(tmp_path, monkeypatch):
    home, root, data = (tmp_path / name for name in ("home", "program", "data"))
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setenv("ASTRID_INSTALL_RELEASE", "4")
    monkeypatch.setenv("ASTRID_INSTALL_MANAGED_BY", "")
    folder = root / "versions" / "old"
    agent, runtime = folder / "agent", folder / "runtime"
    agent.mkdir(parents=True)
    runtime.mkdir()
    python = folder / "bin" / "python"
    python.parent.mkdir()
    python.symlink_to(sys.executable)
    profile = _write(folder / "profile.json", {"profile": "astrid", "source_checkout": str(agent), "runtime_checkout": str(runtime)})
    identity = {"release": 4, "managed_by": None}
    _write(folder / "version.json", {"root": str(folder), "python": str(python), "profile": str(profile), "identity": identity})
    _write(folder / "manifest.json", {"release": 4})
    (root / "current").write_text("old\n")
    realm = data / "runtime" / "realms" / "test"
    # HOME changes the user site, so make the checkout importable by the CLI.
    with monkeypatch.context() as cli_env:
        cli_env.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1]), prepend=os.pathsep)
        create_realm(realm)
    credential = home / "astrid.json"
    daemon = RuntimeDaemon(realm, support_root=data / "runtime", door=DoorConfig(origin=HOSTED, port=0, credential_file=credential), agent_checkout=agent, runtime_checkout=runtime).start()
    world = DoorWorld(tmp_path, daemon, credential)
    try:
        record = {"owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data),
                  "realm_id": daemon.service.realm["id"], "realm_root": str(realm), "identity": identity}
        selected = _write(update._install_record_path(home), record)
        marker = _write(root / "install.json", record)
        world.provision()
        calls = []
        availability_queries = []

        def helper(selected_python, selected_agent, selected_runtime, payload):
            assert (selected_python, selected_agent, selected_runtime) == (python, agent, runtime)
            if payload == {"action": "availability"}:
                availability_queries.append(payload)
                return {"available": True, "actions": sorted(update._SELF_UPDATE_ACTIONS)}
            if payload.get("action") == "reconcile":
                return {"disposition": "prepare-new"}
            calls.append(payload)
            if payload.get("action") == "accept":
                job = {"operation_id": payload["operation_id"], "state": "accepted"}
                _write(marker, {**record, "update_job": job})
                return job
            if payload.get("action") == "launch":
                return {"launch_status": "acknowledged"}
            result = {"release": 5}
            for name in ("manifest", "bootstrap"):
                path = Path(payload["directory"]) / name
                path.write_bytes(name.encode())
                update.platform.owner_only(path)
                result[name + "_sha256"] = hashlib.sha256(name.encode()).hexdigest()
            return result

        monkeypatch.setattr(daemon.update_admission, "_helper", helper)
        monkeypatch.setattr(update, "assert_interruption_safe", lambda _root: None)
        before = marker.read_bytes()
        with monkeypatch.context() as get_spies:
            get_spies.setattr(daemon.update_admission, "request", lambda: pytest.fail("GET must not POST"))
            get_spies.setattr(daemon.update_admission, "launcher", lambda _job: pytest.fail("GET must not launch"))
            for _ in range(2):
                response = world.call("/api/runtime/v1/update/status")
                assert response.status == 200
                assert response.json() == {"available": True, "state": "none", "self_update": True, "reason": "none"}
            assert calls == [] and marker.read_bytes() == before

            # GET only observes durable evidence. It must not admit, launch,
            # reconcile, or mutate an unacknowledged job or its journal.
            for job in (
                {"operation_id": "a" * 32, "state": "accepted"},
                {"operation_id": "a" * 32, "state": "launching", "launch_status": "unknown"},
            ):
                _write(marker, {**record, "update_job": job})
                journal = _write(root / "update-transaction.json", {"step": "complete"})
                status_sources = {path: path.read_bytes() for path in (selected, marker, journal)}
                for _ in range(2):
                    response = world.call("/api/runtime/v1/update/status")
                    assert response.status == 200
                    assert response.json()["state"] == "recovery-needed"
                    assert response.json()["operation_id"] == "a" * 32
                assert calls == []
                assert {path: path.read_bytes() for path in status_sources} == status_sources
                journal.unlink()
            _write(marker, record)
        assert all(query == {"action": "availability"} for query in availability_queries)
        record["choices"] = {"autostart": False}
        _write(selected, record)
        assert world.call("/api/runtime/v1/update/status").json() == {
            "available": False, "reason": "autostart-off", "state": "none", "self_update": False}
        assert calls == [] and marker.read_bytes() == before
        del record["choices"]
        _write(selected, record)
        _write(folder / "manifest.json", {"release": 3})
        assert world.call("/api/runtime/v1/update/status").json()["available"] is False
        assert calls == [] and marker.read_bytes() == before
        _write(folder / "manifest.json", {"release": 4})
        response = world.call("/api/runtime/v1/update", "POST", body=b"")
        assert response.status == 202
        operation_id = response.json()["operation_id"]
        assert [call.get("action") for call in calls] == [None, "accept", "launch"]
        assert calls[-1]["operation_id"] == operation_id
        assert world.call("/api/runtime/v1/update/status").json()["operation_id"] == operation_id
        shutil.rmtree(calls[0]["directory"])
    finally:
        world.stop()


def test_status_reads_authoritative_job_and_c2_journal_without_recovery(tmp_path):
    home = tmp_path / "home"
    root = tmp_path / "program with spaces"
    data = tmp_path / "data"
    selection = _write(home / ".local/share/astrid-install.json", {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data),
    })
    _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data), "update_job": {
        "operation_id": "11111111111111111111111111111111", "state": "accepted", "target_release": 9,
        "log_path": str(root / "logs/update.log"), "message": "Update accepted.",
    }})
    log = root / "logs/update.log"
    log.parent.mkdir(parents=True)
    log.write_text("log")
    update.platform.owner_only(log)
    assert update.read_update_status(home) == {
        "available": False, "state": "recovery-needed", "operation_id": "11111111111111111111111111111111",
        "result": "Recovery needed.", "target_release": 9,
        # R13b ruling: recovery-needed reads busy with remediation M1, as POST reports it.
        "log_path": str(root / "logs/update.log"), "self_update": False, "reason": "busy", "remediation": "M1",
    }
    fresh = subprocess.run(
        [sys.executable, "-c", "import json,sys; from astrid_runtime.update import read_update_status; print(json.dumps(read_update_status(sys.argv[1])))", str(home)],
        cwd=Path(__file__).parents[1], text=True, capture_output=True, check=True,
    )
    assert json.loads(fresh.stdout)["state"] == "recovery-needed"

    # A fresh status reader observes a pending C2 transaction but never calls
    # recovery or modifies either record.
    _write(root / "update-transaction.json", {"step": "stopping"})
    before = (root / "update-transaction.json").read_bytes()
    assert update.read_update_status(home)["state"] == "recovery-needed"
    assert (root / "update-transaction.json").read_bytes() == before
    assert selection.exists()


def _terminal_evidence(tmp_path, monkeypatch, state):
    from astrid_runtime.runtime_boundary import LocalRuntimeBoundary

    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    identity = {"release": 5 if state == "updated" else 4, "managed_by": None}
    folder = root / "versions" / "selected"
    version = {"root": str(folder), "python": str(folder / "python"),
               "profile": str(folder / "profile.json"), "env": {}, "identity": identity}
    selection = _write(home / ".local/share/astrid-install.json", {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data),
        "identity": identity,
    })
    _write(folder / "version.json", version)
    (root / "current").write_text("selected\n")
    discovery = _write(data / "runtime/discovery.json", {
        "runtime_instance_id": "new-instance", "endpoint": "http://127.0.0.1:1234"})
    health = {"status": "ok", "runtime_instance_id": "new-instance", "identity": identity}
    monkeypatch.setattr(LocalRuntimeBoundary, "owner_startup_identity", lambda self, **kwargs: health)
    job = {"operation_id": "2" * 32, "transaction_id": "c" * 32, "state": state,
           "target_release": 5, "old_instance_id": "old-instance", "old_identity": identity,
           "old_version": version, "result": "line one\nline two"}
    journal = {"format": "astrid-install-update/v1", "operation_id": "c" * 32,
               "step": "rolled_back" if state == "rolled_back" else "complete",
               "update_job": {"operation_id": "2" * 32}, "candidate": version, "old": version}
    return home, root, data, selection, discovery, version, health, job, journal


@pytest.mark.parametrize("job_state", ["updated", "rolled_back", "failed"])
def test_status_reports_terminal_job_result(tmp_path, monkeypatch, job_state):
    home, root, data, selection, discovery, version, health, job, journal = _terminal_evidence(tmp_path, monkeypatch, job_state)
    marker = _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data), "update_job": job})
    journal_path = _write(root / "update-transaction.json", journal)
    sources = [selection, marker, journal_path, discovery, root / "current", root / "versions/selected/version.json"]
    before = {path: path.read_bytes() for path in sources}
    status = update.read_update_status(home)
    assert status["state"] == "terminal"
    assert status["outcome"] == job_state
    assert status["result"] == "line one line two"
    assert {path: path.read_bytes() for path in sources} == before


@pytest.mark.parametrize("job_state", ["updated", "rolled_back", "failed"])
@pytest.mark.parametrize("defect", [
    "missing_journal", "corrupt_journal", "wrong_format", "missing_format", "wrong_operation", "missing_operation",
    "wrong_transaction", "missing_transaction", "empty_transaction", "malformed_transaction", "missing_journal_transaction",
])
def test_status_rejects_terminal_job_without_valid_journal_link(tmp_path, monkeypatch, job_state, defect):
    home, root, data, selection, discovery, version, health, job, journal = _terminal_evidence(tmp_path, monkeypatch, job_state)
    if defect == "wrong_format":
        journal["format"] = "astrid-install-update/v2"
    elif defect == "missing_format":
        del journal["format"]
    elif defect == "wrong_operation":
        journal["update_job"]["operation_id"] = "3" * 32
    elif defect == "missing_operation":
        del journal["update_job"]
    elif defect == "wrong_transaction":
        journal["operation_id"] = "d" * 32
    elif defect == "missing_transaction":
        del job["transaction_id"]
    elif defect == "empty_transaction":
        job["transaction_id"] = journal["operation_id"] = ""
    elif defect == "malformed_transaction":
        job["transaction_id"] = journal["operation_id"] = "not-a-transaction-id"
    elif defect == "missing_journal_transaction":
        del journal["operation_id"]
    marker = _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data), "update_job": job})
    sources = [selection, marker]
    if defect != "missing_journal":
        path = _write(root / "update-transaction.json", journal)
        if defect == "corrupt_journal":
            path.write_text("{")
        sources.append(path)
    before = {path: path.read_bytes() for path in sources}
    status = update.read_update_status(home)
    assert status["state"] == "recovery-needed"
    assert status["result"] == "Recovery needed."
    assert "outcome" not in status
    assert {path: path.read_bytes() for path in sources} == before


@pytest.mark.parametrize("job_state", ["updated", "rolled_back"])
@pytest.mark.parametrize("defect", ["wrong_step", "pending_step", "missing_version", "wrong_version", "wrong_release",
                                    "wrong_prior", "missing_discovery", "old_instance", "missing_old_instance", "unready", "wrong_instance", "wrong_identity"])
def test_status_rejects_uncorroborated_success(tmp_path, monkeypatch, job_state, defect):
    home, root, data, selection, discovery, version, health, job, journal = _terminal_evidence(tmp_path, monkeypatch, job_state)
    if defect == "wrong_step":
        journal["step"] = "rolled_back" if job_state == "updated" else "complete"
    elif defect == "pending_step":
        journal["step"] = "switched"
        monkeypatch.setattr(update, "_installer_lock_held", lambda home: True)
    elif defect == "missing_version":
        (root / "versions/selected/version.json").unlink()
    elif defect == "wrong_version":
        journal["candidate" if job_state == "updated" else "old"] = {"root": "other"}
    elif defect == "wrong_release":
        if job_state == "updated":
            job["target_release"] = 6
        else:
            job["old_identity"] = {"release": 6, "managed_by": None}
    elif defect == "wrong_prior":
        if job_state == "rolled_back":
            job["old_version"] = {"root": "other"}
        else:
            job["target_release"] = 6
    elif defect == "missing_discovery":
        discovery.unlink()
    elif defect == "old_instance":
        job["old_instance_id"] = "new-instance"
    elif defect == "missing_old_instance":
        del job["old_instance_id"]
    elif defect == "unready":
        health["status"] = "degraded"
    elif defect == "wrong_instance":
        health["runtime_instance_id"] = "other"
    elif defect == "wrong_identity":
        health["identity"] = {"release": 99, "managed_by": None}
    marker = _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data), "update_job": job})
    journal_path = _write(root / "update-transaction.json", journal)
    before = {path: path.read_bytes() for path in (selection, marker, journal_path)}
    status = update.read_update_status(home)
    assert status["state"] == "recovery-needed" and "outcome" not in status
    assert {path: path.read_bytes() for path in before} == before


@pytest.mark.parametrize("job_state", ["failed", "recovery-needed"])
@pytest.mark.parametrize("prior_journal", [False, True])
def test_status_preserves_pretransaction_failure_or_recovery(tmp_path, job_state, prior_journal):
    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    selection = _write(home / ".local/share/astrid-install.json", {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data)})
    marker = _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data),
                    "update_job": {"operation_id": "2" * 32, "state": job_state, "message": "Failure."}})
    sources = [selection, marker]
    if prior_journal:
        sources.append(_write(root / "update-transaction.json", {"format": "astrid-install-update/v1",
                       "operation_id": "c" * 32, "step": "complete", "update_job": {"operation_id": "3" * 32}}))
    before = {path: path.read_bytes() for path in sources}
    status = update.read_update_status(home)
    assert status["state"] == ("terminal" if job_state == "failed" else "recovery-needed")
    assert status.get("outcome") == ("failed" if job_state == "failed" else None)
    assert {path: path.read_bytes() for path in sources} == before
    assert (root / "update-transaction.json").exists() == prior_journal


@pytest.mark.parametrize("job_state", ["failed", "recovery-needed"])
def test_terminal_failure_with_pending_transaction_stays_recovery_needed(tmp_path, monkeypatch, job_state):
    home, root, data, selection, discovery, version, health, job, journal = _terminal_evidence(tmp_path, monkeypatch, job_state)
    journal["step"] = "switched"
    marker = _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data), "update_job": job})
    journal_path = _write(root / "update-transaction.json", journal)
    before = {path: path.read_bytes() for path in (selection, marker, journal_path)}
    monkeypatch.setattr(update, "_installer_lock_held", lambda home: True)
    status = update.read_update_status(home)
    assert status["state"] == "recovery-needed" and "outcome" not in status
    assert {path: path.read_bytes() for path in before} == before


def test_status_exposes_bounded_job_and_cleanup_metadata(tmp_path):
    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    _write(home / ".local/share/astrid-install.json", {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data),
    })
    _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data), "update_job": {
        "operation_id": "2" * 32, "state": "failed", "result": "launch failed",
        "job_name": "transient-job-" + "x" * 500, "cleanup_status": " residue\nrecorded ",
        "cleanup_error": "cleanup\nfailed", "launch_status": "failed", "launch_error": "manager\nrefused",
        "cleanup_residue": ["task-one", "task-two", "x" * 500, 4],
    }, "update_job_residue": [{
        "operation_id": "3" * 32, "cleanup_status": "residue", "cleanup_error": "old cleanup issue",
        "residue": "leftover job", "descriptor": {"name": "astrid-update-old"},
    }]})
    status = update.read_update_status(home)
    assert status["job_name"] == "transient-job-" + "x" * 146
    assert status["cleanup_status"] == "residue recorded"
    assert status["cleanup_error"] == "cleanup failed"
    assert status["launch_status"] == "failed"
    assert status["launch_error"] == "manager refused"
    assert status["cleanup_residue"] == ["task-one", "task-two", "x" * 120]
    assert status["owned_residue"] == [{
        "operation_id": "3" * 32, "cleanup_status": "residue", "cleanup_error": "old cleanup issue",
        "residue": "leftover job", "job_name": "astrid-update-old",
    }]


def test_status_keeps_pending_c2_active_while_installer_lock_is_held(tmp_path):
    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    _write(home / ".local/share/astrid-install.json", {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data),
    })
    _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data), "update_job": {
        "operation_id": "33333333333333333333333333333333", "state": "active", "message": "Updating.",
    }})
    _write(root / "update-transaction.json", {
        "operation_id": "c2-op", "step": "stopping", "update_job": {"operation_id": "33333333333333333333333333333333"},
    })
    lock_path = home / ".local/share/astrid-install.lock"
    lock_path.touch()
    with lock_path.open("r+b") as stream:
        update.platform.lock_file(stream.fileno())
        assert update.read_update_status(home)["state"] == "active"
        update.platform.unlock_file(stream.fileno())
    assert update.read_update_status(home)["state"] == "recovery-needed"

    _write(root / "update-transaction.json", {
        "operation_id": "c2-op", "step": "complete", "update_job": {"operation_id": "33333333333333333333333333333333"},
    })
    with lock_path.open("r+b") as stream:
        update.platform.lock_file(stream.fileno())
        assert update.read_update_status(home)["state"] == "active"
        update.platform.unlock_file(stream.fileno())
    assert update.read_update_status(home)["state"] == "recovery-needed"


def test_status_fails_conservatively_for_unmatched_or_corrupt_c2_journal(tmp_path):
    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    _write(home / ".local/share/astrid-install.json", {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data),
    })
    _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data), "update_job": {
        "operation_id": "44444444444444444444444444444444", "state": "updated", "result": "Updated to release 9.",
    }})
    _write(root / "update-transaction.json", {
        "operation_id": "old-c2", "step": "stopping", "result": "unrelated old C2 result",
    })
    status = update.read_update_status(home)
    assert status["state"] == "recovery-needed"
    assert status["result"] == "Recovery needed."
    assert "unrelated old C2 result" not in json.dumps(status)

    (root / "update-transaction.json").write_text("{")
    assert update.read_update_status(home)["state"] == "recovery-needed"


def test_status_reports_pending_c2_even_without_f1_job(tmp_path):
    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    _write(home / ".local/share/astrid-install.json", {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data),
    })
    _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data)})
    _write(root / "update-transaction.json", {"step": "stopping"})
    assert update.read_update_status(home) == {
        "available": False, "state": "recovery-needed", "result": "Recovery needed.",
        # R13b ruling: recovery-needed reads busy with remediation M1, as POST reports it.
        "self_update": False, "reason": "busy", "remediation": "M1",
    }


@pytest.mark.parametrize("reason", ["busy", "autostart-off"])
def test_status_projects_only_allowlisted_selection_reasons(tmp_path, monkeypatch, reason):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    admission = update.UpdateAdmission(SimpleNamespace())
    monkeypatch.setattr(admission, "_selection", lambda **_kwargs: (_ for _ in ()).throw(
        update.UpdateRefusal(reason, "selection refusal")))
    admission._helper = lambda *_args: pytest.fail("GET must not admit or launch an update")

    assert admission.status() == {"available": False, "reason": reason, "state": "none", "self_update": False}


def test_status_omits_noncontract_selection_reason(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    admission = update.UpdateAdmission(SimpleNamespace())
    monkeypatch.setattr(admission, "_selection", lambda **_kwargs: (_ for _ in ()).throw(
        update.UpdateRefusal("updater-unavailable", "selection refusal")))

    assert admission.status() == {
        "available": False, "reason": "needs-repair", "state": "none", "self_update": False}


def test_status_projects_linux_service_manager_reason_without_admission(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    monkeypatch.setattr(update.sys, "platform", "linux")
    admission = update.UpdateAdmission(SimpleNamespace())
    admission._selection = lambda **_kwargs: (None, {}, Path("/python"), Path("/agent"), Path("/runtime"), 1)
    calls = []

    def helper(_python, _agent, _runtime, payload):
        calls.append(payload)
        assert payload == {"action": "availability"}
        return {"available": False, "reason": "unsupported-service-manager"}

    admission._helper = helper
    assert admission.status() == {
        "available": False, "reason": "unsupported-service-manager", "state": "none", "self_update": False}
    assert calls == [{"action": "availability"}]


def test_status_preserves_allowlisted_service_manager_refusal(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    monkeypatch.setattr(update.sys, "platform", "linux")
    admission = update.UpdateAdmission(SimpleNamespace())
    admission._selection = lambda **_kwargs: (None, {}, Path("/python"), Path("/agent"), Path("/runtime"), 1)

    def helper(_python, _agent, _runtime, payload):
        assert payload == {"action": "availability"}
        raise update.UpdateRefusal("unsupported-service-manager", "user systemd is unavailable")

    admission._helper = helper
    assert admission.status() == {
        "available": False, "reason": "unsupported-service-manager", "state": "none", "self_update": False}


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(lambda: subprocess.TimeoutExpired(["python"], 300), id="timeout"),
        pytest.param(lambda: OSError("selected helper is unavailable"), id="invocation"),
        pytest.param(lambda: subprocess.SubprocessError("selected helper failed"), id="subprocess"),
    ],
)
def test_status_availability_contains_probe_invocation_failures(failure):
    admission = update.UpdateAdmission(SimpleNamespace())
    calls = []

    def helper(_python, _agent, _runtime, payload):
        calls.append(payload)
        raise failure()

    admission._helper = helper
    assert admission._status_availability(Path("/python"), Path("/agent"), Path("/runtime")) == {
        "available": False,
    }
    assert calls == [{"action": "availability"}]


@pytest.mark.parametrize("failure", ["timeout", "invocation", "subprocess", "nonzero", "malformed", "nonboolean"])
def test_status_projects_availability_probe_failures_as_unavailable_without_side_effects(tmp_path, monkeypatch, failure):
    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    monkeypatch.setattr(update.sys, "platform", "linux")
    selected = _write(update._install_record_path(home), {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data),
    })
    marker = _write(root / "install.json", {
        "owner": "haus.astrid.runtime", "data_root": str(data),
    })
    journal = _write(root / "update-transaction.json", {"step": "complete"})
    status_sources = {path: path.read_bytes() for path in (selected, marker, journal)}
    admission = update.UpdateAdmission(SimpleNamespace())
    admission._selection = lambda **_kwargs: (selected, {}, Path("/python"), Path("/agent"), Path("/runtime"), 1)
    admission.launcher = lambda _job: pytest.fail("GET must not launch an update")
    calls = []

    if failure == "nonboolean":
        def helper(_python, _agent, _runtime, payload):
            calls.append(payload)
            assert payload == {"action": "availability"}
            return {"available": "yes"}

        admission._helper = helper
    else:
        def run(command, *args, **kwargs):
            payload = json.loads(kwargs["input"])
            calls.append(payload)
            assert payload == {"action": "availability"}
            if failure == "timeout":
                raise subprocess.TimeoutExpired(command, 300)
            if failure == "invocation":
                raise OSError("selected helper is unavailable")
            if failure == "subprocess":
                raise subprocess.SubprocessError("selected helper failed")
            if failure == "malformed":
                return subprocess.CompletedProcess(command, 0, "{", "")
            return subprocess.CompletedProcess(
                command, 1, json.dumps({"reason": "inputs-unavailable", "message": "probe failed"}), "")

        monkeypatch.setattr(update.subprocess, "run", run)

    assert admission.status() == {
        "available": False, "reason": "needs-repair", "state": "none", "self_update": False}
    assert calls == [{"action": "availability"}]
    assert {path: path.read_bytes() for path in status_sources} == status_sources


def test_status_projects_busy_while_an_update_request_owns_admission(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    admission = update.UpdateAdmission(SimpleNamespace())
    admission._lock.acquire()
    try:
        assert admission.status() == {
            "available": False, "reason": "busy", "state": "none", "self_update": False}
    finally:
        admission._lock.release()


def test_helper_preserves_agent_busy_refusal_for_explicit_update(monkeypatch):
    admission = update.UpdateAdmission(SimpleNamespace())
    monkeypatch.setattr(update.subprocess, "run", lambda *_args, **_kwargs: subprocess.CompletedProcess(
        [], 1, json.dumps({"reason": "busy", "message": "Still reconciling."}), ""))

    with pytest.raises(update.UpdateRefusal) as error:
        admission._helper(Path("/python"), Path("/agent"), Path("/runtime"), {"action": "accept"})

    assert error.value.details["reason"] == "busy"
    assert str(error.value) == "Still reconciling."


def test_status_projects_unacknowledged_launching_as_recovery_needed(tmp_path):
    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    _write(home / ".local/share/astrid-install.json", {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data),
    })
    marker = _write(root / "install.json", {
        "owner": "haus.astrid.runtime", "data_root": str(data), "update_job": {
            "operation_id": "a" * 32, "state": "launching", "launch_status": "unknown",
            "message": "Update launch acknowledgement was lost.",
        },
    })
    before = marker.read_bytes()

    status = update.read_update_status(home)

    assert status["state"] == "recovery-needed"
    assert status["operation_id"] == "a" * 32
    assert status["result"] == "Recovery needed."
    assert marker.read_bytes() == before


def _admission_fixture(tmp_path, monkeypatch, launcher):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    monkeypatch.setattr(update, "assert_interruption_safe", lambda _root: None)
    root = tmp_path / "program with spaces"
    data = tmp_path / "data with spaces"
    selected_value = {"owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data)}
    selected = _write(home / ".local/share/astrid-install.json", selected_value)
    _write(root / "install.json", {})
    (root / "current").parent.mkdir(parents=True, exist_ok=True)
    (root / "current").write_bytes(b"old\n")
    version = {"root": str(root / "versions/old"), "python": str(root / "versions/old/python"),
               "profile": str(root / "versions/old/profile.json"), "identity": {"release": 4, "managed_by": None}, "env": {}}
    version_path = _write(root / "versions/old/version.json", version)
    _write(Path(version["profile"]), {"profile": "astrid", "source_checkout": str(root / "agent"),
                                      "runtime_checkout": str(root / "runtime")})
    daemon = SimpleNamespace(
        instance_id="old-instance", startup_identity={"release": 4, "managed_by": None},
        root=tmp_path / "realm", update_launcher=launcher,
    )
    admission = update.UpdateAdmission(daemon)
    snapshots = {selected: json.dumps(selected_value).encode(), root / "current": b"old\n",
                 version_path: json.dumps(version).encode()}
    python, agent, runtime = root / "versions/old/python", root / "agent", root / "runtime"
    admission._selection = lambda **_kwargs: (selected, snapshots, python, agent, runtime, 4)

    @contextmanager
    def idle(_selection):
        yield

    admission._installer_idle = idle
    prepared = []
    accepted = {}

    def helper(_python, _agent, _runtime, payload, **_kwargs):
        if payload.get("action") == "reconcile":
            return {"disposition": "prepare-new"}
        if payload.get("action") == "accept":
            accepted.update(payload)
            record = {"owner": "haus.astrid.runtime", "data_root": str(data), "update_job": {
                "operation_id": payload["operation_id"], "state": "accepted",
                "log_path": payload["log_path"], "target_release": payload["metadata"]["release"],
                "message": "Update accepted.",
            }}
            _write(root / "install.json", record)
            return record["update_job"]
        directory = Path(payload["directory"])
        directory.mkdir(exist_ok=True)
        manifest = directory / "manifest"
        bootstrap = directory / "bootstrap"
        manifest.write_bytes(b'{"release":5}')
        bootstrap.write_bytes(b"bootstrap")
        update.platform.owner_only(manifest)
        update.platform.owner_only(bootstrap)
        prepared.append(directory)
        return {"manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                "bootstrap_sha256": hashlib.sha256(bootstrap.read_bytes()).hexdigest(), "release": 5}

    admission._helper = helper
    return admission, accepted, prepared


def test_reconcile_before_manifest_and_newer_target_checks(tmp_path, monkeypatch):
    launches = []
    admission, _, prepared = _admission_fixture(tmp_path, monkeypatch, lambda job: launches.append(job))
    calls = []
    operation_id = "c" * 32

    def helper(_python, _agent, _runtime, payload, **_kwargs):
        calls.append(payload)
        assert payload["action"] == "reconcile"
        return {"disposition": "continued-existing", "job": {
            "operation_id": operation_id, "state": "launching",
        }}

    admission._helper = helper

    assert admission.request() == {
        "accepted": True, "state": "accepted", "operation_id": operation_id,
        "message": "Update continued.",
    }
    assert [call["action"] for call in calls] == ["reconcile"]
    assert prepared == []
    assert launches == []


def test_reconcile_terminal_result_prevents_preparation_and_new_launch(tmp_path, monkeypatch):
    launches = []
    admission, _, prepared = _admission_fixture(tmp_path, monkeypatch, lambda job: launches.append(job))
    operation_id = "d" * 32

    admission._helper = lambda _python, _agent, _runtime, payload, **_kwargs: {
        "disposition": "recovered-this-request", "job": {
            "operation_id": operation_id, "state": "rolled_back",
            "message": "Recovered your previous version — run Update again",
        },
    } if payload["action"] == "reconcile" else pytest.fail("P1 must finish before preparation")

    assert admission.request() == {
        "accepted": False, "state": "rolled_back", "operation_id": operation_id,
        "message": "Recovered your previous version — run Update again",
        "disposition": "recovered-this-request",
    }
    assert prepared == []
    assert launches == []


def test_lost_launcher_ack_keeps_durable_job_and_inputs_without_retry(tmp_path, monkeypatch):
    calls = []

    def lose_ack(job):
        calls.append(job)
        raise OSError("launcher response lost")

    admission, accepted, prepared = _admission_fixture(tmp_path, monkeypatch, lose_ack)
    with pytest.raises(update.UpdateRefusal) as error:
        admission.request()
    assert error.value.details["reason"] == "launch-acknowledgement-unknown"
    assert len(calls) == 1
    assert accepted["action"] == "accept"
    assert accepted["old_instance_id"] == "old-instance"
    assert accepted["metadata"]["release"] == 5
    assert prepared[0].exists()  # The accepted worker owns these selected bytes.
    status = update.read_update_status(Path.home(), available=True)
    assert status["state"] == "recovery-needed"
    assert status["operation_id"] == accepted["operation_id"]
    assert len(calls) == 1


def test_record_write_failure_cleans_prepared_inputs_and_never_launches(tmp_path, monkeypatch):
    calls = []
    admission, _, prepared = _admission_fixture(tmp_path, monkeypatch, lambda job: calls.append(job))
    real_helper = admission._helper

    def fail_accept(python, agent, runtime, payload, **kwargs):
        if payload.get("action") == "accept":
            raise update.UpdateRefusal("update-record-failed", "record failure")
        return real_helper(python, agent, runtime, payload, **kwargs)

    admission._helper = fail_accept
    with pytest.raises(update.UpdateRefusal) as error:
        admission.request()
    assert error.value.details["reason"] == "update-record-failed"
    assert prepared and not prepared[0].exists()
    assert calls == []


def test_unconfirmed_legacy_recovery_is_refused_without_a_second_launch(tmp_path, monkeypatch):
    launches = []
    admission, _, prepared = _admission_fixture(tmp_path, monkeypatch, lambda job: launches.append(job))
    real_selection = admission._selection
    selection_calls = []

    def selection(**kwargs):
        selection_calls.append(kwargs)
        return real_selection(**kwargs)

    admission._selection = selection
    real_helper = admission._helper
    helper_actions = []

    def helper(python, agent, runtime, payload, **kwargs):
        helper_actions.append(payload.get("action"))
        if payload.get("action") == "accept":
            # This is the terminal result of the Agent's locked reconciliation
            # of an earlier operation, not acceptance of this new UUID.
            return {"operation_id": "b" * 32, "state": "rolled_back",
                    "message": "Recovered your previous version — run Update again"}
        return real_helper(python, agent, runtime, payload, **kwargs)

    admission._helper = helper
    with pytest.raises(update.UpdateRefusal) as error:
        admission.request()

    assert selection_calls == [{"allow_pending": True, "require_autostart": False}]
    assert helper_actions == ["reconcile", None, "accept"]
    assert launches == []
    assert error.value.details["reason"] == "acknowledgement-unknown"
    assert str(error.value) == "The update result is uncertain. Check update status before taking another action."
    assert prepared and not prepared[0].exists()


@pytest.mark.parametrize(("disposition", "outcome", "message"), [
    ("recovered-this-request", "rolled_back", "Recovered your previous version — run Update again"),
    ("confirmed-prior", "updated", "Astrid updated. Reload to continue."),
])
def test_update_route_h3_returns_confirmed_reconciliation_conflict(
    tmp_path, monkeypatch, disposition, outcome, message,
):
    world = start_door_world(tmp_path)
    operation_id = "d" * 32
    try:
        admission, _, prepared = _admission_fixture(tmp_path, monkeypatch, None)
        admission.daemon = world.daemon
        admission._helper = lambda _python, _agent, _runtime, payload, **_kwargs: {
            "disposition": disposition,
            "job": {
                "operation_id": operation_id,
                "state": outcome,
                "message": message,
            },
        } if payload["action"] == "reconcile" else pytest.fail("H3 must not prepare or launch")
        world.daemon.update_admission = admission

        response = world.call("/api/runtime/v1/update", "POST", body=b"")

        assert response.status == 409
        body = response.json()
        assert body["code"] == "conflict"
        assert body["message"] == message
        assert isinstance(body["request_id"], str) and body["request_id"]
        assert body["details"] == {
            "kind": "update-reconciliation",
            "disposition": disposition,
            "operation_id": operation_id,
            "outcome": outcome,
            "confirmed": True,
            "blocker": "cleared",
            "new_admission": False,
            "next_action": "observe",
        }
        assert prepared == []
    finally:
        world.stop()


def test_update_route_h4_returns_recovery_refusal(tmp_path, monkeypatch):
    world = start_door_world(tmp_path)
    try:
        admission, _, prepared = _admission_fixture(tmp_path, monkeypatch, None)
        admission.daemon = world.daemon
        admission._helper = lambda _python, _agent, _runtime, payload, **_kwargs: {
            "disposition": "refused",
            "remediation": "M4",
        } if payload["action"] == "reconcile" else pytest.fail("H4 must not prepare or launch")
        world.daemon.update_admission = admission

        response = world.call("/api/runtime/v1/update", "POST", body=b"")

        assert response.status == 409
        body = response.json()
        assert body["code"] == "conflict"
        assert body["message"] == "Update needs recovery. No update was launched."
        assert isinstance(body["request_id"], str) and body["request_id"]
        assert body["details"] == {
            "reason": "busy",
            "kind": "update-recovery-refusal",
            "operation_id": None,
            "blocker": "held",
            "remediation": "M4",
        }
        assert prepared == []
    finally:
        world.stop()


def test_update_route_h5_returns_uncertain_acknowledgement(tmp_path, monkeypatch):
    world = start_door_world(tmp_path)
    launches = []
    try:
        def lose_ack(job):
            launches.append(job)
            raise OSError("launcher response lost")

        admission, _, prepared = _admission_fixture(tmp_path, monkeypatch, lose_ack)
        admission.daemon = world.daemon
        world.daemon.update_admission = admission

        response = world.call("/api/runtime/v1/update", "POST", body=b"")

        assert response.status == 409
        body = response.json()
        assert body["code"] == "conflict"
        assert body["message"] == "The update result is uncertain. Check update status before taking another action."
        assert isinstance(body["request_id"], str) and body["request_id"]
        assert body["details"] == {
            "reason": "acknowledgement-unknown",
            "operation_id": None,
            "next_action": "observe",
        }
        assert len(launches) == 1
        assert prepared and prepared[0].exists()
    finally:
        world.stop()


def test_update_route_logs_swallowed_oserror_but_keeps_public_refusal(tmp_path, monkeypatch, caplog):
    world = start_door_world(tmp_path)
    try:
        admission, _, _prepared = _admission_fixture(tmp_path, monkeypatch, None)
        admission.daemon = world.daemon
        real_helper = admission._helper

        def failing_prepare(python, agent, runtime, payload, **kwargs):
            if "action" not in payload:
                raise OSError("secret-disk-detail unreadable")
            return real_helper(python, agent, runtime, payload, **kwargs)

        admission._helper = failing_prepare
        world.daemon.update_admission = admission

        with caplog.at_level("WARNING", logger=update.__name__):
            response = world.call("/api/runtime/v1/update", "POST", body=b"")

        assert response.status == 409
        body = response.json()
        assert body["code"] == "conflict"
        assert body["message"] == "The selected installation or update inputs do not match this running Astrid."
        assert body["details"]["reason"] == "selection-or-inputs-invalid"
        raw = json.dumps(body)
        assert "secret-disk-detail" not in raw and "OSError" not in raw
        messages = [r.getMessage() for r in caplog.records if r.name == update.__name__]
        assert len(messages) == 1
        assert "swallowed OSError: secret-disk-detail unreadable" in messages[0]
        assert "step=failing_prepare at test_update_jobs.py:" in messages[0]
    finally:
        world.stop()


def test_update_route_preserves_frozen_accepted_response(tmp_path):
    world = start_door_world(tmp_path)
    accepted = {
        "accepted": True,
        "state": "accepted",
        "operation_id": "c" * 32,
        "message": "Update accepted.",
    }
    try:
        world.daemon.update_admission.request = lambda: accepted

        response = world.call("/api/runtime/v1/update", "POST", body=b"")

        assert response.status == 202
        assert response.json() == accepted
    finally:
        world.stop()


def test_post_refuses_saved_autostart_off_choice_before_preparation_or_launch(tmp_path, monkeypatch):
    admission, _, prepared = _admission_fixture(tmp_path, monkeypatch, lambda job: pytest.fail("must not launch"))
    selection_path, snapshots, python, agent, runtime, installed = admission._selection()
    selected = json.loads(snapshots[selection_path])
    selected["choices"] = {"autostart": False}
    snapshots[selection_path] = json.dumps(selected).encode()
    admission._selection = lambda **_kwargs: (selection_path, snapshots, python, agent, runtime, installed)
    with pytest.raises(update.UpdateRefusal) as error:
        admission.request()
    assert error.value.details["reason"] == "autostart-off"
    assert error.value.message == (
        "In-app update is unavailable while start at sign-in is off. "
        "Update from a terminal instead; your choice stays off.")
    assert prepared == []


# Reasons only GET /v1/update/status may say (update._REPORTED_REASONS beyond the helper and
# POST reasons). A POST /v1/update refusal must never carry one.
_GET_ONLY_REASONS = {"needs-repair", "managed-elsewhere"}


@pytest.mark.parametrize("choices", [{"autostart": "off"}, {"autostart": 0}, {"autostart": None}, "off", ["autostart"]],
                         ids=["string-off", "zero", "null", "not-a-dict-string", "not-a-dict-list"])
def test_post_with_malformed_saved_choices_refuses_with_a_post_legal_reason(tmp_path, monkeypatch, choices):
    """POST never says needs-repair (a GET-only reason). Malformed saved choices are selection-or-inputs-invalid."""
    admission, _, prepared = _admission_fixture(tmp_path, monkeypatch, lambda job: pytest.fail("must not launch"))
    selection_path, snapshots, python, agent, runtime, installed = admission._selection()
    selected = json.loads(snapshots[selection_path])
    selected["choices"] = choices
    snapshots[selection_path] = json.dumps(selected).encode()
    admission._selection = lambda **_kwargs: (selection_path, snapshots, python, agent, runtime, installed)
    with pytest.raises(update.UpdateRefusal) as error:
        admission.request()
    reason = error.value.details["reason"]
    assert reason not in _GET_ONLY_REASONS
    assert reason == "selection-or-inputs-invalid"
    assert error.value.message == "The selected installation or update inputs do not match this running Astrid."
    assert prepared == []


@pytest.mark.parametrize("legacy", [False, "off", "OFF"], ids=["false", "string-off", "string-upper-off"])
def test_legacy_preferences_autostart_is_not_a_saved_choice(tmp_path, monkeypatch, legacy):
    """No released Agent wrote preferences.autostart into the install selection record (R6).

    The Agent history (banodoco/astrid-agent, every ref) has readers of that key in the update
    guard and test fixtures that injected it, but no installer, CLI or served-installer code that
    wrote it; the Agent itself dropped the reads in 671c125fb ("nothing wrote that key"). The only
    saved choice is choices.autostart, so a stray preferences key neither refuses nor is read as off.
    """
    admission, _accepted, prepared = _admission_fixture(tmp_path, monkeypatch, None)
    selection_path, snapshots, python, agent, runtime, installed = admission._selection()
    selected = json.loads(snapshots[selection_path])
    selected["preferences"] = {"autostart": legacy}
    snapshots[selection_path] = json.dumps(selected).encode()
    selection_path.write_bytes(snapshots[selection_path])
    admission._selection = lambda **_kwargs: (selection_path, snapshots, python, agent, runtime, installed)
    real_helper = admission._helper

    def helper(python, agent, runtime, payload, **kwargs):
        if payload.get("action") == "launch":
            return {"state": "active", "launch_status": "acknowledged", "job_name": "job-1"}
        return real_helper(python, agent, runtime, payload, **kwargs)

    admission._helper = helper
    result = admission.request()
    assert result["accepted"] is True
    assert prepared and prepared[0].exists()


def test_production_launcher_uses_selected_python_helper_once(tmp_path, monkeypatch):
    admission, accepted, prepared = _admission_fixture(tmp_path, monkeypatch, None)
    selection_path, snapshots, python, agent, runtime, installed = admission._selection()
    selected = json.loads(snapshots[selection_path])
    selected["choices"] = {"autostart": True}
    snapshots[selection_path] = json.dumps(selected).encode()
    selection_path.write_bytes(snapshots[selection_path])
    admission._selection = lambda **_kwargs: (selection_path, snapshots, python, agent, runtime, installed)
    calls = []
    real_helper = admission._helper

    def helper(python, agent, runtime, payload, **kwargs):
        if payload.get("action") == "launch":
            calls.append((python, agent, runtime, payload))
            return {"state": "active", "launch_status": "acknowledged", "job_name": "job-1"}
        return real_helper(python, agent, runtime, payload, **kwargs)

    admission._helper = helper
    result = admission.request()
    assert result["accepted"] is True
    assert len(calls) == 1
    python, agent, runtime, payload = calls[0]
    assert str(python).endswith("/python")
    assert payload == {"action": "launch", "root": str(tmp_path / "program with spaces"),
                       "operation_id": accepted["operation_id"]}
    assert prepared[0].exists()


def test_known_helper_launch_failure_is_reported_without_retry(tmp_path, monkeypatch):
    admission, accepted, prepared = _admission_fixture(tmp_path, monkeypatch, None)
    calls = []
    real_helper = admission._helper

    def helper(python, agent, runtime, payload, **kwargs):
        if payload.get("action") == "launch":
            calls.append(payload)
            return {"launch_status": "failed", "launch_error": "systemd-run exited 1", "cleanup_residue": []}
        return real_helper(python, agent, runtime, payload, **kwargs)

    admission._helper = helper
    with pytest.raises(update.UpdateRefusal) as error:
        admission.request()
    assert error.value.details["reason"] == "launch-failed"
    assert "systemd-run exited 1" in str(error.value)
    assert len(calls) == 1
    assert accepted["operation_id"] == calls[0]["operation_id"]
    assert prepared[0].exists()


@pytest.mark.integration
@pytest.mark.parametrize("system", ["linux", "darwin", "win32"])
def test_authenticated_update_route_runs_selected_agent_platform_adapter(
    tmp_path, monkeypatch, system,
):
    """Real door POST -> Runtime helper action -> Agent adapter, with OS calls captured."""
    world = start_door_world(tmp_path)
    try:
        admission, accepted, prepared = _admission_fixture(tmp_path, monkeypatch, None)
        admission.daemon = world.daemon
        world.daemon.update_admission = admission
        helper_path = (Path(__file__).resolve().parents[2] / "astrid-agent"
                       / "astrid" / "installer" / "update_job_platform.py")
        agent_root = helper_path.parents[2]
        monkeypatch.syspath_prepend(str(agent_root))
        from astrid.installer import update_job as agent_update_job
        assert Path(agent_update_job.__file__).is_relative_to(agent_root)
        spec = importlib.util.spec_from_file_location("f1c_agent_update_job_platform", helper_path)
        adapter = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(adapter)
        captured = []

        def run(args):
            captured.append(args)
            stdout = "S-1-5-21-12345" if args[:1] == ["powershell.exe"] else ""
            return subprocess.CompletedProcess(args, 0, stdout=stdout, stderr="")

        monkeypatch.setattr(adapter.os, "getuid", getattr(adapter.os, "getuid", lambda: 501), raising=False)
        monkeypatch.setattr(adapter, "_run", run)
        real_describe, real_launch = adapter.describe, adapter.launch
        monkeypatch.setattr(adapter, "describe", lambda job, command: real_describe(job, command, system=system))
        monkeypatch.setattr(adapter, "launch", lambda descriptor, command, log: real_launch(
            descriptor, command, log, system=system))
        monkeypatch.setattr(agent_update_job, "_platform_api", lambda: adapter)
        real_helper = admission._helper
        launch_errors = []

        def helper(python, agent, runtime, payload, **kwargs):
            if payload.get("action") == "accept":
                real_helper(python, agent, runtime, payload, **kwargs)
                root = Path(payload["root"])
                marker_path = root / "install.json"
                marker = json.loads(marker_path.read_text(encoding="utf-8"))
                marker_job = marker["update_job"]
                marker_job.update({key: payload[key] for key in (
                    "operation_id", "job_name", "log_path", "data_root", "old_instance_id",
                    "old_identity", "old_version", "metadata",
                )})
                marker_job.update({"format": "astrid-update-job/v1", "program_root": str(root),
                                   "target_release": payload["metadata"]["release"],
                                   "state": "accepted", "autostart_snapshot": "on"})
                marker_path.write_text(json.dumps(marker), encoding="utf-8")
                return marker_job
            if payload.get("action") == "launch":
                try:
                    return agent_update_job.launch_job(Path(payload["root"]), payload["operation_id"])
                except Exception as failure:
                    launch_errors.append(failure)
                    return {"launch_status": "failed", "launch_error": str(failure)}
            return real_helper(python, agent, runtime, payload, **kwargs)

        admission._helper = helper
        response = world.call(
            "/api/runtime/v1/update", "POST", body=b"",
        )
        assert response.status == 202, (response.body, launch_errors)
        assert json.loads(response.body)["accepted"] is True
        assert accepted["action"] == "accept"
        assert prepared and prepared[0].exists()
        assert captured
        job_record = json.loads((Path(accepted["root"]) / "install.json").read_text(encoding="utf-8"))["update_job"]
        assert job_record["operation_id"] == json.loads(response.body)["operation_id"]
        assert job_record["job_name"] == "astrid-update-" + job_record["operation_id"]
        platform_command = job_record["platform"]["command"]
        if sys.platform == "win32":
            assert not any("run_job" in argument for argument in platform_command)
            worker_source = Path(platform_command[-1]).read_text(encoding="utf-8")
            assert "from astrid.installer.update_job import run_job" in worker_source
            command = [accepted["old_version"]["python"], "-B", "-X", "utf8", "-I"]
        else:
            assert any("run_job" in argument for argument in platform_command)
            command = [accepted["old_version"]["python"], "-B", "-X", "utf8", "-I", "-c"]
        if system == "linux":
            assert captured[0][:5] == ["systemd-run", "--user", "--no-block", "--expand-environment=no",
                                       f"--unit=astrid-update-{accepted['operation_id']}.service"]
            assert captured[0][captured[0].index("--") + 1:][:len(command)] == command
        elif system == "darwin":
            assert captured == [["launchctl", "bootstrap", f"gui/{adapter.os.getuid()}", captured[0][-1]]]
            plist_path = Path(captured[0][-1])
            assert plist_path.is_file()
            assert "KeepAlive" not in plist_path.read_text(encoding="utf-8")
        else:
            assert len(captured) == 3  # SID validation, current SID validation, then task registration/start
            task_script = __import__("base64").b64decode(captured[2][-1]).decode("utf-16le")
            assert "Register-ScheduledTask" in task_script
            assert "Start-ScheduledTask" in task_script
            assert "New-ScheduledTaskTrigger" not in task_script
    finally:
        world.stop()


def test_post_update_terminal_result_line_reads_back_through_status(tmp_path, monkeypatch):
    world = start_door_world(tmp_path)
    try:
        admission, _, _ = _admission_fixture(tmp_path, monkeypatch, None)
        admission.daemon = world.daemon
        world.daemon.update_admission = admission
        real_helper = admission._helper

        def helper(python, agent, runtime, payload, **kwargs):
            if payload.get("action") == "launch":
                return {"launch_status": "acknowledged"}
            return real_helper(python, agent, runtime, payload, **kwargs)

        admission._helper = helper
        response = world.call("/api/runtime/v1/update", "POST", body=b"")
        assert response.status == 202
        operation_id = response.json()["operation_id"]
        # The launched worker finishes: it records the terminal job and its result line.
        marker = tmp_path / "program with spaces" / "install.json"
        record = json.loads(marker.read_text())
        assert record["update_job"]["operation_id"] == operation_id
        record["update_job"].update(state="failed", result="line one\nline two")
        _write(marker, record)
        status = world.call("/api/runtime/v1/update/status").json()
        assert status["operation_id"] == operation_id
        assert status["state"] == "terminal" and status["outcome"] == "failed"
        assert status["result"] == "line one line two"
    finally:
        world.stop()


def _probe_admission(tmp_path, monkeypatch, platform, reply):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    monkeypatch.setattr(update.sys, "platform", platform)
    admission = update.UpdateAdmission(SimpleNamespace())
    admission._selection = lambda **_kwargs: (None, {}, Path("/python"), Path("/agent"), Path("/runtime"), 1)
    calls = []

    def helper(_python, _agent, _runtime, payload):
        calls.append(payload)
        return reply

    admission._helper = helper
    return admission, calls


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32"])
def test_self_update_is_true_when_helper_lists_its_actions_on_every_os(tmp_path, monkeypatch, platform):
    admission, calls = _probe_admission(
        tmp_path, monkeypatch, platform,
        {"available": True, "actions": ["availability", "reconcile", "prepare", "accept", "fail", "launch"]})

    assert admission.status() == {"available": True, "state": "none", "self_update": True, "reason": "none"}
    assert calls == [{"action": "availability"}]


@pytest.mark.parametrize("reply", [
    {"available": True},
    {"available": True, "actions": ["availability"]},
    {"available": True, "actions": "accept"},
])
def test_self_update_is_false_for_helpers_that_cannot_list_their_actions(tmp_path, monkeypatch, reply):
    admission, _calls = _probe_admission(tmp_path, monkeypatch, "darwin", reply)

    assert admission.status() == {"available": True, "state": "none", "self_update": False, "reason": "none"}


@pytest.mark.parametrize("managed_by, reason", [("pinokio", "managed-elsewhere"), ("source", "source")])
def test_status_reads_managed_elsewhere_for_pinokio_and_source_for_source(tmp_path, monkeypatch, managed_by, reason):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    daemon = SimpleNamespace(startup_identity={"managed_by": managed_by})
    monkeypatch.setattr(update, "normalize_startup_identity", lambda identity: identity)
    admission = update.UpdateAdmission(daemon)
    admission._helper = lambda *_args: pytest.fail("GET must not probe a managed-elsewhere install")

    assert admission.status() == {
        "available": False, "reason": reason, "state": "none", "self_update": False}


@pytest.mark.parametrize("failure", [
    ValueError("selected workspace does not match the live owner"),
    update.UpdateRefusal("recovery-needed", "The installer must recover first."),
    OSError("unreadable"),
])
def test_status_reads_needs_repair_for_unclassified_causes(tmp_path, monkeypatch, failure):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(update.Path, "home", classmethod(lambda _cls: home))
    admission = update.UpdateAdmission(SimpleNamespace())
    monkeypatch.setattr(admission, "_selection", lambda **_kwargs: (_ for _ in ()).throw(failure))

    assert admission.status() == {
        "available": False, "reason": "needs-repair", "state": "none", "self_update": False}


def test_status_emits_reason_in_a_non_none_state(tmp_path):
    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    _write(home / ".local/share/astrid-install.json", {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data)})
    _write(root / "install.json", {"owner": "haus.astrid.runtime", "data_root": str(data), "update_job": {
        "operation_id": "a" * 32, "state": "accepted"}})

    status = update.read_update_status(home, reason="busy", self_update=True)

    assert status["state"] == "recovery-needed"
    assert status["reason"] == "busy" and status["self_update"] is True


def test_self_update_actions_cover_every_action_the_request_path_sends():
    sent = set(re.findall(r'"action":\s*"([a-z-]+)"', Path(update.__file__).read_text()))
    # prepare is the request that carries no action key.
    assert sent and (sent | {"prepare"}) <= update._SELF_UPDATE_ACTIONS
    assert "reconcile" in update._SELF_UPDATE_ACTIONS and "fail" not in update._SELF_UPDATE_ACTIONS


def test_update_request_makes_temporary_folder_owner_only_not_validate_only(tmp_path, monkeypatch):
    world = start_door_world(tmp_path)
    try:
        admission, _, _prepared = _admission_fixture(tmp_path, monkeypatch, None)
        admission.daemon = world.daemon
        calls = {"owner_only": [], "private_directory": []}
        real_owner_only = update.platform.owner_only

        def recording_owner_only(path, *args, **kwargs):
            calls["owner_only"].append((path, kwargs))
            return real_owner_only(path, *args, **kwargs)

        monkeypatch.setattr(update.platform, "owner_only", recording_owner_only)
        monkeypatch.setattr(update.platform, "private_directory",
                            lambda path: calls["private_directory"].append(Path(path)))
        world.daemon.update_admission = admission

        world.call("/api/runtime/v1/update", "POST", body=b"")

        folders = [(p, kw) for p, kw in calls["owner_only"] if isinstance(p, Path) and p.name.startswith("astrid-update-")]
        assert folders and all(kw.get("directory") is True for _, kw in folders)
        assert not calls["private_directory"]
    finally:
        world.stop()

OBSERVED_OPERATION_ID = "3" * 32
# Generated from the versioned contract after Plan 80 (IP-2) added the
# cloneProjectMedia route and its schemas to workspace-v1.yaml, re-pinning the
# OpenAPI document and its schemas on top of Plan 35 (S35-2b3-runtime), which
# made expected_authority mandatory on the bound enumeration and lifecycle-event
# reads. Update status sits outside the contract, so observed_job must leave this
# schema digest unchanged.
BASE_SCHEMA_DIGEST = "sha256:5ccd314a0125039ad7261b51efd03b114a4a56c98c853e2ce00d527fb4409407"


def _observed(state="failed", **fields):
    return {"operation_id": OBSERVED_OPERATION_ID, "state": state, "message": "Worker exited 2.",
            "persisted": False, "exit_code": 2, **fields}


def _unresolved_install(tmp_path, job_state="active", job_extra=None, journal=None):
    home, root, data = tmp_path / "home", tmp_path / "program", tmp_path / "data"
    home.mkdir(exist_ok=True)
    _write(update._install_record_path(home), {
        "owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data)})
    job = {"operation_id": OBSERVED_OPERATION_ID, "state": job_state, "target_release": 9,
           "message": "Update running.", **(job_extra or {})}
    install = _write(root / "install.json", {
        "owner": "haus.astrid.runtime", "data_root": str(data), "update_job": job})
    if journal is not None:
        _write(root / "update-transaction.json", journal)
    return home, install


@pytest.mark.parametrize("job_state, job_extra", [
    ("active", {}),
    ("launching", {"launch_status": "acknowledged"}),
])
@pytest.mark.parametrize("observed_state, expected_state, expected_outcome", [
    ("failed", "terminal", "failed"),
    ("recovery-needed", "recovery-needed", None),
])
def test_observed_dead_worker_settles_an_unresolved_job_read_only(
        tmp_path, job_state, job_extra, observed_state, expected_state, expected_outcome):
    home, install = _unresolved_install(tmp_path, job_state, job_extra)
    before = hashlib.sha256(install.read_bytes()).hexdigest()

    status = update.read_update_status(home, available=True, observed_job=_observed(observed_state))

    assert status["state"] == expected_state
    assert status.get("outcome") == expected_outcome
    assert status["result"] == "Worker exited 2."
    assert status["persisted"] is False
    assert status["operation_id"] == OBSERVED_OPERATION_ID
    assert hashlib.sha256(install.read_bytes()).hexdigest() == before


@pytest.mark.parametrize("terminal_state", ["failed", "updated", "rolled_back"])
@pytest.mark.parametrize("observed_state", ["failed", "recovery-needed"])
def test_observed_job_never_overrides_a_terminal_install_record(tmp_path, terminal_state, observed_state):
    home, install = _unresolved_install(tmp_path, terminal_state)
    before = hashlib.sha256(install.read_bytes()).hexdigest()
    without = update.read_update_status(home, available=True)

    status = update.read_update_status(home, available=True, observed_job=_observed(observed_state))

    assert status == without
    assert "persisted" not in status
    assert hashlib.sha256(install.read_bytes()).hexdigest() == before
    if terminal_state == "failed":
        assert status["state"] == "terminal" and status["outcome"] == "failed"


@pytest.mark.parametrize("job_state", ["launching", "active"])
def test_absent_observed_job_leaves_an_unresolved_job_unchanged(tmp_path, job_state):
    home, _install = _unresolved_install(tmp_path, job_state, {"launch_status": "acknowledged"})

    status = update.read_update_status(home, available=True)

    assert status["state"] == "active"
    assert status["result"] == "Update running."
    assert "persisted" not in status and "outcome" not in status
    assert update.read_update_status(home, available=True, observed_job=None) == status


def test_observed_job_for_another_operation_does_not_settle_this_job(tmp_path):
    home, _install = _unresolved_install(tmp_path, "active")
    other = _observed(operation_id="4" * 32)

    status = update.read_update_status(home, available=True, observed_job=other)

    assert status["state"] == "active"
    assert "persisted" not in status


def test_observed_dead_worker_is_read_only_against_pending_journal(tmp_path):
    journal = {"step": "stopping", "operation_id": "5" * 32}
    home, install = _unresolved_install(tmp_path, "active", journal=journal)
    before = {path: path.read_bytes() for path in (install, install.parent / "update-transaction.json")}

    status = update.read_update_status(home, available=True, observed_job=_observed("failed"))

    assert status["state"] == "terminal" and status["outcome"] == "failed"
    assert status["persisted"] is False
    assert {path: path.read_bytes() for path in before} == before


def test_status_poll_shows_dead_worker_from_availability_reply(tmp_path, monkeypatch):
    admission, calls = _probe_admission(tmp_path, monkeypatch, "linux", {
        "available": True, "actions": sorted(update._SELF_UPDATE_ACTIONS),
        "observed_job": _observed("failed", message="Failed: exit 2."),
    })
    home, install = _unresolved_install(tmp_path, "active")
    before = hashlib.sha256(install.read_bytes()).hexdigest()

    status = admission.status()

    assert calls == [{"action": "availability"}]
    assert status["state"] == "terminal" and status["outcome"] == "failed"
    assert status["result"] == "Failed: exit 2."
    assert status["persisted"] is False
    assert status["self_update"] is True and status["reason"] == "none"
    assert hashlib.sha256(install.read_bytes()).hexdigest() == before


def test_availability_passes_observed_job_through_only_when_well_formed():
    observed = _observed("recovery-needed")
    admission = update.UpdateAdmission(SimpleNamespace())
    admission._helper = lambda *_args: {"available": True, "actions": sorted(update._SELF_UPDATE_ACTIONS),
                                        "observed_job": observed}

    assert admission._status_availability(Path("/p"), Path("/a"), Path("/r")) == {
        "available": True, "self_update": True, "observed_job": observed}


def test_availability_without_observed_job_adds_no_key():
    admission = update.UpdateAdmission(SimpleNamespace())
    admission._helper = lambda *_args: {"available": False, "reason": "busy"}

    assert admission._status_availability(Path("/p"), Path("/a"), Path("/r")) == {
        "available": False, "self_update": False, "reason": "busy"}


@pytest.mark.parametrize("observed", [
    _observed("updated"),
    _observed("active"),
    _observed("failed", persisted=True),
    _observed("failed", persisted=None),
    _observed("failed", operation_id="not-hex"),
    _observed("failed", message=None),
    {"state": "failed", "message": "Worker exited 2.", "persisted": False},
    "failed",
])
def test_availability_drops_malformed_observed_job(observed):
    admission = update.UpdateAdmission(SimpleNamespace())
    admission._helper = lambda *_args: {"available": True, "actions": [], "observed_job": observed}

    assert "observed_job" not in admission._status_availability(Path("/p"), Path("/a"), Path("/r"))


def test_observed_job_leaves_the_contract_schema_digest_unchanged():
    from generators.generate import contract_digest
    from runtime_protocol.contract_metadata import SCHEMA_DIGEST

    assert contract_digest() == BASE_SCHEMA_DIGEST == SCHEMA_DIGEST
    contract = Path(__file__).parents[1] / "contract"
    assert not any("observed_job" in path.read_text(encoding="utf-8")
                   for path in contract.rglob("*") if path.is_file())
