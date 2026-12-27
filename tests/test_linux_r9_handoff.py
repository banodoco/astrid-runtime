"""The systemd manager is simulated. Linux process, pidfd and owner fences are real."""
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from astrid_runtime.bootstrap import BootstrapError, SourceProfile
from astrid_runtime.runtime_boundary import LocalRuntimeBoundary
from runtime_protocol import linux_r9_handoff as handoff, native_owner_peer, platform
from runtime_protocol.process_binding import ProcessBindingError
from tests.lanes import requires_linux_tree_custody
from tests.test_linux_runtime_boundary_native import _SERVICE, _detached_release_15_stop


pytestmark = requires_linux_tree_custody
_UNIT = "astrid-r1.service"
_ID = {"release": 9, "managed_by": None}
_INVOCATION = "45" * 16


# Exact fixed R9 entry point from the handoff installer.
_WRAPPER = r'''#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
version=$(cat "$root/current")
case "$version" in ""|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*) exit 2;; esac
[ ${#version} -le 64 ] || exit 2
exec "$root/versions/$version/bin/runtime" "$@"
'''


def _write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value))
    path.chmod(0o600)
    return path


@pytest.fixture
def install(tmp_path, monkeypatch):
    state = tmp_path / "state"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(state))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("INVOCATION_ID", _INVOCATION)
    monkeypatch.delenv("ASTRID_INSTALL_RELEASE", raising=False)
    monkeypatch.delenv("ASTRID_INSTALL_MANAGED_BY", raising=False)
    program = tmp_path / "program"
    data = tmp_path / "data-r1"
    realm = data / "runtime/realms/astrid"
    realm.mkdir(parents=True)
    root = program / "versions/r9"
    python = root / "py/bin/python"
    python.parent.mkdir(parents=True)
    python.symlink_to(sys.executable)
    stamp = {"ASTRID_INSTALL_RELEASE": "9", "ASTRID_INSTALL_MANAGED_BY": ""}
    version = dict(root=str(root), python=str(python), profile=str(root / "profile.json"),
                   identity=_ID, env=stamp)
    _write(root / "version.json", version)
    manifest = _write(root / "manifest.json", dict(release=9, agent={"sha": handoff._AGENT},
                                                   runtime={"sha": handoff._RUNTIME}))
    pointer = _write(program / "current", "r9\n")
    common = dict(owner="haus.astrid.runtime", data_root=str(data),
                  retained_r0_data_root=str(tmp_path / "data"), service_label=_UNIT)
    marker = _write(program / "install.json", common)
    selection = _write(state / "astrid-install.json", dict(common, program_root=str(program),
                       identity=_ID, version=version, realm_id="astrid", realm_root=str(realm)))
    log = tmp_path / "runtime-service.log"
    registration = _write(state / "astrid-r1-registration.json",
                          dict(version=1, system="linux", phase="disabled", candidate=version, program_root=str(program),
                               r0_data_root=str(tmp_path / "data"), r1_data_root=str(data),
                               realm_id="astrid", log=str(log)))
    action = [str(program / "bin/runtime"), "run", "--profile", "astrid", "--data-root", str(data)]
    declared = " ".join(f'"{item}"' for item in action)
    unit = _write(tmp_path / "config/systemd/user" / _UNIT,
                  f'[Unit]\nDescription=Astrid Runtime R1\n\n[Service]\nExecStart={declared}\n'
                  'Restart=on-failure\nRestartSec=5\nKillMode=mixed\nTimeoutStopSec=90\n'
                  f'StandardOutput="append:{log}"\nStandardError="append:{log}"\n'
                  '\n[Install]\nWantedBy=default.target\n')
    script = _write(root / "bin/runtime.py",
                    f"import os, sys\nos.environ.update({stamp!r})\nprint('ready', flush=True)\nsys.stdin.read()\n")
    _write(program / "bin/runtime", _WRAPPER).chmod(0o755)
    _write(root / "bin/runtime", f'#!/bin/sh\nset -eu\nexec {python} -X utf8 -I {script} "$@"\n').chmod(0o755)
    argv = [str(python), "-X", "utf8", "-I", str(script), *action[1:]]
    uid = os.getuid()
    group = f"/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{_UNIT}"
    fields = dict(Id=_UNIT, ControlGroup=group, ActiveState="active", SubState="running", LoadState="loaded",
                  FragmentPath=str(unit), NeedDaemonReload="no", DropInPaths="", InvocationID=_INVOCATION,
                  ExecStart="{ path=" + action[0] + " ; argv[]=" + " ".join(action) + " ; ignore_errors=no ; "
                            "start_time=[n/a] ; stop_time=[n/a] ; pid=1 ; code=(null) ; status=0/0 }")
    monkeypatch.setattr(native_owner_peer, "_service_control_group", lambda pid: group)
    calls = []
    real = subprocess.run

    def show(argv, **kwargs):
        if argv[:3] != ["systemctl", "--user", "show"]:
            return real(argv, **kwargs)
        assert argv[3] == _UNIT and "--all" in argv and kwargs["check"]
        calls.append(argv)
        values = {key: value() if callable(value) else value for key, value in fields.items()}
        values["ExecStart"] = values["ExecStart"].replace("pid=1 ;", f'pid={values["MainPID"]} ;')
        shown = "".join(f"{key}={value}\n" for key, value in values.items())
        return subprocess.CompletedProcess(argv, 0, stdout=shown)

    monkeypatch.setattr(subprocess, "run", show)
    return SimpleNamespace(state=state, data=data, root=root, realm=realm, unit=unit, python=python,
                           marker=marker, selection=selection, pointer=pointer, manifest=manifest,
                           registration=registration, script=script, argv=argv, action=action, stamp=stamp, fields=fields, calls=calls)


@pytest.fixture
def owner(install, request):
    mode = getattr(request, "param", "")
    argv = list(install.action)
    env = dict(os.environ)
    if mode == "conflicting-stamp":
        env["ASTRID_INSTALL_RELEASE"] = "15"
    if mode == "missing-invocation":
        env.pop("INVOCATION_ID")
    if mode == "wrong-argv":
        argv.append("--other")
    with subprocess.Popen(argv, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
        try:
            assert child.stdout.readline().strip() == "ready"
            install.fields["MainPID"] = str(child.pid)
            install.child = child
            install.expected = platform.process_identity(child.pid)
            install.proof = handoff.Release9Handoff(install.realm, lambda: _ID)
            yield install
        finally:
            child.stdin.close()
            child.wait(timeout=5)


def _retain(owner):
    return owner.proof.retain(native_owner_peer.OwnerPeerAbsent("absent"), expected=owner.expected)


@pytest.mark.needs_real_pidfd
def test_unstamped_generated_r9_launcher_proves_same_systemd_invocation_on_both_sides_of_pidfd(owner):
    with pytest.raises(ProcessBindingError, match="no installed release"):
        native_owner_peer.process_startup_identity(owner.child.pid)
    with _retain(owner) as handle:
        assert len(owner.calls) == 2
        assert handle.authority == "pidfd"
        handle.verify(owner.expected)
        owner.proof.recheck(owner.child.pid)
        assert len(owner.calls) == 3
        owner.fields["InvocationID"] = "a" * 32
        with pytest.raises(ProcessBindingError):
            owner.proof.recheck(owner.child.pid, draining=True)
    assert owner.child.poll() is None


@pytest.mark.needs_real_pidfd
@pytest.mark.parametrize("when", [1, 2])
@pytest.mark.parametrize("field,value", [
    ("InvocationID", "2" * 32), ("MainPID", "0"), ("ControlGroup", "/system.slice/astrid-r1.service"),
    ("ExecStart", "different"), ("FragmentPath", "/other"), ("DropInPaths", "/overrides.conf"),
    ("Id", "other.service"), ("NeedDaemonReload", "yes"), ("LoadState", "not-found"),
    ("ActiveState", "inactive"), ("SubState", "exited"),
])
def test_unproven_or_replaced_unit_never_transfers_custody(owner, field, value, when):
    original = owner.fields[field]
    owner.fields[field] = lambda: value if len(owner.calls) == when else original
    with pytest.raises(ProcessBindingError):
        _retain(owner)
    assert len(owner.calls) == when
    assert owner.child.poll() is None


@pytest.mark.parametrize("owner", ["conflicting-stamp", "missing-invocation", "wrong-argv"], indirect=True)
def test_foreign_process_rejected_before_pidfd(owner):
    with pytest.raises(ProcessBindingError):
        _retain(owner)
    assert len(owner.calls) == 1


@pytest.mark.parametrize("field,changes", [
    ("marker", {"service_label": "astrid.service"}), ("selection", {"managed_by": "pinokio"}),
    ("selection", {"uninstalled": True}), ("marker", {"identity": _ID}),
    ("selection", {"identity": {"release": 15, "managed_by": None}}),
    ("selection", {"identity": {"release": 9.0, "managed_by": None}}),
    ("selection", {"realm_root": "/other"}), ("selection", {"r1_data_root": "/other"}),
    ("registration", {"phase": "registering"}), ("registration", {"system": "darwin"}), ("registration", {"candidate": {}}),
    ("manifest", {"release": 15}), ("manifest", {"agent": {"sha": "a" * 40}}),
])
def test_install_record_conflicts_refused_without_systemd_or_pidfd(owner, field, changes):
    path = getattr(owner, field)
    _write(path, {**json.loads(path.read_text()), **changes})
    with pytest.raises(ProcessBindingError):
        _retain(owner)
    assert not owner.calls


@pytest.mark.parametrize("failure", ["link", "writable", "duplicate", "pointer", "unit", "shell", "wrapper", "no-owner", "other-error"])
def test_malformed_or_ambiguous_evidence_is_never_authority(owner, failure):
    if failure == "link":
        owner.selection.symlink_to(owner.selection.rename(owner.state / "foreign"))
    elif failure == "writable":
        owner.selection.chmod(0o666)
    elif failure == "duplicate":
        _write(owner.selection, '{"owner":"bad",' + owner.selection.read_text()[1:])
    elif failure == "pointer":
        _write(owner.pointer, "../r9\n")
    elif failure == "unit":
        _write(owner.unit, owner.unit.read_text() + "ExecStart=/bin/false\n")
    elif failure == "shell":
        _write(owner.root / "bin/runtime", "exec /other")
    elif failure == "wrapper":
        _write(Path(owner.action[0]), "#!/bin/sh\nexit 1\n")
    elif failure == "no-owner":
        owner.proof.read_identity = lambda: None
    with pytest.raises(ProcessBindingError):
        if failure == "other-error":
            owner.proof.retain(ProcessBindingError("other"), expected=owner.expected)
        else:
            _retain(owner)
    assert not owner.calls


@pytest.mark.needs_real_pidfd
def test_same_content_replacement_between_attestations_refuses_even_unchanged_pid(owner):
    def replace():
        updated = _write(owner.state / "new", owner.selection.read_text())
        updated.replace(owner.selection)
        return str(owner.child.pid)

    owner.fields["MainPID"] = replace
    with pytest.raises(ProcessBindingError, match="attestation changed"):
        _retain(owner)
    assert len(owner.calls) == 2
    assert owner.child.poll() is None


@pytest.mark.needs_real_pidfd
@pytest.mark.parametrize("change", [None, "post-pidfd", "before-term"])
def test_detached_r9_runtime_boundary_signal_requires_continuous_custody(install, change):
    # The legacy launcher execs Python first, then sets the stamp before calling
    # the in-process CLI. Only the CLI is substituted by the real-health fixture.
    support = install.data / "runtime"
    lock = support / "instance.lock"
    service_args = ["--support-root", str(support), "--owner-lock", str(lock),
                    "--root", str(install.realm), "--realm-id", "astrid", "--no-rendezvous"]
    _write(install.script, "import os, sys\n"
           f"sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})\n"
           f"os.environ.update({install.stamp!r})\n"
           f"sys.argv[1:] = {service_args!r}\n" + _SERVICE)
    command = (sys.executable, "-c", f"import os; os.execv({install.action[0]!r}, {install.action!r})")
    profile = SourceProfile(profile="astrid", runtime_checkout=str(install.root),
                            source_checkout=str(install.root), runtime_command=command)
    boundary = LocalRuntimeBoundary(wait_seconds=5)
    try:
        result = boundary.start(realm_id="astrid", realm_root=install.realm, owner_lock=lock, source_profile=profile)
        process, _, detached, kwargs, protected = _detached_release_15_stop((boundary, support, result))
        install.fields["MainPID"] = str(process.pid)
        original = install.fields["InvocationID"]
        reject_at = {"post-pidfd": 2, "before-term": 3}.get(change)
        install.fields["InvocationID"] = lambda: "9" * 32 if len(install.calls) == reject_at else original
        if change:
            before = [path.read_bytes() for path in protected]
            with pytest.raises(BootstrapError, match="invocation"):
                detached.stop_owner(**kwargs)
            assert process.poll() is None
            assert [path.read_bytes() for path in protected] == before
            assert len(install.calls) == reject_at
        else:
            assert detached.stop_owner(**kwargs)["state"] == "stopped"
            assert len(install.calls) == 3
            assert process.wait(timeout=5) == -platform.TERM
    finally:
        if boundary._process is not None:
            if boundary._process.poll() is None:
                boundary._process.kill()
            boundary._process.wait(timeout=5)
            boundary.stop()
