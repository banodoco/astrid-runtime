"""Darwin owner handoff for macOS installs the Runtime must still be able to stop.

Two release-blocking macOS repairs live here. The Runtime half of the fresh
install withdraws a foreground pack-host that never bound the rendezvous. The
legacy half stops a Release 9 owner, which never bound one at all, by proving
through the owner's own records, the user's launchd and the retained Mach
right that the exact process is that install's service.

The native macOS APIs are replaced by injected attestation and a faked Mach
capture, so the fence order and every refusal are exercised on every host. The
real macOS path is the ``darwin_native`` lane's.
"""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import plistlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading

import pytest

from tests.lanes import requires_linux_tree_custody

from astrid_runtime import runtime_boundary
from astrid_runtime.bootstrap import BootstrapError, SourceProfile
from astrid_runtime.custody_broker import (
    ACTIVE_CAPABILITY_NAME,
    NATIVE_CAPABILITY_VERSION,
    CustodyError,
    NativeProcessCustody,
    default_process_identity,
)
from astrid_runtime.runtime_boundary import LocalRuntimeBoundary
from runtime_protocol import (
    darwin_process_binding as darwin,
    native_owner_peer,
    platform,
    process_binding,
    services,
)


INSTANCE = "b" * 32
RELEASE_9 = {"release": 9, "managed_by": None}
_MACH_PID = 4242
_MACH_START = 1_700_000_000
_MACH_ROW = {"pid": _MACH_PID, "uid": 501, "parent_pid": 1,
             "start_sec": _MACH_START, "start_usec": 11, "status": 2}
_MACH_IDENTITY = {"pid": _MACH_PID, "uid": 501,
                  "birth_id": darwin._ps_lstart_birth(_MACH_START)}
_LABEL = "haus.astrid.runtime.r1"
_RUNTIME_SCRIPT = "import sys;from astrid_runtime.cli import main;sys.exit(main(['run','--profile','astrid']))"
_ARGUMENTS = ["/usr/bin/python3", "-X", "utf8", "-I", "-c", _RUNTIME_SCRIPT]
_LAUNCHCTL_SHOW = f"""gui/501/{_LABEL} = {{
\tactive count = 1
\tpath = /Users/x/Library/LaunchAgents/{_LABEL}.plist
\ttype = LaunchAgent
\tstate = running

\tprogram = /usr/bin/python3
\targuments = {{
\t\t{_ARGUMENTS[0]}
\t\t-X
\t\tutf8
\t\t-I
\t\t-c
\t\t{_RUNTIME_SCRIPT}
\t}}

\tpid = 4242
}}
"""


@pytest.fixture
def darwin_parent():
    """The private owner-socket parent; a Darwin rendezvous path caps at 103 bytes."""
    path = Path(tempfile.mkdtemp(prefix="r9", dir="/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _owning(monkeypatch, parent, *, made=False):
    """Select the Darwin rendezvous inside ``parent``; return the owner path."""
    monkeypatch.setattr(process_binding, "backend", lambda: "darwin")
    monkeypatch.setattr(platform, "handoff_socket_parent", lambda: parent)
    address = Path(native_owner_peer._address(INSTANCE))
    if made:
        address.parent.mkdir(mode=0o700)
    return address


def _absent():
    return native_owner_peer.OwnerPeerAbsent("nothing listens")


# --- OwnerPeerAbsent at the Darwin probe (patch A) ---------------------------

def test_probe_reports_a_missing_darwin_rendezvous_as_owner_peer_absent(darwin_parent, monkeypatch):
    address = _owning(monkeypatch, darwin_parent)
    assert not address.parent.exists()
    with pytest.raises(native_owner_peer.OwnerPeerAbsent) as absent:
        native_owner_peer.retain_owner_peer(INSTANCE, expected=_MACH_IDENTITY)
    assert "native Darwin Runtime owner authority unavailable" in str(absent.value)
    assert not address.parent.exists()


def test_probe_reports_a_stale_darwin_socket_as_owner_peer_absent(darwin_parent, monkeypatch):
    address = _owning(monkeypatch, darwin_parent, made=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(address))
    listener.close()
    address.chmod(0o600)
    with pytest.raises(native_owner_peer.OwnerPeerAbsent):
        native_owner_peer.retain_owner_peer(INSTANCE, expected=_MACH_IDENTITY)


def test_an_answering_darwin_peer_is_never_reported_absent(darwin_parent, monkeypatch):
    """Only an unbound name is absence: a live peer still has to prove itself."""
    address = _owning(monkeypatch, darwin_parent, made=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(address))
    address.chmod(0o600)
    listener.listen(1)

    def refuse(connection, *, expected=None):
        raise process_binding.ProcessBindingError(
            "Darwin retained process differs from expected incarnation")

    monkeypatch.setattr(process_binding, "retain_peer", refuse)
    try:
        with pytest.raises(process_binding.ProcessBindingError) as refusal:
            native_owner_peer.retain_owner_peer(INSTANCE, expected=_MACH_IDENTITY)
        assert not isinstance(refusal.value, native_owner_peer.OwnerPeerAbsent)
    finally:
        listener.close()


def test_a_silent_darwin_listener_is_never_reported_absent(darwin_parent, monkeypatch):
    """An accepted connection that never answers is not an unbound name either."""
    address = _owning(monkeypatch, darwin_parent, made=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(address))
    address.chmod(0o600)
    listener.listen(1)
    held = []

    def serve():
        try:
            connection, _ = listener.accept()
        except OSError:
            return
        held.append(connection)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with pytest.raises(process_binding.ProcessBindingError) as refusal:
            native_owner_peer.retain_owner_peer(INSTANCE, expected=_MACH_IDENTITY)
        assert not isinstance(refusal.value, native_owner_peer.OwnerPeerAbsent)
        assert "timed out" in str(refusal.value)
    finally:
        listener.close()
        for connection in held:
            connection.close()
        thread.join(2.0)


# --- The Release 9 legacy owner and its fences (patch B) ---------------------

class _FakeMachRight:
    """Stands in for the one Mach task-name send right ``_capture`` retains."""

    def __init__(self, value):
        self.value = dict(value)
        self.closed = False

    def read(self):
        if self.closed:
            raise darwin.DarwinBindingError("Darwin retained Mach authority is closed")
        return dict(self.value)

    def close(self):
        self.closed = True


def _fake_mach_capture(monkeypatch, *, capture=None):
    calls = []

    def capture_right(pid, *, expected=None):
        calls.append((pid, expected))
        if capture is not None:
            raise capture
        value = {"pid": pid, "uid": expected["uid"], "words": [0] * 8, "pidversion": 1}
        return _FakeMachRight(value), dict(_MACH_ROW), dict(value)

    monkeypatch.setattr(darwin, "_capture", capture_right)
    monkeypatch.setattr(darwin, "_live", lambda pid: dict(_MACH_ROW))
    return calls


class _Attestation:
    """The caller's own launchd record, read before and after the Mach right."""

    def __init__(self, pid, *, answers=None):
        self.pid = pid
        self.answers = answers
        self.shown = []

    def __call__(self, pid):
        self.shown.append(pid)
        if self.answers is not None:
            return self.answers[len(self.shown) - 1]
        return {"label": _LABEL, "pid": self.pid, "program_arguments": list(_ARGUMENTS)}


@pytest.mark.parametrize("recorded", [
    None,
    {"release": 9, "managed_by": "pinokio"},
    {"release": 8, "managed_by": None},
    {"release": 10, "managed_by": None},
    {"release": "9", "managed_by": None},
])
def test_only_a_release_9_record_selects_the_launchd_handoff(monkeypatch, recorded):
    calls = _fake_mach_capture(monkeypatch)
    attest = _Attestation(_MACH_PID)
    absent = _absent()
    # A missing rendezvous alone identifies nothing: the original refusal is
    # re-raised unchanged and launchd is never consulted.
    with pytest.raises(native_owner_peer.OwnerPeerAbsent) as refusal:
        native_owner_peer.retain_legacy_darwin_service_owner(
            absent, expected=_MACH_IDENTITY, recorded_identity=recorded, attest=attest)
    assert refusal.value is absent
    assert attest.shown == [] and calls == []


def test_a_non_absent_argument_is_refused(monkeypatch):
    _fake_mach_capture(monkeypatch)
    with pytest.raises(process_binding.ProcessBindingError) as refusal:
        native_owner_peer.retain_legacy_darwin_service_owner(
            process_binding.ProcessBindingError("answering peer refused"),
            expected=_MACH_IDENTITY, recorded_identity=RELEASE_9, attest=_Attestation(_MACH_PID))
    assert not isinstance(refusal.value, native_owner_peer.OwnerPeerAbsent)


@pytest.mark.parametrize("expected", [
    None, {}, {"pid": 0, "uid": 501, "birth_id": "x"}, {"pid": True, "uid": 501, "birth_id": "x"},
])
def test_an_unusable_owner_pid_never_reaches_launchd(monkeypatch, expected):
    calls = _fake_mach_capture(monkeypatch)
    attest = _Attestation(_MACH_PID)
    with pytest.raises(process_binding.ProcessBindingError, match="PID is invalid"):
        native_owner_peer.retain_legacy_darwin_service_owner(
            _absent(), expected=expected, recorded_identity=RELEASE_9, attest=attest)
    assert attest.shown == [] and calls == []


def test_a_non_callable_attestation_is_refused(monkeypatch):
    _fake_mach_capture(monkeypatch)
    with pytest.raises(process_binding.ProcessBindingError, match="attestation is unavailable"):
        native_owner_peer._retain_darwin_service_main(_MACH_IDENTITY, attest="launchctl print")


def test_the_release_9_owner_is_retained_when_launchd_and_the_kernel_agree(monkeypatch):
    calls = _fake_mach_capture(monkeypatch)
    attest = _Attestation(_MACH_PID)
    handle = native_owner_peer.retain_legacy_darwin_service_owner(
        _absent(), expected=_MACH_IDENTITY, recorded_identity=RELEASE_9, attest=attest)
    try:
        # The manager is asked before and again after the Mach right is held,
        # and the right is only ever captured for the expected incarnation.
        assert attest.shown == [_MACH_PID, _MACH_PID]
        assert calls == [(_MACH_PID, _MACH_IDENTITY)]
        assert isinstance(handle, darwin.PeerHandle)
        assert {key: handle.identity[key] for key in _MACH_IDENTITY} == _MACH_IDENTITY
        assert handle.verify(_MACH_IDENTITY)["pid"] == _MACH_PID
    finally:
        handle.close()
    assert handle._native.closed


def test_the_attestation_must_not_change_while_the_mach_right_is_held(monkeypatch):
    calls = _fake_mach_capture(monkeypatch)
    first = {"label": _LABEL, "pid": _MACH_PID, "program_arguments": ["/usr/bin/python3"]}
    replacement = {"label": _LABEL, "pid": os.getpid(), "program_arguments": ["/usr/bin/python3"]}
    attest = _Attestation(_MACH_PID, answers=[first, replacement])
    with pytest.raises(process_binding.ProcessBindingError) as refusal:
        native_owner_peer.retain_legacy_darwin_service_owner(
            _absent(), expected=_MACH_IDENTITY, recorded_identity=RELEASE_9, attest=attest)
    assert "legacy ownership was not proven" in str(refusal.value)
    assert "attestation changed" in str(refusal.value)
    assert "Release 9" in str(refusal.value)
    assert len(attest.shown) == 2 and len(calls) == 1


@pytest.mark.parametrize("attestation", [
    pytest.param(lambda pid: None, id="launchd-does-not-know-the-pid"),
    pytest.param(lambda pid: {}, id="empty-record"),
    pytest.param(lambda pid: (_ for _ in ()).throw(
        process_binding.ProcessBindingError("launchd reports another pid")), id="refuses"),
])
def test_the_release_9_owner_is_refused_unless_launchd_proves_it(monkeypatch, attestation):
    calls = _fake_mach_capture(monkeypatch)
    with pytest.raises(process_binding.ProcessBindingError) as refusal:
        native_owner_peer.retain_legacy_darwin_service_owner(
            _absent(), expected=_MACH_IDENTITY, recorded_identity=RELEASE_9, attest=attestation)
    assert "legacy ownership was not proven" in str(refusal.value)
    # Nothing was signalled: the Mach right is never held past a failed fence.
    assert calls == []


def test_a_changed_kernel_incarnation_is_refused_after_launchd_agrees(monkeypatch):
    calls = _fake_mach_capture(monkeypatch, capture=darwin.DarwinBindingError(
        "Darwin retained process differs from expected incarnation"))
    attest = _Attestation(_MACH_PID)
    with pytest.raises(process_binding.ProcessBindingError) as refusal:
        native_owner_peer.retain_legacy_darwin_service_owner(
            _absent(), expected=_MACH_IDENTITY, recorded_identity=RELEASE_9, attest=attest)
    assert "incarnation" in str(refusal.value)
    assert len(calls) == 1 and len(attest.shown) == 1


# --- The launchd probe itself ------------------------------------------------

def _home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    return home


def _install_launch_agent(home, manifest, *, name=None):
    agents = home / "Library" / "LaunchAgents"
    agents.mkdir(parents=True, exist_ok=True)
    path = agents / f"{name or _LABEL}.plist"
    with open(path, "wb") as handle:
        plistlib.dump(manifest, handle)
    return path


def _launchctl_print(monkeypatch, shown):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=shown, stderr="")

    monkeypatch.setattr(native_owner_peer.subprocess, "run", run)
    return calls


def test_the_launchd_probe_requires_the_manifest_and_the_running_pid(tmp_path, monkeypatch):
    _install_launch_agent(_home(tmp_path, monkeypatch),
                          {"Label": _LABEL, "ProgramArguments": list(_ARGUMENTS), "RunAtLoad": True})
    calls = _launchctl_print(monkeypatch, _LAUNCHCTL_SHOW)
    assert native_owner_peer.launchd_service_main(_MACH_PID) == {
        "label": _LABEL, "pid": _MACH_PID, "program_arguments": list(_ARGUMENTS)}
    assert calls == [["launchctl", "print", f"gui/{os.getuid()}/{_LABEL}"]]


@pytest.mark.parametrize("shown", [
    pytest.param(_LAUNCHCTL_SHOW.replace("pid = 4242", "pid = 7"), id="another-pid"),
    pytest.param(_LAUNCHCTL_SHOW.replace("state = running", "state = exited"), id="not-running"),
    pytest.param(_LAUNCHCTL_SHOW.replace("\t\t-X\n", "\t\t--other\n"), id="rendered-arguments-differ"),
    pytest.param(f"gui/501/{_LABEL} = {{\n}}\n", id="no-pid"),
])
def test_the_launchd_probe_refuses_anything_but_this_owner(tmp_path, monkeypatch, shown):
    _install_launch_agent(_home(tmp_path, monkeypatch),
                          {"Label": _LABEL, "ProgramArguments": list(_ARGUMENTS)})
    _launchctl_print(monkeypatch, shown)
    with pytest.raises(process_binding.ProcessBindingError):
        native_owner_peer.launchd_service_main(_MACH_PID)


@pytest.mark.parametrize("manifest", [
    pytest.param({"Label": _LABEL, "ProgramArguments": []}, id="no-arguments"),
    pytest.param({"Label": "", "ProgramArguments": _ARGUMENTS}, id="no-label"),
    pytest.param({"Label": _LABEL, "ProgramArguments": ["/usr/bin/python3", 7]}, id="not-strings"),
    pytest.param({"Label": _LABEL, "ProgramArguments": ["/bin/date"]}, id="not-a-runtime-command"),
])
def test_a_launch_agent_that_is_not_a_runtime_declaration_is_refused(tmp_path, monkeypatch, manifest):
    _install_launch_agent(_home(tmp_path, monkeypatch), manifest)
    calls = _launchctl_print(monkeypatch, _LAUNCHCTL_SHOW)
    with pytest.raises(process_binding.ProcessBindingError):
        native_owner_peer.launchd_service_main(_MACH_PID)
    assert calls == []


def test_a_missing_launch_agent_is_refused(tmp_path, monkeypatch):
    """No installed Runtime launch agent: launchd is never consulted."""
    _home(tmp_path, monkeypatch)
    calls = _launchctl_print(monkeypatch, _LAUNCHCTL_SHOW)
    with pytest.raises(process_binding.ProcessBindingError, match="launch agents are unreadable"):
        native_owner_peer.launchd_service_main(_MACH_PID)
    assert calls == []


# --- The label comes from what the install registered ---------------------------

def _record_label(home, label):
    """The install records a label, as an R0-to-R1 handoff does."""
    (home / ".local" / "share").mkdir(parents=True, exist_ok=True)
    (home / ".local" / "share" / "astrid-install.json").write_text(json.dumps({"service_label": label}))


def _boundary_unit(home, *, label=None, handoff=False):
    # BoundaryRegistration._definition in the real R0 -> R1 installer.
    program, data = home / "program", home / "data-r1"
    args = [str(program / "bin" / "runtime"), "run", "--profile", "astrid", "--data-root", str(data)]
    record = {"program_root": str(program), "data_root": str(data)}
    if handoff:
        record.update(data_root=str(home / "data-r0"), r1_data_root=str(data))
    if label is not None:
        record["service_label"] = label
    selection = home / ".local" / "share" / "astrid-install.json"
    selection.parent.mkdir(parents=True, exist_ok=True)
    selection.write_text(json.dumps(record))
    _install_launch_agent(home, {"Label": _LABEL, "ProgramArguments": args})
    shown = _LAUNCHCTL_SHOW.replace("\n".join("\t\t" + a for a in _ARGUMENTS),
                                    "\n".join("\t\t" + a for a in args))
    return args, selection, shown


@pytest.mark.parametrize("handoff", [False, True])
@pytest.mark.parametrize("label", [None, _LABEL])
def test_boundary_launcher_matches_the_recorded_program_and_data_roots(tmp_path, monkeypatch, handoff, label):
    args, _, shown = _boundary_unit(_home(tmp_path, monkeypatch), label=label, handoff=handoff)
    calls = _launchctl_print(monkeypatch, shown)
    assert native_owner_peer.launchd_service_main(_MACH_PID) == {
        "label": _LABEL, "pid": _MACH_PID, "program_arguments": args}
    assert calls == [["launchctl", "print", f"gui/{os.getuid()}/{_LABEL}"]]


@pytest.mark.parametrize("label", [None, _LABEL])
@pytest.mark.parametrize("bad", ["program_root", "data_root", "uninstalled", "missing", "unreadable"])
def test_boundary_launcher_refuses_without_matching_selection(tmp_path, monkeypatch, label, bad):
    _, selection, shown = _boundary_unit(_home(tmp_path, monkeypatch), label=label)
    if bad == "missing":
        selection.unlink()
    elif bad == "unreadable":
        selection.write_text("{")
    else:
        selection.write_text(json.dumps({**json.loads(selection.read_text()),
                                         bad: True if bad == "uninstalled" else str(tmp_path / "other")}))
    calls = _launchctl_print(monkeypatch, shown)
    with pytest.raises(process_binding.ProcessBindingError):
        native_owner_peer.launchd_service_main(_MACH_PID)
    assert calls == []


def test_the_label_is_taken_from_the_recorded_handoff_label(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    _record_label(home, _LABEL)
    _install_launch_agent(home, {"Label": _LABEL, "ProgramArguments": list(_ARGUMENTS)})
    calls = _launchctl_print(monkeypatch, _LAUNCHCTL_SHOW)
    assert native_owner_peer.launchd_service_main(_MACH_PID)["label"] == _LABEL
    assert calls == [["launchctl", "print", f"gui/{os.getuid()}/{_LABEL}"]]


def test_a_recorded_label_is_authoritative_over_the_installed_plist(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    _record_label(home, "haus.astrid.runtime")
    _install_launch_agent(home, {"Label": _LABEL, "ProgramArguments": list(_ARGUMENTS)})
    calls = _launchctl_print(monkeypatch, _LAUNCHCTL_SHOW)
    with pytest.raises(process_binding.ProcessBindingError, match="launch agent is unreadable"):
        native_owner_peer.launchd_service_main(_MACH_PID)
    assert calls == []


@pytest.mark.parametrize("label", [7, "", ["x"], "invalid/label", "two words", None])
def test_a_malformed_recorded_label_is_refused(tmp_path, monkeypatch, label):
    home = _home(tmp_path, monkeypatch)
    _record_label(home, label)
    _install_launch_agent(home, {"Label": _LABEL, "ProgramArguments": list(_ARGUMENTS)})
    calls = _launchctl_print(monkeypatch, _LAUNCHCTL_SHOW)
    with pytest.raises(process_binding.ProcessBindingError, match="malformed launch agent label"):
        native_owner_peer.launchd_service_main(_MACH_PID)
    assert calls == []


def test_a_recorded_label_whose_plist_declares_another_label_is_refused(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    _record_label(home, _LABEL)
    _install_launch_agent(home, {"Label": "other.label", "ProgramArguments": list(_ARGUMENTS)})
    calls = _launchctl_print(monkeypatch, _LAUNCHCTL_SHOW)
    with pytest.raises(process_binding.ProcessBindingError, match="does not match its manifest"):
        native_owner_peer.launchd_service_main(_MACH_PID)
    assert calls == []


def test_two_runtime_launch_agents_are_refused(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    for label in (_LABEL, "haus.astrid.runtime"):
        _install_launch_agent(home, {"Label": label, "ProgramArguments": list(_ARGUMENTS)}, name=label)
    calls = _launchctl_print(monkeypatch, _LAUNCHCTL_SHOW)
    with pytest.raises(process_binding.ProcessBindingError, match="no single installed Runtime launch agent"):
        native_owner_peer.launchd_service_main(_MACH_PID)
    assert calls == []


def test_an_unreadable_neighbouring_plist_does_not_hide_the_runtime_agent(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    _install_launch_agent(home, {"Label": _LABEL, "ProgramArguments": list(_ARGUMENTS)})
    (home / "Library" / "LaunchAgents" / "com.third.party.plist").write_bytes(b"not a plist")
    calls = _launchctl_print(monkeypatch, _LAUNCHCTL_SHOW)
    assert native_owner_peer.launchd_service_main(_MACH_PID)["label"] == _LABEL
    assert calls == [["launchctl", "print", f"gui/{os.getuid()}/{_LABEL}"]]


def test_an_install_record_that_disagrees_with_its_marker_is_refused(tmp_path, monkeypatch):
    home = _home(tmp_path, monkeypatch)
    (home / ".local" / "share").mkdir(parents=True)
    program = tmp_path / "program"
    program.mkdir()
    (program / "install.json").write_text(json.dumps({"service_label": _LABEL}))
    (home / ".local" / "share" / "astrid-install.json").write_text(
        json.dumps({"service_label": "haus.astrid.runtime", "program_root": str(program)}))
    with pytest.raises(process_binding.ProcessBindingError, match="disagree"):
        native_owner_peer.launchd_service_main(_MACH_PID)


def test_no_launch_agents_directory_refuses_before_launchd(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    calls = _launchctl_print(monkeypatch, _LAUNCHCTL_SHOW)
    with pytest.raises(process_binding.ProcessBindingError, match="launch agents are unreadable"):
        native_owner_peer.launchd_service_main(_MACH_PID)
    assert calls == []


# --- The Runtime boundary selects the fallback (patch C) ---------------------

class _DarwinPlatformModule:
    """Only ``sys.platform`` differs; every other attribute is the real ``sys``."""

    platform = "darwin"

    def __getattr__(self, name):
        return getattr(sys, name)


class _LegacyHandle:
    """Stands in for the retained Mach right the boundary hands to custody."""

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


class _Owner:
    """One live detached macOS install: its process, its records, its launcher."""

    def __init__(self, tmp_path):
        self.realm = tmp_path / "realm"
        self.realm.mkdir()
        self.support = tmp_path / "support"
        (self.support / "credentials").mkdir(parents=True)
        (self.support / "credentials" / "owner.token").write_text("owner-token")
        self.process = subprocess.Popen(
            [sys.executable, "-I", "-c", "import time; time.sleep(120)"], start_new_session=True)
        # The measured kernel identity: the boundary reads liveness for real, so a
        # reaped child stops being alive exactly as it does on a real host.
        self.identity = default_process_identity(self.process.pid)
        discovery = {"pid": self.process.pid, "process_birth_id": self.identity["birth_id"],
                     "endpoint": "http://127.0.0.1:9/", "runtime_instance_id": INSTANCE,
                     "active_realm": "realm", "realm_root": str(self.realm), "identity": RELEASE_9}
        marker = {"pid": self.process.pid, "process_birth_id": self.identity["birth_id"],
                  "runtime_instance_id": INSTANCE, "realm_root": str(self.realm), "realm_id": "realm"}
        (self.support / "discovery.json").write_text(json.dumps(discovery))
        (self.support / "instance.lock").write_text(json.dumps(marker))

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait(timeout=10)

    @property
    def kwargs(self):
        return dict(endpoint="http://127.0.0.1:9/", pid=self.process.pid, instance_id=INSTANCE,
                    process_birth_id=self.identity["birth_id"], realm_id="realm",
                    owner_lock=self.support / "instance.lock",
                    discovery_path=self.support / "discovery.json", require_health=False)


@pytest.fixture
def darwin_owner(tmp_path, monkeypatch, darwin_parent):
    """A detached macOS install whose own records say Release 9."""
    owner = _Owner(tmp_path)
    monkeypatch.setattr(runtime_boundary, "sys", _DarwinPlatformModule())
    monkeypatch.setattr(platform, "process_birth_matches", lambda expected, actual: expected == actual)
    monkeypatch.setattr(LocalRuntimeBoundary, "_http_health_payload",
                        staticmethod(lambda endpoint: {"status": "ok", "runtime_instance_id": INSTANCE,
                                                       "identity": RELEASE_9}))
    monkeypatch.setattr(LocalRuntimeBoundary, "endpoint_metadata",
                        lambda self, *, endpoint, credential_file: {
                            "runtime_instance_id": INSTANCE, "realm_id": "realm"})
    monkeypatch.setattr(process_binding, "backend", lambda: "darwin")
    monkeypatch.setattr(platform, "handoff_socket_parent", lambda: darwin_parent)
    try:
        yield owner
    finally:
        owner.close()


def _boundary(owner, monkeypatch, *, native_owner=True, record_fallback=True):
    if native_owner:
        (owner.support / ACTIVE_CAPABILITY_NAME).write_text(
            json.dumps({"version": NATIVE_CAPABILITY_VERSION, "role": "runtime_owner"}))
    boundary = LocalRuntimeBoundary(wait_seconds=5)
    boundary.prepare_restart(source_profile=SourceProfile(
        profile="astrid", runtime_checkout=str(owner.realm), source_checkout=str(owner.realm),
        runtime_command=(sys.executable, "-c", "pass")),
        realm_id="realm", realm_root=owner.realm, support_root=owner.support, pid=owner.process.pid)
    retained, sent = [], []

    def deliver(self, signum, *, validate=None, authority=None):
        if validate is not None:
            validate()
        sent.append((signum, self._authority if authority is None else authority))
        os.kill(owner.process.pid, platform.KILL)

    monkeypatch.setattr(NativeProcessCustody, "signal", deliver)
    if record_fallback:
        def retain_legacy(*args, **kwargs):
            handle = _LegacyHandle()
            retained.append((args, kwargs, handle))
            return handle

        monkeypatch.setattr(native_owner_peer, "retain_legacy_darwin_service_owner", retain_legacy)
    return boundary, retained, sent


def test_a_detached_darwin_owner_absent_at_the_rendezvous_uses_the_release_9_handoff(
        darwin_owner, monkeypatch):
    owner = darwin_owner
    boundary, retained, sent = _boundary(owner, monkeypatch)
    # The probe really reports absence: the owner directory was never created.
    with pytest.raises(native_owner_peer.OwnerPeerAbsent):
        native_owner_peer.retain_owner_peer(INSTANCE, expected=owner.identity)
    assert boundary.stop_owner(**owner.kwargs)["state"] == "stopped"
    assert len(retained) == 1
    _, kwargs, handle = retained[0]
    assert kwargs["expected"] == {"pid": owner.process.pid,
                                  "birth_id": owner.identity["birth_id"], "uid": os.getuid()}
    # The identity gate is fed the identity the owner itself records and serves.
    assert kwargs["recorded_identity"] == RELEASE_9
    # The retained right is the one the cleanup hands to native custody.
    assert [signum for signum, _ in sent] == [platform.TERM]
    assert sent[0][1] is handle
    assert owner.process.wait(timeout=10) == -signal.SIGKILL


def test_a_detached_darwin_owner_is_refused_when_launchd_cannot_prove_it(darwin_owner, monkeypatch):
    """The real fallback runs: no launch agent exists, so nothing is signalled."""
    owner = darwin_owner
    boundary, _, sent = _boundary(owner, monkeypatch, record_fallback=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: owner.support / "absent-home"))
    before = (owner.support / "discovery.json").read_bytes()
    with pytest.raises(BootstrapError) as refusal:
        boundary.stop_owner(**owner.kwargs)
    assert "legacy ownership was not proven" in str(refusal.value)
    assert "Release 9" in str(refusal.value)
    assert sent == [] and owner.process.poll() is None
    assert (owner.support / "discovery.json").read_bytes() == before


def test_a_non_native_darwin_detached_owner_uses_the_same_handoff(darwin_owner, monkeypatch):
    owner = darwin_owner
    boundary, retained, sent = _boundary(owner, monkeypatch, native_owner=False)
    monkeypatch.setattr(runtime_boundary, "load_sealed_capability",
                        lambda *a, **k: (_ for _ in ()).throw(CustodyError("no sealed capability")))
    with pytest.raises(CustodyError):
        boundary.stop_owner(**owner.kwargs)
    # The Darwin branch retained the legacy owner instead of refusing outright.
    assert len(retained) == 1 and retained[0][1]["recorded_identity"] == RELEASE_9
    assert sent == [] and owner.process.poll() is None


# --- Withdrawing a pack-host that never bound (failure #1) -------------------

def _unbound_child(*, ignore_term=False):
    """A foreground pack-host that starts and never sends ``bind``."""
    code = "import signal, time\n"
    if ignore_term:
        code += "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    code += "print('ready', flush=True)\ntime.sleep(120)\n"
    child = subprocess.Popen([sys.executable, "-I", "-c", code], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, start_new_session=True)
    try:
        assert child.stdout.readline() == b"ready\n"
    except BaseException:
        child.kill()
        child.wait(timeout=10)
        raise
    return child


def _unbound_owner(child):
    owner = services._DarwinHost(child)
    owner.retain()
    # A Darwin retained right names the parent too; the Linux one does not, and
    # these host checks are the same ones the Darwin lane runs.
    owner.identity = dict(owner.identity, parent_pid=os.getpid(), uid=os.geteuid())
    owner.channel, peer = socket.socketpair()
    return owner, peer


def _assert_reaped(child):
    assert child.returncode is not None
    with pytest.raises(ChildProcessError):
        os.waitpid(child.pid, os.WNOHANG)


@requires_linux_tree_custody
def test_unbound_host_cannot_acquire_authority_when_pidfd_is_denied(monkeypatch):
    """The sandbox profile must refuse custody before the host can signal."""
    child = _unbound_child()
    owner = services._DarwinHost(child)
    attempted = []

    def denied(pid):
        attempted.append(pid)
        raise OSError(errno.ENOSYS, "pidfd_open unavailable")

    try:
        # Reproduce seccomp's ENOSYS even on a developer host with pidfd support.
        monkeypatch.setattr(platform, "pidfd_open", denied)
        with pytest.raises(process_binding.ProcessBindingError, match="retained child pidfd is unavailable"):
            owner.retain()
        assert attempted == [child.pid]
        assert owner.handle is None and owner.identity is None
        assert owner.phase == "starting" and child.poll() is None
    finally:
        child.kill()
        child.wait(timeout=10)
        _assert_reaped(child)


# These cases use real child custody (Mach on macOS, pidfd on Linux).
# Only the seccomp profile deselects them. The denied case above stays selected.
@pytest.mark.needs_real_pidfd
def test_an_unbound_darwin_host_is_withdrawn_and_reaped_not_refused():
    child = _unbound_child()
    owner, peer = _unbound_owner(child)
    try:
        assert owner.phase == "starting"
        # The fresh-install teardown used to refuse here and abandon the child.
        assert owner.drain(0.2) == -signal.SIGTERM
        assert owner.phase == "withdrawn" and owner.exit_code == -signal.SIGTERM
        # The rendezvous channel is closed, so a cooperating peer would abort.
        assert peer.recv(1) == b""
        _assert_reaped(child)
    finally:
        peer.close()


@pytest.mark.needs_real_pidfd
def test_withdrawal_escalates_to_kill_for_a_host_that_ignores_term():
    child = _unbound_child(ignore_term=True)
    owner, peer = _unbound_owner(child)
    try:
        assert owner.drain(0.2) == -signal.SIGKILL
        assert owner.phase == "withdrawn"
        _assert_reaped(child)
    finally:
        peer.close()


@pytest.mark.needs_real_pidfd
def test_a_settled_darwin_attempt_still_refuses_a_second_drain():
    child = _unbound_child()
    owner, peer = _unbound_owner(child)
    try:
        owner.phase = "complete"
        with pytest.raises(RuntimeError, match="unavailable or spent"):
            owner.drain(0.2)
        assert owner.phase == "complete"
    finally:
        owner.phase = "starting"
        owner.withdraw(0.2)
        peer.close()
        _assert_reaped(child)


@pytest.mark.needs_real_pidfd
def test_a_child_whose_incarnation_is_unprovable_is_never_signalled(monkeypatch):
    """A group is only signalled while the retained right still names the child."""
    child = _unbound_child()
    owner, peer = _unbound_owner(child)
    signalled = []

    def unprovable():
        raise RuntimeError("Darwin foreground host lost its private session")

    try:
        monkeypatch.setattr(owner, "verify_live", unprovable)
        monkeypatch.setattr(services.platform, "signal_tree",
                            lambda process, signum: signalled.append(signum))
        with pytest.raises(RuntimeError, match="survived withdrawal"):
            owner.withdraw(0.2)
        assert signalled == [] and child.poll() is None
    finally:
        monkeypatch.undo()
        child.kill()
        child.wait(timeout=10)
        peer.close()


@pytest.mark.needs_real_pidfd
def test_withdraw_refuses_a_host_that_already_bound():
    child = _unbound_child()
    owner, peer = _unbound_owner(child)
    try:
        owner.phase = "running"
        with pytest.raises(RuntimeError, match="not an unbound child"):
            owner.withdraw(0.2)
        assert owner.phase == "running"
    finally:
        owner.phase = "starting"
        owner.withdraw(0.2)
        peer.close()
        _assert_reaped(child)


@pytest.mark.needs_real_pidfd
def test_the_supervisor_withdraws_an_unbound_darwin_host(tmp_path):
    spec = services.ServiceSpec("pack-host", (sys.executable, "-I", "-c", "pass"),
                                "always", ready_file="ready", ready_timeout=5)
    config = services.ServiceConfiguration((spec,), sys.executable, Path(__file__).resolve().parents[1])
    supervisor = services.ServiceSupervisor(config, support_root=tmp_path, realm_root=tmp_path,
                                            realm_id="realm", runtime_endpoint="http://localhost",
                                            log_directory=tmp_path, grace=0.3)
    child = _unbound_child()
    owner, peer = _unbound_owner(child)
    item = supervisor._services[0]
    item.process, item.darwin_host, item.state = child, owner, "starting"
    try:
        supervisor._drain_darwin(item)
        assert item.process is None and item.darwin_host is None
        assert item.last_exit == -signal.SIGTERM
        _assert_reaped(child)
    finally:
        peer.close()
