"""Exercise Linux Runtime-boundary publication and real native signal custody."""
import errno
import json
import os
from pathlib import Path
import signal
import stat
import sys
import uuid

import pytest

from astrid_runtime.bootstrap import BootstrapError, SourceProfile
from astrid_runtime.custody_broker import (
    ACTIVE_CAPABILITY_NAME,
    CustodyError,
    NATIVE_CAPABILITY_VERSION,
    NativeProcessCustody,
)
from astrid_runtime.runtime_boundary import LocalRuntimeBoundary
from runtime_protocol import native_owner_peer, platform
from runtime_protocol.linux_process_binding import LinuxBindingError

from tests.lanes import requires_linux_tree_custody
pytestmark = requires_linux_tree_custody

# Stand-in for the Runtime service only: it publishes its own real process
# identity and serves the health endpoint expected by LocalRuntimeBoundary.
_SERVICE = r'''
import argparse
import json
import os
import signal
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from runtime_protocol import platform
from runtime_protocol.native_owner_peer import OwnerPeerListener
from runtime_protocol.startup_identity import capture_startup_identity

parser = argparse.ArgumentParser(add_help=False)
parser.add_argument('--support-root', required=True)
parser.add_argument('--owner-lock', required=True)
parser.add_argument('--root', required=True)
parser.add_argument('--realm-id', required=True)
parser.add_argument('--ignore-term', action='store_true')
parser.add_argument('--no-rendezvous', action='store_true')
parser.add_argument('--claim-identity')
parser.add_argument('--discovery-identity')
args, _ = parser.parse_known_args()
# Like the daemon: the installer's stamp in this process's own environment,
# unless a test makes the published records claim something else.
startup_identity = (json.loads(args.claim_identity) if args.claim_identity
                    else capture_startup_identity(environ=dict(os.environ)))
if args.ignore_term:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
instance_id = uuid.uuid4().hex
class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/v1/realm':
            if self.headers.get('Authorization') != 'Bearer boundary-test-owner':
                self.send_error(403)
                return
            value = {'realm_id': args.realm_id, 'runtime_instance_id': instance_id}
        else:
            value = {'status': 'ok', 'protocol': 'workspace.v1', 'runtime_instance_id': instance_id,
                     'identity': startup_identity}
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_):
        pass
server = HTTPServer(('127.0.0.1', 0), Health)
pid = os.getpid()
identity = platform.process_identity(pid)
support = Path(args.support_root)
record = {'pid': pid, 'process_birth_id': identity['birth_id'],
          'endpoint': 'http://127.0.0.1:%s' % server.server_port,
          'runtime_instance_id': instance_id, 'active_realm': args.realm_id,
          'identity': json.loads(args.discovery_identity) if args.discovery_identity else startup_identity,
          'realm_root': str(Path(args.root).resolve())}
credentials = support / 'credentials'
credentials.mkdir(mode=0o700, exist_ok=True)
token = credentials / 'owner.token'
token.write_text('boundary-test-owner')
token.chmod(0o600)
marker = {key: record[key] for key in ('pid', 'process_birth_id', 'runtime_instance_id', 'realm_root')}
marker['realm_id'] = args.realm_id
Path(args.owner_lock).write_text(json.dumps(marker))
# A Release 15 owner predates, and so never binds, the owner-peer rendezvous.
listener = None if args.no_rendezvous else OwnerPeerListener(instance_id)
try:
    temp = support / 'discovery.tmp'
    temp.write_text(json.dumps(record))
    os.replace(temp, support / 'discovery.json')
    server.serve_forever()
finally:
    if listener is not None:
        listener.close()
    server.server_close()
'''


@pytest.fixture
def started_owner(tmp_path, monkeypatch, request):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("ASTRID_RUNTIME_ADMISSION_TIMEOUT_SECONDS", "5")
    boundary = LocalRuntimeBoundary(wait_seconds=5)
    support = tmp_path / "support"
    param = getattr(request, "param", False)
    extra = tuple(param) if isinstance(param, tuple) else (("--ignore-term",) if param else ())
    # NAME=value items are the installer stamp in the owner's environment.
    for name in ("ASTRID_INSTALL_RELEASE", "ASTRID_INSTALL_MANAGED_BY"):
        monkeypatch.delenv(name, raising=False)
    for item in [item for item in extra if "=" in item and not item.startswith("-")]:
        monkeypatch.setenv(*item.split("=", 1))
    extra = tuple(item for item in extra if "=" not in item or item.startswith("-"))
    profile = SourceProfile(
        profile="astrid", runtime_checkout=str(tmp_path), source_checkout=str(tmp_path),
        runtime_command=(sys.executable, "-c", _SERVICE, *extra),
    )
    try:
        result = boundary.start(realm_id="realm", realm_root=tmp_path / "realm",
                                owner_lock=support / "instance.lock", source_profile=profile)
        yield boundary, support, result
    finally:
        process = boundary._process
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
            boundary.stop()


@pytest.fixture
def delivered_signals(monkeypatch):
    """Observe at the actual pidfd signal call, forwarding it to the kernel."""
    calls = []
    real_send = platform.pidfd_send_signal

    def observe(fd, signum):
        # Signal zero verifies the held pidfd; it is not delivered TERM/KILL.
        # Forward every call but count only actual destructive signals.
        if signum:
            info = Path(f"/proc/self/fdinfo/{fd}").read_text()
            pid = int(next(line.split()[1] for line in info.splitlines() if line.startswith("Pid:")))
            calls.append((pid, platform.process_identity(pid), signum))
        return real_send(fd, signum)

    monkeypatch.setattr(platform, "pidfd_send_signal", observe)
    return calls


@pytest.mark.needs_real_pidfd
def test_start_publishes_native_custody_and_term_signals_exact_owner(started_owner, delivered_signals):
    boundary, support, result = started_owner
    process = boundary._process
    custody = process._runtime_native_custody
    assert isinstance(custody, NativeProcessCustody)
    assert not hasattr(process, "_runtime_custody_broker")
    path = support / ACTIVE_CAPABILITY_NAME
    assert custody.path == path
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.stat().st_uid == os.getuid()
    record = json.loads(path.read_text())
    identity = platform.process_identity(process.pid)
    target = {key: identity[key] for key in ("pid", "uid", "birth_id")}
    assert record == {"version": NATIVE_CAPABILITY_VERSION, "role": "runtime_owner",
                      "target": target, "controller": platform.process_identity(os.getpid()),
                      "state": "owned"}
    assert result["pid"] == target["pid"]
    assert result["process_birth_id"] == target["birth_id"]
    authority = process._runtime_native_authority
    assert custody._authority is authority and authority.identity == target
    before = path.read_bytes()
    with pytest.raises(CustodyError, match="requires retained authority"):
        NativeProcessCustody(support, target).signal(platform.TERM)
    assert path.read_bytes() == before
    assert delivered_signals == [] and process.poll() is None
    custody.signal(platform.TERM)
    assert len(delivered_signals) == 1
    pid, observed, signum = delivered_signals[0]
    assert pid == target["pid"] and signum == platform.TERM
    assert {key: observed[key] for key in target} == target
    assert process.wait(timeout=10) == -signal.SIGTERM
    boundary.stop()
    with pytest.raises(LinuxBindingError, match="closed"):
        authority.verify()


@pytest.mark.needs_real_pidfd
@pytest.mark.parametrize("field", ["birth_id", "uid"])
def test_forged_record_and_stale_incarnation_are_refused(started_owner, delivered_signals, field):
    boundary, support, _ = started_owner
    process = boundary._process
    native = process._runtime_native_custody
    path = support / ACTIVE_CAPABILITY_NAME
    record = json.loads(path.read_text())
    forged = dict(record["target"])
    if field == "birth_id":
        tick, *scope = forged[field].split(";")
        prefix, value = tick.rsplit(":", 1)
        forged[field] = ";".join([f"{prefix}:{int(value) + 1}", *scope])
    else:
        forged[field] += 1
    # Supply the actual retained child, not a second authority made from the
    # forged dictionary. Both the record and native incarnation fences matter.
    imposter = NativeProcessCustody(support, forged, authority=native._authority)
    before = path.read_bytes()
    with pytest.raises(CustodyError, match="differs from the selected owner"):
        imposter.signal(platform.TERM)
    assert path.read_bytes() == before
    assert delivered_signals == [] and process.poll() is None
    # Even if a stale identity is present in the record too, the real pidfd
    # identity check refuses it before any signal reaches the kernel.
    record["target"] = forged
    path.write_text(json.dumps(record))
    before = path.read_bytes()
    with pytest.raises(CustodyError, match="incarnation changed"):
        imposter.signal(platform.TERM)
    assert path.read_bytes() == before
    assert delivered_signals == [] and process.poll() is None
    assert platform.process_identity(process.pid)["birth_id"] == native.identity["birth_id"]


@pytest.mark.needs_real_pidfd
def test_reaped_owner_is_refused_without_signal(started_owner, delivered_signals):
    boundary, _, _ = started_owner
    process = boundary._process
    custody = process._runtime_native_custody
    assert custody._authority is process._runtime_native_authority
    before = custody.path.read_bytes()
    process.kill()
    assert process.wait(timeout=10) == -signal.SIGKILL
    assert platform.process_identity(process.pid) is None
    with pytest.raises(CustodyError):
        custody.signal(platform.TERM)
    assert custody.path.read_bytes() == before
    assert delivered_signals == []


def test_denied_pidfd_publication_refuses_without_record(tmp_path, monkeypatch, request):
    if request.config.getoption("--process-control") == "sandbox":
        # In the configured seccomp lane require the actual denied syscall.
        with pytest.raises(OSError) as error:
            platform.pidfd_open(os.getpid())
        assert error.value.errno in (errno.ENOSYS, errno.EPERM, errno.EACCES)
    else:
        def denied(*args, **kwargs):
            raise OSError(errno.ENOSYS, "pidfd denied")
        monkeypatch.setattr(platform, "pidfd_open", denied)
    identity = platform.process_identity(os.getpid())
    assert identity is not None
    with pytest.raises(CustodyError, match="Linux pidfd custody is unavailable"):
        NativeProcessCustody(tmp_path, identity).publish()
    assert not (tmp_path / ACTIVE_CAPABILITY_NAME).exists()


@pytest.mark.needs_real_pidfd
@pytest.mark.parametrize("started_owner", [True], indirect=True)
def test_detached_stop_refuses_other_peer_then_retains_exact_owner_through_escalation(
    started_owner, delivered_signals, monkeypatch,
):
    boundary, support, result = started_owner
    process = boundary._process
    custody = process._runtime_native_custody
    target = custody.identity
    boundary.release_owner_custody()
    detached = LocalRuntimeBoundary(wait_seconds=5)
    detached.prepare_restart(source_profile=boundary._source, realm_id=boundary._realm_id,
                             realm_root=boundary._realm_root, support_root=support, pid=process.pid)
    assert detached._process is None
    kwargs = dict(endpoint=result["endpoint"], pid=process.pid,
                  instance_id=result["runtime_instance_id"], process_birth_id=target["birth_id"],
                  realm_id=boundary._realm_id, owner_lock=support / "instance.lock",
                  discovery_path=support / "discovery.json")
    protected = (custody.path, kwargs["owner_lock"], kwargs["discovery_path"])
    before = {path: path.read_bytes() for path in protected}
    address = native_owner_peer._address
    missing = uuid.uuid4().hex
    with monkeypatch.context() as refuse:
        refuse.setattr(native_owner_peer, "_address", lambda _: address(missing))
        with pytest.raises(BootstrapError, match="native Linux Runtime owner authority unavailable"):
            detached.stop_owner(**kwargs)
    assert {path: path.read_bytes() for path in protected} == before
    assert delivered_signals == [] and process.poll() is None

    # An actual different listening process is not the selected daemon,
    # even when the rendezvous name is substituted before connecting.
    impostor = native_owner_peer.OwnerPeerListener(missing)
    try:
        with monkeypatch.context() as refuse:
            refuse.setattr(native_owner_peer, "_address", lambda _: address(missing))
            with pytest.raises(BootstrapError, match="native Linux Runtime owner authority unavailable"):
                detached.stop_owner(**kwargs)
        assert {path: path.read_bytes() for path in protected} == before
        assert delivered_signals == [] and process.poll() is None
    finally:
        impostor.close()

    handles, sends = [], []
    retain = native_owner_peer.retain_owner_peer
    send = platform.pidfd_send_signal

    def capture(instance_id, *, expected):
        authority = retain(instance_id, expected=expected)
        handles.append(authority)
        assert authority.identity == target
        return authority

    def witness(fd, signum):
        if signum:
            sends.append((fd, signum))
        return send(fd, signum)

    monkeypatch.setattr(native_owner_peer, "retain_owner_peer", capture)
    monkeypatch.setattr(platform, "pidfd_send_signal", witness)
    stopped = detached.stop_owner(**kwargs)
    assert stopped["state"] == "stopped"
    assert len(handles) == 1 and handles[0] is not custody._authority
    assert len(sends) == 2 and sends[0][0] == sends[1][0]
    assert [signum for _, signum in sends] == [platform.TERM, platform.KILL]
    assert [(pid, signum) for pid, _, signum in delivered_signals] == [
        (process.pid, platform.TERM), (process.pid, platform.KILL)]
    assert all({key: observed[key] for key in target} == target
               for _, observed, _ in delivered_signals)
    assert process.wait(timeout=10) == -signal.SIGKILL
    with pytest.raises(LinuxBindingError, match="closed"):
        handles[0].verify()


@pytest.mark.needs_real_pidfd
def test_owned_boundary_stop_delivers_native_term_and_closes(started_owner, delivered_signals):
    boundary, _, _ = started_owner
    process = boundary._process
    authority = process._runtime_native_authority
    assert boundary.stop() == {"children_stopped": True}
    assert [(pid, signum) for pid, _, signum in delivered_signals] == [
        (process.pid, platform.TERM)]
    assert process.returncode == -signal.SIGTERM
    with pytest.raises(LinuxBindingError, match="closed"):
        authority.verify()


# Release 15 owners never bind the owner-peer rendezvous (row 3 of the
# Release 15 -> 16 update). Only the systemd manager itself is emulated here:
# the kernel pidfd, birth identity, discovery, lock, health and authenticated
# endpoint fences are all real.
class _EmulatedUserSystemd:
    def __init__(self, monkeypatch, *, main_pid, unit="astrid.service", active="active", load="loaded"):
        self.control_group = f"/user.slice/user-{os.getuid()}.slice/user@{os.getuid()}.service/app.slice/{unit}"
        self.main_pid, self.unit, self.active, self.load = main_pid, unit, active, load
        self.shown = []
        real_run = native_owner_peer.subprocess.run
        monkeypatch.setattr(native_owner_peer, "_service_control_group", lambda pid: self.control_group)

        def run(argv, **kwargs):
            if argv[:3] != ["systemctl", "--user", "show"]:
                return real_run(argv, **kwargs)
            self.shown.append(argv[3])
            stdout = "".join(f"{key}={value}\n" for key, value in (
                ("MainPID", self.main_pid() if callable(self.main_pid) else self.main_pid),
                ("ControlGroup", self.control_group), ("ActiveState", self.active), ("LoadState", self.load)))
            return native_owner_peer.subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

        monkeypatch.setattr(native_owner_peer.subprocess, "run", run)


def _detached_release_15_stop(started_owner):
    boundary, support, result = started_owner
    process = boundary._process
    custody = process._runtime_native_custody
    target = custody.identity
    boundary.release_owner_custody()
    # The selected owner really serves no rendezvous, as Release 15 does not.
    with pytest.raises(native_owner_peer.OwnerPeerAbsent):
        native_owner_peer.retain_owner_peer(result["runtime_instance_id"], expected=target)
    detached = LocalRuntimeBoundary(wait_seconds=5)
    detached.prepare_restart(source_profile=boundary._source, realm_id=boundary._realm_id,
                             realm_root=boundary._realm_root, support_root=support, pid=process.pid)
    kwargs = dict(endpoint=result["endpoint"], pid=process.pid,
                  instance_id=result["runtime_instance_id"], process_birth_id=target["birth_id"],
                  realm_id=boundary._realm_id, owner_lock=support / "instance.lock",
                  discovery_path=support / "discovery.json", require_health=False)
    protected = (custody.path, kwargs["owner_lock"], kwargs["discovery_path"])
    return process, target, detached, kwargs, protected


@pytest.mark.needs_real_pidfd
@pytest.mark.parametrize("started_owner", [("--no-rendezvous", "ASTRID_INSTALL_RELEASE=15", "--ignore-term")], indirect=True)
def test_release_15_owner_without_peer_is_stopped_when_systemd_attests_its_main_pid(
    started_owner, delivered_signals, monkeypatch,
):
    process, target, detached, kwargs, _ = _detached_release_15_stop(started_owner)
    systemd = _EmulatedUserSystemd(monkeypatch, main_pid=process.pid)
    stopped = detached.stop_owner(**kwargs)
    assert stopped["state"] == "stopped"
    # The manager is asked before and again after the pidfd is held.
    assert systemd.shown == ["astrid.service", "astrid.service"]
    assert [(pid, signum) for pid, _, signum in delivered_signals] == [
        (process.pid, platform.TERM), (process.pid, platform.KILL)]
    assert all({key: observed[key] for key in target} == target
               for _, observed, _ in delivered_signals)
    assert process.wait(timeout=10) == -signal.SIGKILL


@pytest.mark.needs_real_pidfd
@pytest.mark.parametrize("started_owner", [("--no-rendezvous", "ASTRID_INSTALL_RELEASE=15")], indirect=True)
@pytest.mark.parametrize("systemd_state", [
    "other-main-pid", "no-main-pid", "inactive", "not-loaded", "attestation-changes", "real-host"])
def test_release_15_owner_without_peer_is_refused_unless_ownership_is_proven(
    started_owner, delivered_signals, monkeypatch, systemd_state,
):
    process, _, detached, kwargs, protected = _detached_release_15_stop(started_owner)
    if systemd_state == "other-main-pid":
        _EmulatedUserSystemd(monkeypatch, main_pid=os.getpid())
    elif systemd_state == "no-main-pid":
        _EmulatedUserSystemd(monkeypatch, main_pid=0)
    elif systemd_state == "inactive":
        _EmulatedUserSystemd(monkeypatch, main_pid=process.pid, active="failed")
    elif systemd_state == "not-loaded":
        _EmulatedUserSystemd(monkeypatch, main_pid=process.pid, load="not-found")
    elif systemd_state == "attestation-changes":
        answers = iter([process.pid, os.getpid()])
        _EmulatedUserSystemd(monkeypatch, main_pid=lambda: next(answers))
    # "real-host": this test's child is never a systemd unit's main process.
    before = {path: path.read_bytes() for path in protected}
    with pytest.raises(BootstrapError, match="native Linux Runtime owner authority unavailable") as refusal:
        detached.stop_owner(**kwargs)
    assert "legacy ownership was not proven" in str(refusal.value)
    assert "Release 15" in str(refusal.value)
    assert {path: path.read_bytes() for path in protected} == before
    assert delivered_signals == [] and process.poll() is None


# Scope: a missing rendezvous alone never selects the legacy handoff. Only an
# owner whose own discovery record and health both say Release 15 does; all
# others keep the exact pre-handoff refusal and systemd is never consulted.
_R15_CLAIM = '--claim-identity={"release": 15, "managed_by": null}'


@pytest.mark.needs_real_pidfd
@pytest.mark.parametrize("started_owner", [
    pytest.param(("--no-rendezvous", "ASTRID_INSTALL_RELEASE=16"), id="release-16-owner-missing-socket"),
    pytest.param(("--no-rendezvous",), id="unstamped-owner"),
    pytest.param(("--no-rendezvous", "ASTRID_INSTALL_RELEASE=14"), id="release-14-owner"),
    pytest.param(("--no-rendezvous", "ASTRID_INSTALL_RELEASE=15", "ASTRID_INSTALL_MANAGED_BY=pinokio"),
                 id="pinokio-release-15-owner"),
    pytest.param(("--no-rendezvous", "ASTRID_INSTALL_RELEASE=15",
                  '--discovery-identity={"release": 16, "managed_by": null}'),
                 id="release-15-health-but-discovery-disagrees"),
    pytest.param(("--no-rendezvous", "ASTRID_INSTALL_RELEASE=16",
                  '--discovery-identity={"release": 15, "managed_by": null}'),
                 id="discovery-alone-claims-release-15"),
], indirect=True)
def test_owner_not_identified_as_release_15_keeps_the_exact_missing_peer_refusal(
    started_owner, delivered_signals, monkeypatch,
):
    process, _, detached, kwargs, protected = _detached_release_15_stop(started_owner)
    systemd = _EmulatedUserSystemd(monkeypatch, main_pid=process.pid)
    before = {path: path.read_bytes() for path in protected}
    with pytest.raises(BootstrapError) as refusal:
        detached.stop_owner(**kwargs)
    # Byte-for-byte the refusal Release 16 gave before the legacy handoff existed.
    assert str(refusal.value) == (
        "Runtime native cleanup refused: native Linux Runtime owner authority unavailable: "
        "[Errno 111] Connection refused")
    assert systemd.shown == []
    assert {path: path.read_bytes() for path in protected} == before
    assert delivered_signals == [] and process.poll() is None


@pytest.mark.needs_real_pidfd
@pytest.mark.parametrize("started_owner", [("--no-rendezvous", "ASTRID_INSTALL_RELEASE=16", _R15_CLAIM)],
                         indirect=True)
def test_release_15_records_without_a_release_15_process_stamp_are_refused(
    started_owner, delivered_signals, monkeypatch,
):
    # Discovery and health both claim Release 15, and systemd attests the PID,
    # but the kernel's record of the process's own startup stamp says 16.
    process, _, detached, kwargs, protected = _detached_release_15_stop(started_owner)
    _EmulatedUserSystemd(monkeypatch, main_pid=process.pid)
    before = {path: path.read_bytes() for path in protected}
    with pytest.raises(BootstrapError, match="legacy ownership was not proven") as refusal:
        detached.stop_owner(**kwargs)
    assert "startup environment is not a Release 15 install's (release=16" in str(refusal.value)
    assert {path: path.read_bytes() for path in protected} == before
    assert delivered_signals == [] and process.poll() is None


@pytest.mark.needs_real_pidfd
def test_answering_wrong_peer_never_falls_back_to_service_attestation(
    started_owner, delivered_signals, monkeypatch,
):
    boundary, support, result = started_owner
    process = boundary._process
    target = process._runtime_native_custody.identity
    boundary.release_owner_custody()
    detached = LocalRuntimeBoundary(wait_seconds=5)
    detached.prepare_restart(source_profile=boundary._source, realm_id=boundary._realm_id,
                             realm_root=boundary._realm_root, support_root=support, pid=process.pid)
    systemd = _EmulatedUserSystemd(monkeypatch, main_pid=process.pid)
    address = native_owner_peer._address
    missing = uuid.uuid4().hex
    impostor = native_owner_peer.OwnerPeerListener(missing)
    try:
        monkeypatch.setattr(native_owner_peer, "_address", lambda _: address(missing))
        with pytest.raises(BootstrapError, match="native Linux Runtime owner authority unavailable") as refusal:
            detached.stop_owner(endpoint=result["endpoint"], pid=process.pid,
                                instance_id=result["runtime_instance_id"], process_birth_id=target["birth_id"],
                                realm_id=boundary._realm_id, owner_lock=support / "instance.lock",
                                discovery_path=support / "discovery.json")
    finally:
        impostor.close()
    assert "legacy ownership" not in str(refusal.value)
    assert systemd.shown == []
    assert delivered_signals == [] and process.poll() is None


@pytest.mark.parametrize(("control_group", "fields", "reason"), [
    ("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/astrid.service",
     {"MainPID": "{pid}", "ActiveState": "active", "LoadState": "loaded"}, None),
    ("/system.slice/astrid.service",
     {"MainPID": "{pid}", "ActiveState": "active", "LoadState": "loaded"}, "not the main process of this user"),
    ("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-term.scope",
     {"MainPID": "{pid}", "ActiveState": "active", "LoadState": "loaded"}, "not the main process of this user"),
    ("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/astrid.service",
     {"MainPID": "1", "ActiveState": "active", "LoadState": "loaded"}, "does not report it"),
    ("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/astrid.service",
     {"MainPID": "{pid}", "ActiveState": "active", "LoadState": "loaded", "ControlGroup": "/elsewhere"},
     "does not report it"),
])
def test_systemd_user_service_main_attestation(monkeypatch, control_group, fields, reason):
    pid, uid = os.getpid(), os.getuid()
    group = control_group.format(uid=uid)
    monkeypatch.setattr(native_owner_peer, "_service_control_group", lambda _: group)
    reported = {"ControlGroup": group, **{key: value.format(pid=pid) for key, value in fields.items()}}

    def run(argv, **kwargs):
        assert argv[:4] == ["systemctl", "--user", "show", group.rsplit("/", 1)[1]]
        return native_owner_peer.subprocess.CompletedProcess(
            argv, 0, stdout="".join(f"{k}={v}\n" for k, v in reported.items()), stderr="")

    monkeypatch.setattr(native_owner_peer.subprocess, "run", run)
    if reason is None:
        assert native_owner_peer.systemd_user_service_main(pid) == {
            "unit": "astrid.service", "control_group": group, "main_pid": pid}
    else:
        with pytest.raises(native_owner_peer.process_binding.ProcessBindingError, match=reason):
            native_owner_peer.systemd_user_service_main(pid)


@pytest.mark.parametrize(("record", "expected"), [
    ("0::/user.slice/user-1000.slice/user@1000.service/app.slice/astrid.service\n",
     "/user.slice/user-1000.slice/user@1000.service/app.slice/astrid.service"),
    # Hybrid host: the unified root is empty, systemd's named hierarchy holds the unit.
    ("12:cpu,cpuacct:/user.slice\n1:name=systemd:/user.slice/user-1000.slice/user@1000.service/astrid.service\n0::/\n",
     "/user.slice/user-1000.slice/user@1000.service/astrid.service"),
    # A cgroup namespace (a container) shows only its own root: no unit is named.
    ("0::/\n", None),
    ("", None),
    ("0::/a.service\n0::/b.service\n", None),
    ("1:name=systemd:/\n0::/\n", None),
])
def test_control_group_record_names_exactly_one_unit_or_refuses(record, expected):
    if expected is None:
        with pytest.raises(native_owner_peer.process_binding.ProcessBindingError,
                           match="not a single systemd hierarchy"):
            native_owner_peer._control_group_from_record(record)
    else:
        assert native_owner_peer._control_group_from_record(record) == expected


def test_service_control_group_reads_this_pids_kernel_record():
    # Whatever this host's record is (a unit, or a container's namespace
    # root), the reader judges exactly the kernel's record for that PID.
    record = Path(f"/proc/{os.getpid()}/cgroup").read_text(encoding="utf-8")
    try:
        expected = native_owner_peer._control_group_from_record(record)
    except native_owner_peer.process_binding.ProcessBindingError as refusal:
        with pytest.raises(native_owner_peer.process_binding.ProcessBindingError, match=str(refusal)):
            native_owner_peer._service_control_group(os.getpid())
    else:
        assert native_owner_peer._service_control_group(os.getpid()) == expected
    with pytest.raises(native_owner_peer.process_binding.ProcessBindingError, match="unreadable"):
        native_owner_peer._service_control_group(2 ** 22 + 1)


def test_process_startup_identity_reads_the_kernel_environment_record(monkeypatch):
    import subprocess as real_subprocess
    environment = {key: value for key, value in os.environ.items() if not key.startswith("ASTRID_INSTALL_")}
    for stamp, expected in (({"ASTRID_INSTALL_RELEASE": "15"}, {"release": 15, "managed_by": None}),
                            ({"ASTRID_INSTALL_RELEASE": "16"}, {"release": 16, "managed_by": None}),
                            ({"ASTRID_INSTALL_RELEASE": "15", "ASTRID_INSTALL_MANAGED_BY": "pinokio"},
                             {"release": 15, "managed_by": "pinokio"}),
                            ({}, None), ({"ASTRID_INSTALL_RELEASE": "15x"}, None)):
        child = real_subprocess.Popen([sys.executable, "-c", "import time; print('ready', flush=True); time.sleep(30)"],
                                      env={**environment, **stamp}, stdout=real_subprocess.PIPE, text=True)
        try:
            # Until the new image is running, the kernel's environment record is still empty.
            assert child.stdout.readline() == "ready\n"
            # Changing the parent's environment now cannot alter the child's record.
            monkeypatch.setenv("ASTRID_INSTALL_RELEASE", "15")
            if expected is None:
                with pytest.raises(native_owner_peer.process_binding.ProcessBindingError):
                    native_owner_peer.process_startup_identity(child.pid)
            else:
                assert native_owner_peer.process_startup_identity(child.pid) == expected
        finally:
            monkeypatch.delenv("ASTRID_INSTALL_RELEASE")
            child.kill()
            child.wait(timeout=10)
            child.stdout.close()
