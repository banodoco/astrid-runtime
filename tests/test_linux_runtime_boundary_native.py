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

parser = argparse.ArgumentParser(add_help=False)
parser.add_argument('--support-root', required=True)
parser.add_argument('--owner-lock', required=True)
parser.add_argument('--root', required=True)
parser.add_argument('--realm-id', required=True)
parser.add_argument('--ignore-term', action='store_true')
args, _ = parser.parse_known_args()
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
            value = {'status': 'ok', 'protocol': 'workspace.v1', 'runtime_instance_id': instance_id}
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
          'realm_root': str(Path(args.root).resolve())}
credentials = support / 'credentials'
credentials.mkdir(mode=0o700, exist_ok=True)
token = credentials / 'owner.token'
token.write_text('boundary-test-owner')
token.chmod(0o600)
marker = {key: record[key] for key in ('pid', 'process_birth_id', 'runtime_instance_id', 'realm_root')}
marker['realm_id'] = args.realm_id
Path(args.owner_lock).write_text(json.dumps(marker))
listener = OwnerPeerListener(instance_id)
try:
    temp = support / 'discovery.tmp'
    temp.write_text(json.dumps(record))
    os.replace(temp, support / 'discovery.json')
    server.serve_forever()
finally:
    listener.close()
    server.server_close()
'''


@pytest.fixture
def started_owner(tmp_path, monkeypatch, request):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("ASTRID_RUNTIME_ADMISSION_TIMEOUT_SECONDS", "5")
    boundary = LocalRuntimeBoundary(wait_seconds=5)
    support = tmp_path / "support"
    extra = ("--ignore-term",) if getattr(request, "param", False) else ()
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
