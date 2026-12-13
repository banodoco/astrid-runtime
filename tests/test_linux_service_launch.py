"""Contract checks for the original Linux foreground launch, never retirement."""
from __future__ import annotations

import inspect
import io
import json
import os
from pathlib import Path
import sys
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from runtime_protocol import platform, process_binding, services
from runtime_protocol.errors import ValidationError
from tests.lanes import requires_linux_tree_custody


INSTANCE = "a" * 32
ATTEMPT = "b" * 32
LAUNCH_FD = "ASTRID_RUNTIME_CUSTODY_SERVICE_LAUNCH_FD"
LAUNCH_ID = "ASTRID_RUNTIME_SERVICE_LAUNCH_ID"


def _supervisor(root, argv, env=None):
    row = {"name": "pack-host", "argv": argv, "restart": "on-failure", "env": env or {}}
    specs = services.parse_services({"version": 1, "services": [row]})
    config = services.ServiceConfiguration(specs, sys.executable, Path(__file__).resolve().parents[1])
    supervisor = services.ServiceSupervisor(config, support_root=root, realm_root=root, realm_id="realm",
        runtime_endpoint="http://localhost", log_directory=root, grace=0.01)
    supervisor.runtime_instance_id = INSTANCE
    return supervisor


@pytest.mark.parametrize("key", [LAUNCH_FD, LAUNCH_ID, LAUNCH_FD.lower(), LAUNCH_ID.lower()])
def test_launch_inputs_are_not_profile_or_ambient_authority(tmp_path, monkeypatch, key):
    with pytest.raises(ValidationError):
        _supervisor(tmp_path, ["host"], {key: "injected"})
    monkeypatch.setenv(key, "injected")
    supervisor = _supervisor(tmp_path, ["host"])
    assert key not in supervisor._environment(supervisor._services[0].spec)


@pytest.fixture
def launch(tmp_path, monkeypatch):
    pid = 342
    scope = {"boot_id": "12345678-1234-4234-8234-123456789abc", "pidns_inode": 5}
    clock = dict(scope, time_ns_inode=6, boottime_offset_ns=0, clock_ticks_per_second=100)
    leader = dict(pid=pid, parent_pid=os.getpid(), process_group=pid, session_id=pid)
    birth = platform.linux_birth_id("1000", **scope)
    if not hasattr(os, "geteuid"):
        monkeypatch.setattr(os, "geteuid", lambda: 12, raising=False)
    identity = dict(leader, birth_id=birth, uid=os.geteuid())
    sample = SimpleNamespace(status="complete", unknown={}, unverified_parents=(), exited={},
        live={pid: identity.copy()}, topology_scope=scope, topology_clock=clock.copy(),
        topology={pid: dict(leader, start_ticks="1000", kind="live")})
    item = _supervisor(tmp_path, ["host"])._services[0]
    item.process = SimpleNamespace(pid=pid)
    item.launch_binding = (tmp_path, INSTANCE, ATTEMPT, item.process)
    held = MagicMock()
    held.__enter__.return_value = held
    retain = Mock(return_value=held)
    clocks = [clock, clock.copy()]
    identities = [identity, identity.copy()]
    monkeypatch.setattr(process_binding, "observation_clock", lambda: clocks.pop(0))
    monkeypatch.setattr(process_binding, "identity", lambda _: identities.pop(0))
    monkeypatch.setattr(process_binding, "retain_child", retain)
    monkeypatch.setattr(process_binding, "census", lambda *, include_topology: sample if include_topology else None)
    monkeypatch.setattr(platform, "tree_exited", lambda _: False)
    channel = Mock()
    channel.send.side_effect = len
    arguments = dict(instance=INSTANCE, attempt=ATTEMPT, support=tmp_path, reap_guard=threading.Lock())
    return SimpleNamespace(item=item, arguments=arguments, channel=channel, retain=retain, held=held,
        identity=identity, identities=identities, pid=pid, birth=birth, sample=sample, clock=clock,
        clocks=clocks, tmp_path=tmp_path)


def test_launch_attests_only_the_retained_leader(launch):
    f = launch
    # An unrelated opaque row cannot invalidate a positive observation or
    # become a claim that the service group has no other members.
    f.sample.status = "partial"
    f.sample.unknown[999] = "unrelated"
    f.item.deliver_launch(f.channel, **f.arguments)
    f.retain.assert_called_once_with(f.item.process, expected=f.identity, reap_guard=f.arguments["reap_guard"])
    f.held.verify.assert_called_once_with(f.identity)
    f.held.__exit__.assert_called_once()
    f.channel.send.assert_called_once()
    assert json.loads(f.channel.send.call_args.args[0]) == {
        "version": 1, "service_name": "pack-host", "support_root": str(f.tmp_path),
        "runtime_instance_id": INSTANCE, "runtime_service_launch_id": ATTEMPT, "pid": f.pid,
        "process_birth_id": f.birth, "pgid": f.pid, "sid": f.pid, "clock": f.clock,
    }
    assert not f.clocks and not f.identities
    with pytest.raises(OSError, match="spent"):
        f.item.deliver_launch(f.channel, **f.arguments)
    f.channel.send.assert_called_once()


def test_launch_preserves_census_tick_text(launch):
    f = launch
    f.sample.topology[f.pid]["start_ticks"] = "001000"
    birth = f.birth.replace("1000", "001000")
    for identity in (*f.identities, f.sample.live[f.pid]):
        identity["birth_id"] = birth
    f.item.deliver_launch(f.channel, **f.arguments)
    f.channel.send.assert_called_once()
    assert json.loads(f.channel.send.call_args.args[0])["process_birth_id"] == birth


@pytest.mark.parametrize("ticks", [1000, b"1000", True, None, "", "+1000", "-1000", " 1000", "1000 ", "１０００"],
    ids=["int", "bytes", "bool", "missing", "empty", "plus", "minus", "leading-space", "trailing-space", "non-ascii"])
def test_launch_rejects_malformed_census_ticks(launch, ticks):
    f = launch
    f.sample.topology[f.pid]["start_ticks"] = ticks
    with pytest.raises(OSError, match="lacks live topology"):
        f.item.deliver_launch(f.channel, **f.arguments)
    f.channel.send.assert_not_called()


@pytest.mark.parametrize("damage", [
    "instance", "attempt", "root", "missing", "legacy", "stale", "uid", "parent", "pgid", "sid",
    "wrong-instance", "wrong-attempt", "wrong-root", "unbound", "substituted-child",
    "boot_id", "pidns_inode", "time_ns_inode", "clock_ticks_per_second", "boottime_offset_ns",
    "missing-clock", "unsupported-clock", "bool-offset", "census-clock", "scope", "unavailable",
    "unknown", "unverified", "exited", "incomplete", "contradiction", "departed", "reused", "custody", "lost",
])
def test_no_launch_packet_when_evidence_is_ineligible(launch, damage, monkeypatch):
    f = launch
    if damage in ("instance", "attempt"):
        f.arguments[damage] = None
    elif damage == "root":
        f.arguments["support"] = Path("relative")
    elif damage in ("wrong-instance", "wrong-attempt"):
        f.arguments[damage.removeprefix("wrong-")] = "d" * 32
    elif damage == "wrong-root":
        f.arguments["support"] = f.tmp_path.parent
    elif damage == "unbound":
        f.item.launch_binding = None
    elif damage == "substituted-child":
        f.item.process = SimpleNamespace(pid=f.pid)
    elif damage == "missing":
        f.identities[0] = None
    elif damage == "legacy":
        f.identities[0]["birth_id"] = "proc-start-ticks:1000"
    elif damage == "stale":
        f.identities[1]["birth_id"] = f.birth.replace("1000", "999")
    elif damage in {"uid", "parent", "pgid", "sid"}:
        f.sample.live[f.pid][{"parent": "parent_pid", "pgid": "process_group",
                              "sid": "session_id"}.get(damage, damage)] += 1
    elif damage in f.clock:
        f.clocks[1][damage] = "87654321-1234-4234-8234-123456789abc" if damage == "boot_id" else f.clock[damage] + 1
    elif damage == "missing-clock":
        f.clocks[0] = None
    elif damage == "unsupported-clock":
        f.clocks[0]["clock_ticks_per_second"] = 0
    elif damage == "bool-offset":
        f.clocks[0]["boottime_offset_ns"] = False
    elif damage == "census-clock":
        f.sample.topology_clock = None
    elif damage == "scope":
        f.sample.topology_scope["pidns_inode"] += 1
    elif damage == "unavailable":
        f.sample.status = "unavailable"
    elif damage == "unknown":
        f.sample.unknown[f.pid] = "incomplete"
    elif damage == "unverified":
        f.sample.unverified_parents = (f.pid,)
    elif damage == "exited":
        f.sample.exited[f.pid] = f.birth
    elif damage == "incomplete":
        f.sample.live.clear()
    elif damage == "contradiction":
        f.sample.topology[f.pid]["session_id"] += 1
    elif damage == "departed":
        f.sample.topology[f.pid]["observation"] = "before-disappearance"
    elif damage == "reused":
        f.sample.topology[f.pid]["start_ticks"] = "1001"
    elif damage == "custody":
        f.held.verify.side_effect = process_binding.ProcessBindingError("lost")
    elif damage == "lost":
        monkeypatch.setattr(platform, "tree_exited", lambda _: True)
    with pytest.raises(OSError):
        f.item.deliver_launch(f.channel, **f.arguments)
    f.channel.send.assert_not_called()
    assert f.item.launch_binding is None


@pytest.mark.parametrize("overrides", [{"start_new_session": False}, {"close_fds": False}, {"pass_fds": (7,)}])
def test_launch_channel_cannot_share_descriptor_or_session_policy(monkeypatch, overrides):
    monkeypatch.setattr(platform, "sys", SimpleNamespace(platform="linux"))
    receiver = Mock()
    receiver.fileno.return_value = 41
    popen = Mock()
    monkeypatch.setattr(platform.subprocess, "Popen", popen)
    with pytest.raises(ValueError, match="private session"):
        platform.spawn_tree(["host"], linux_service_channel=receiver, **overrides)
    popen.assert_not_called()


def test_failed_send_cannot_retry_the_same_launch(launch):
    f = launch
    f.channel.send.side_effect = BrokenPipeError()
    with pytest.raises(BrokenPipeError):
        f.item.deliver_launch(f.channel, **f.arguments)
    with pytest.raises(OSError, match="spent"):
        f.item.deliver_launch(f.channel, **f.arguments)
    f.channel.send.assert_called_once()
    f.held.__exit__.assert_called_once()


def test_launch_failure_closes_both_endpoints_and_stops_original_child(tmp_path, monkeypatch):
    supervisor = _supervisor(tmp_path, ["host"])
    sender, receiver = MagicMock(), MagicMock()
    receiver.fileno.return_value = 41
    child = SimpleNamespace(pid=342, stdout=io.BytesIO(), returncode=1)
    spawn = Mock(return_value=child)
    stop = Mock()
    monkeypatch.setattr(services, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(services, "socket", SimpleNamespace(AF_UNIX=1, SOCK_SEQPACKET=5,
        socketpair=lambda *_: (sender, receiver)))
    monkeypatch.setattr(platform, "spawn_tree", spawn)
    monkeypatch.setattr(platform, "stop_tree", stop)
    monkeypatch.setattr(process_binding, "observation_clock", lambda: None)
    # The fake child's pid is not a real process; on Darwin the native observer refuses
    # an unknown pid before the clock is read, so pin the observation the Linux path sees.
    monkeypatch.setattr(platform, "process_identity", lambda *_a, **_k: None)
    item = supervisor._services[0]
    with pytest.raises(OSError, match="clock unavailable"):
        supervisor._attempt(item, io.StringIO())
    assert spawn.call_args.kwargs["linux_service_channel"] is receiver
    assert spawn.call_args.kwargs["env"][LAUNCH_FD] == "41"
    receiver.close.assert_called_once()
    sender.__exit__.assert_called_once()
    sender.send.assert_not_called()
    stop.assert_called_once_with(child, grace=supervisor.grace, stop_channel=True)
    assert item.process is item.launch_binding is None and child.stdout.closed


def _probe():
    """Stand-in for the measured Agent reader on the exact producer wire."""
    import json
    import os
    import socket
    import struct
    import sys
    from runtime_protocol import process_binding

    root, instance = sys.argv[1:]
    pid = os.getpid()
    attempt = os.environ["ASTRID_RUNTIME_SERVICE_LAUNCH_ID"]
    descriptor = int(os.environ.pop("ASTRID_RUNTIME_CUSTODY_SERVICE_LAUNCH_FD"))
    with socket.socket(fileno=descriptor) as channel, channel.dup() as replay:
        channel.settimeout(10)
        assert channel.family == socket.AF_UNIX and channel.type == socket.SOCK_SEQPACKET
        owner = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        assert owner[:2] == (os.getppid(), os.geteuid())
        data, ancillary, flags, _ = channel.recvmsg(16384, socket.CMSG_SPACE(12))
        assert not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
        assert ancillary == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack("3i", *owner))]
        replay.settimeout(10)
        assert replay.recv(1) == b""  # Even a pre-existing duplicate sees EOF.
    before = process_binding.observation_clock()
    identity = process_binding.identity(pid)
    assert before and before == process_binding.observation_clock()
    assert os.getpgid(0) == os.getsid(0) == pid
    expected = {"version": 1, "service_name": "pack-host", "support_root": root, "pid": pid,
                "runtime_instance_id": instance, "runtime_service_launch_id": attempt,
                "process_birth_id": identity["birth_id"], "pgid": pid, "sid": pid, "clock": before}
    canonical = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("ascii")
    def matches(packet, credentials):
        return packet == canonical and credentials == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
                                                         struct.pack("3i", *owner))]
    assert matches(data, ancillary)
    assert not matches(b"", ancillary) and not matches(data, [])
    for key, wrong in (("version", True), ("version", 2), ("runtime_instance_id", "older"),
                       ("runtime_service_launch_id", "other"), ("support_root", "/other"),
                       ("service_name", "chat"), ("pid", pid + 1), ("clock", None)):
        altered = json.loads(data)
        altered[key] = wrong
        assert not matches(json.dumps(altered, sort_keys=True, separators=(",", ":")).encode("ascii"), ancillary)
    legacy = json.loads(data)
    del legacy["version"]
    assert not matches(json.dumps(legacy, sort_keys=True, separators=(",", ":")).encode("ascii"), ancillary)
    # Forwarding identical bytes on a service-created channel changes the
    # kernel-authenticated sender. The transport cannot vouch for itself.
    sender, substitute = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with sender, substitute:
        substitute.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        sender.sendall(data)
        forwarded, credentials, _, _ = substitute.recvmsg(16384, socket.CMSG_SPACE(12))
        assert forwarded == data and not matches(forwarded, credentials)
    print(attempt)


@requires_linux_tree_custody
@pytest.mark.needs_real_pidfd
def test_fresh_linux_service_gets_one_owner_packet_per_attempt(tmp_path, monkeypatch):
    monkeypatch.setenv(LAUNCH_FD, "9999")
    monkeypatch.setenv(LAUNCH_ID, ATTEMPT)
    argv = [sys.executable, "-c", inspect.getsource(_probe) + "\n_probe()", str(tmp_path), INSTANCE]
    supervisor = _supervisor(tmp_path, argv)
    attempts = set()
    for _ in range(2):
        log = io.StringIO()
        code, _, reason = supervisor._attempt(supervisor._services[0], log)
        assert code == 0 and reason is None, log.getvalue()
        attempt = log.getvalue().strip()
        assert len(attempt) == 32 and attempt != ATTEMPT
        attempts.add(attempt)
    assert len(attempts) == 2
