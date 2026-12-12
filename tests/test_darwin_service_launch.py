"""Darwin foreground owner checks. Only the original parent consumes a wait."""
from __future__ import annotations

import os
import subprocess
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from runtime_protocol import services


pytestmark = pytest.mark.darwin_native


@pytest.fixture
def child():
    process = subprocess.Popen([sys.executable, "-I", "-c", "import sys; sys.stdin.buffer.read()"],
        stdin=subprocess.PIPE, start_new_session=True)
    try:
        yield process
    finally:
        process.stdin.close()
        process.wait(timeout=5)


def test_positive_wait_requires_the_original_waiter(child):
    owner = services._DarwinHost(child)
    owner.retain()
    try:
        owner.verify_live()
        assert owner.collect_exit() is None
        child.stdin.close()
        assert owner.wait(5) == 0
        assert child.returncode == 0
        with pytest.raises(RuntimeError, match="wait"):
            owner.collect_exit()
    finally:
        owner.handle.close()


@pytest.mark.parametrize("loss", ["external", "cached", "flag", "closed"])
def test_missing_original_wait_or_handle_is_not_exit_proof(child, loss):
    owner = services._DarwinHost(child)
    owner.retain()
    try:
        if loss == "closed":
            owner.handle.close()
            with pytest.raises(RuntimeError):
                owner.verify_live()
            return
        child.stdin.close()
        if loss == "external":
            assert os.waitpid(child.pid, 0) == (child.pid, 0)
        elif loss == "cached":
            assert child.wait(timeout=5) == 0
        else:
            child._runtime_retained_wait_ownership_lost = True
        with pytest.raises((ChildProcessError, RuntimeError), match="child|wait"):
            owner.wait(5)
        assert owner.exit_code is None
    finally:
        owner.handle.close()


# Cooperative measured-parent stand-in. Keep the helper and its consuming
# wait here, never in the Runtime grandparent. No product Agent is involved.
PEER = r"""
import hashlib, json, os, socket, subprocess, sys, threading, time
from pathlib import Path
sys.path.insert(0, os.getcwd())
from runtime_protocol import darwin_process_binding as darwin, platform, process_binding
root, instance, mode = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
attempt = os.environ["ASTRID_RUNTIME_SERVICE_LAUNCH_ID"]
connection = socket.socket(fileno=int(os.environ.pop("ASTRID_RUNTIME_CUSTODY_SERVICE_LAUNCH_FD")))
connection.set_inheritable(False)
connection.settimeout(8)
stream = connection.makefile("rb")
def send(*values):
    connection.sendall(json.dumps(values).encode() + b"\n")
def receive():
    return json.loads(stream.readline())
def event(kind, value):
    send(kind, attempt, value)
    assert receive() == ["ack", attempt, kind]
marker = root / "generic-host.json"
lock = root / "generic-host.lock"
record = dict(version=2, support_root=str(root), runtime_instance_id=instance,
    runtime_service_launch_id=attempt, pid=os.getpid(), boot_manifest_hash="b"*64,
    process_birth_id=process_binding.identity(os.getpid())["birth_id"])
raw = json.dumps(record).encode()
digest = hashlib.sha256(raw).hexdigest()
with platform.file_lock(lock):
    marker.write_bytes(raw)
    marker.chmod(0o600)
event("bind", digest)
helper = subprocess.Popen([sys.executable, "-I", "-c", "import sys; sys.stdin.buffer.read()"],
    stdin=subprocess.PIPE)
guard = threading.RLock()
held = process_binding.retain_child(helper, reap_guard=guard)
try:
    info = darwin.read_process_info(helper.pid)
    key = [info[k] for k in ("pid", "parent_pid", "start_sec", "start_usec")]
    held.verify(held.identity)
    def settle():
        held.verify(held.identity)
        helper.stdin.close()
        with guard, platform.validate_child_reaper(helper):
            waited, status = os.waitpid(helper.pid, 0)
            assert waited == helper.pid and os.WIFEXITED(status)
            helper.returncode = os.waitstatus_to_exitcode(status)
        if mode != "omitted":
            event("wait", key + [helper.returncode])
    if mode != "uncovered":
        event("admit", key)
    if mode == "early":
        settle()
    (root / "ready").touch()
    command, launch, nonce, binding = receive()
    assert [command, launch, binding] == ["freeze", attempt, digest]
    send("sealed", attempt, nonce)
    assert sys.stdin.buffer.read() == b""
    if mode == "late-admit":
        event("admit", key)
    if mode == "survivor":
        event("wait", key + [0])
    elif mode != "early":
        settle()
        if mode == "duplicate":
            event("wait", key + [helper.returncode])
    if mode in ("removed", "lost-marker"):
        with platform.file_lock(lock):
            marker.unlink()
    if mode == "changed":
        with platform.file_lock(lock):
            marker.write_bytes(raw + b" ")
    send("settled", attempt, "stale" if mode == "replay" else nonce, digest, mode == "removed")
    assert receive() == ["exit", attempt, nonce]
    if mode == "late-change":
        with platform.file_lock(lock):
            marker.write_bytes(raw + b" ")
    if mode == "delayed":
        time.sleep(0.7)
finally:
    held.close()
    helper.stdin.close()
    helper.wait(timeout=3)
"""


def launch(root, mode, instance="a" * 32):
    # DIAGNOSTIC ONLY (38-L9, round 2): a python.org framework build's bin/python is a
    # launcher that may exec the real interpreter in place, which would invalidate the
    # task port the Runtime retained right after spawn. Launch the real binary instead
    # when it exists; every assertion below is unchanged.
    app_python = Path(sys.base_prefix) / "Resources" / "Python.app" / "Contents" / "MacOS" / "Python"
    peer_python = str(app_python) if app_python.exists() else sys.executable
    spec = services.ServiceSpec("pack-host", (peer_python, "-I", "-c", PEER, str(root), instance, mode),
        "always", ready_file="ready", ready_timeout=5)
    config = services.ServiceConfiguration((spec,), sys.executable, Path(__file__).resolve().parents[1])
    supervisor = services.ServiceSupervisor(config, support_root=root, realm_root=root, realm_id="realm",
        runtime_endpoint="http://localhost", log_directory=root, grace=2)
    supervisor.runtime_instance_id = instance
    # DIAGNOSTIC ONLY (38-L9): record, never alter, the Runtime-side exception
    # that reaches _DarwinHost.reject while the launch is still starting.
    rejected, original_reject = [], services._DarwinHost.reject
    def recording_reject(self):
        exc = sys.exc_info()[1]
        rejected.append("phase=%s exc=%r attrs=%r\n%s" % (getattr(self, "phase", None), exc,
            getattr(exc, "capture_failure", None), traceback.format_exc()))
        return original_reject(self)
    services._DarwinHost.reject = recording_reject
    try:
        supervisor.start()
        deadline = time.monotonic() + 6
        while supervisor.snapshot()[0]["state"] == "starting" and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        services._DarwinHost.reject = original_reject
    import sysconfig
    assert supervisor.snapshot()[0]["state"] == "running", "\n".join([
        (root / "service-pack-host.log").read_text(), "DIAG snapshot=%r" % supervisor.snapshot(),
        "DIAG executable=%s realpath=%s framework=%r" % (sys.executable, os.path.realpath(sys.executable),
            sysconfig.get_config_var("PYTHONFRAMEWORK")),
        "DIAG Runtime-side rejects:", *rejected])
    return supervisor, supervisor._services[0].darwin_host


@pytest.mark.parametrize("mode", ["retained", "removed"])
def test_supervised_host_drains_with_or_without_marker(tmp_path, mode):
    supervisor, owner = launch(tmp_path, mode)
    supervisor.stop()
    assert owner.phase == "complete" and owner.exit_code == 0
    assert len(owner.waits) == 1 and owner.admissions.keys() == owner.waits.keys()
    assert (tmp_path / "generic-host.json").exists() == (mode == "retained")
    assert supervisor._services[0].process is None
    with pytest.raises(RuntimeError, match="spent"):
        owner.drain(1)
    supervisor.stop()


@pytest.mark.parametrize("mode", [
    "uncovered", "omitted", "duplicate", "changed", "late-change", "replay", "survivor", "owner-loss",
    "lost-marker", "closed-handle", "wait-lost", "lock-change", "incomplete-census", "late-admit",
])
def test_incomplete_or_replayed_result_blocks_replacement(tmp_path, mode, monkeypatch):
    supervisor, owner = launch(tmp_path, mode)
    if mode == "owner-loss":
        supervisor.runtime_instance_id = "c" * 32
    elif mode == "closed-handle":
        owner.handle.close()
    elif mode == "wait-lost":
        owner.process._runtime_retained_wait_ownership_lost = True
    elif mode == "lock-change":
        (tmp_path / "generic-host.lock").rename(tmp_path / "old-lock")
    elif mode == "incomplete-census":
        from runtime_protocol import darwin_process_binding
        monkeypatch.setattr(darwin_process_binding, "_darwin_process_records", lambda: [])
    try:
        with pytest.raises(RuntimeError):
            supervisor.stop()
        assert owner.phase == "failed"
        assert supervisor._services[0].process is owner.process
        assert supervisor._services[0].restart_count == 0
        assert (tmp_path / "generic-host.json").is_file() == (mode != "lost-marker")
        with pytest.raises(RuntimeError, match="not settled"):
            supervisor._attempt(supervisor._services[0], None)
    finally:
        # Only the fixture can disconnect this deliberately rejected peer.
        owner.channel.close()
        owner.process.stdin.close()
        owner.process.wait(timeout=5)
        owner.handle.close()


def test_retry_retains_the_original_consuming_wait(tmp_path):
    supervisor, owner = launch(tmp_path, "delayed")
    supervisor.grace = 0.2
    with pytest.raises(TimeoutError):
        supervisor.stop()
    assert owner.phase == "waiting" and owner.exit_code is None
    nonce = owner.nonce
    supervisor.grace = 2
    supervisor.stop()
    assert owner.phase == "complete" and owner.exit_code == 0 and owner.nonce == nonce

def test_early_wait_is_retained_and_concurrent_shutdown_consumes_once(tmp_path):
    supervisor, owner = launch(tmp_path, "early")
    assert len(owner.waits) == 1
    with ThreadPoolExecutor(2) as pool:
        stops = [pool.submit(supervisor.stop) for _ in range(2)]
        for stop in stops:
            stop.result(timeout=6)
    assert owner.phase == "complete" and len(owner.waits) == 1 and owner.exit_code == 0


def test_new_instance_cannot_replay_prior_live_settlement(tmp_path):
    # This proves fresh live bindings only. A later caller cannot take over a
    # dead Runtime's evidence, even when the previous marker has disappeared.
    first, old = launch(tmp_path, "removed")
    first.stop()
    second, current = launch(tmp_path, "retained", instance="d" * 32)
    try:
        assert current.attempt != old.attempt and current.instance != old.instance
        with pytest.raises(RuntimeError, match="spent"):
            old.drain(1)
        with pytest.raises(RuntimeError, match="attempt"):
            current.event(["wait", old.attempt, next(iter(old.waits.values()))])
    finally:
        second.stop()
    assert current.phase == "complete" and old.nonce != current.nonce

def test_capture_failure_withdraws_channel_and_never_replaces(tmp_path, monkeypatch):
    from runtime_protocol import process_binding
    from runtime_protocol.logs import RotatingLog

    def refuse(*args, **kwargs):
        raise process_binding.ProcessBindingError("no retained child")

    monkeypatch.setattr(process_binding, "retain_child", refuse)
    code = ("import os,socket; s=socket.socket(fileno=int(os.environ["
            "'ASTRID_RUNTIME_CUSTODY_SERVICE_LAUNCH_FD'])); s.settimeout(4); assert not s.recv(1)")
    spec = services.ServiceSpec("pack-host", (sys.executable, "-I", "-c", code), "always")
    config = services.ServiceConfiguration((spec,), sys.executable, tmp_path)
    supervisor = services.ServiceSupervisor(config, support_root=tmp_path, realm_root=tmp_path,
        realm_id="realm", runtime_endpoint="http://localhost", log_directory=tmp_path, grace=2)
    supervisor.runtime_instance_id = "a" * 32
    item = supervisor._services[0]
    with RotatingLog(tmp_path / "host.log") as log:
        with pytest.raises(process_binding.ProcessBindingError, match="no retained child"):
            supervisor._attempt(item, log)
    assert item.darwin_host.phase == "failed"
    assert item.process.returncode == 0 and item.darwin_host.channel.fileno() == -1
    with pytest.raises(RuntimeError, match="unavailable"):
        supervisor.stop()
