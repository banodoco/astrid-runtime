"""38-L9 Darwin equivalents of the Linux interruption matrix.

UNRUN in this environment: these need native macOS APIs. Hosted macOS arm64
must execute them; nothing here is a Darwin proof claim.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest

from runtime_protocol import platform, services
from tests.test_darwin_service_launch import launch


pytestmark = pytest.mark.darwin_native



def peer_python():
    """The interpreter a supervised host peer runs as on Darwin.

    A python.org framework bin/python is a launcher that may re-exec the real
    interpreter in place, which invalidates the task port retained right after
    spawn; the real binary is what round-2 hosted macOS proof ran (58 passed).
    """
    app = Path(sys.base_prefix) / "Resources" / "Python.app" / "Contents" / "MacOS" / "Python"
    return str(app) if app.exists() else sys.executable

def test_retried_drain_removes_the_readiness_marker(tmp_path):
    supervisor, owner = launch(tmp_path, "delayed")
    supervisor.grace = 0.2
    with pytest.raises(TimeoutError):
        supervisor.stop()
    assert owner.phase == "waiting" and owner.exit_code is None
    supervisor.grace = 2
    supervisor.stop()
    assert owner.phase == "complete" and owner.exit_code == 0
    assert not (tmp_path / "ready").exists()


ESCAPED_PEER = r"""
import hashlib, json, os, socket, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, os.getcwd())
from runtime_protocol import platform, process_binding
root, instance = Path(sys.argv[1]), sys.argv[2]
attempt = os.environ["ASTRID_RUNTIME_SERVICE_LAUNCH_ID"]
connection = socket.socket(fileno=int(os.environ.pop("ASTRID_RUNTIME_CUSTODY_SERVICE_LAUNCH_FD")))
connection.settimeout(8)
stream = connection.makefile("rb")
def send(*values):
    connection.sendall(json.dumps(values).encode() + b"\n")
def receive():
    return json.loads(stream.readline())
def event(kind, value):
    send(kind, attempt, value)
    assert receive() == ["ack", attempt, kind]
record = dict(version=2, support_root=str(root), runtime_instance_id=instance,
    runtime_service_launch_id=attempt, pid=os.getpid(), boot_manifest_hash="b" * 64,
    process_birth_id=process_binding.identity(os.getpid())["birth_id"])
raw = json.dumps(record).encode()
digest = hashlib.sha256(raw).hexdigest()
with platform.file_lock(root / "generic-host.lock"):
    (root / "generic-host.json").write_bytes(raw)
    (root / "generic-host.json").chmod(0o600)
event("bind", digest)
code = ("import os,signal,sys,time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "while not os.path.exists(sys.argv[1]): time.sleep(0.02)\n"
        "open(sys.argv[2], 'w').write('late')\n"
        "while True: time.sleep(1)\n")
helper = subprocess.Popen([sys.executable, "-I", "-c", code, str(root / "go"), str(root / "ready")],
    start_new_session=True)
(root / "helper.pid").write_text(str(helper.pid))
(root / "ready").touch()
while True:
    line = stream.readline()
    if not line:
        break
    command = json.loads(line)
    if command[0] == "freeze":
        send("sealed", attempt, command[2])
"""


def _launch_escaped(root):
    spec = services.ServiceSpec("pack-host", (peer_python(), "-I", "-c", ESCAPED_PEER,
        str(root), "a" * 32), "always", ready_file="ready", ready_timeout=5)
    config = services.ServiceConfiguration((spec,), sys.executable, Path(__file__).resolve().parents[1])
    supervisor = services.ServiceSupervisor(config, support_root=root, realm_root=root, realm_id="realm",
        runtime_endpoint="http://localhost", log_directory=root, grace=2)
    supervisor.runtime_instance_id = "a" * 32
    supervisor.start()
    deadline = time.monotonic() + 6
    while supervisor.snapshot()[0]["state"] == "starting" and time.monotonic() < deadline:
        time.sleep(0.02)
    assert supervisor.snapshot()[0]["state"] == "running", (root / "service-pack-host.log").read_text()
    return supervisor


def test_uncovered_descendant_is_killed_and_cannot_publish_the_marker(tmp_path):
    supervisor = _launch_escaped(tmp_path)
    helper_pid = int((tmp_path / "helper.pid").read_text())
    try:
        # The peer no longer cleans up its own helper on channel EOF: only the
        # product's sweep can prove this descendant was killed.
        with pytest.raises(RuntimeError):
            supervisor.stop()
        (tmp_path / "go").write_text("go")
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline and not (tmp_path / "ready").exists():
            time.sleep(0.02)
        assert not (tmp_path / "ready").exists()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and platform.process_identity(helper_pid) is not None:
            time.sleep(0.02)
        assert platform.process_identity(helper_pid) is None
    finally:
        try:
            os.kill(helper_pid, signal.SIGKILL)
        except OSError:
            pass


def test_fresh_instance_refuses_a_live_prior_registration(tmp_path):
    survivor = subprocess.Popen([sys.executable, "-I", "-c", "import sys; sys.stdin.buffer.read()"],
        stdin=subprocess.PIPE, start_new_session=True)
    try:
        identity = platform.process_identity(survivor.pid)
        record = {"version": 2, "support_root": str(tmp_path.resolve()), "runtime_instance_id": "c" * 32,
            "runtime_service_launch_id": "d" * 32, "pid": survivor.pid, "boot_manifest_hash": "b" * 64,
            "process_birth_id": identity["birth_id"]}
        (tmp_path / "generic-host.json").write_text(json.dumps(record), encoding="utf-8")
        (tmp_path / "generic-host.json").chmod(0o600)
        spec = services.ServiceSpec("pack-host", (peer_python(), "-I", "-c", "pass"), "always")
        config = services.ServiceConfiguration((spec,), sys.executable, tmp_path)
        supervisor = services.ServiceSupervisor(config, support_root=tmp_path, realm_root=tmp_path,
            realm_id="realm", runtime_endpoint="http://localhost", log_directory=tmp_path, grace=2)
        supervisor.runtime_instance_id = "e" * 32
        with pytest.raises(OSError, match="survivor"):
            supervisor._attempt(supervisor._services[0], None)
    finally:
        survivor.stdin.close()
        survivor.wait(timeout=5)
