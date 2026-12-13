"""38-L9a isolated interruption matrix for supervised pack-host recovery (test-only).

Every case drives the landed ServiceSupervisor (and, where noted, RuntimeDaemon.stop)
against real Linux children. Faults are injected only around the real code: a
blocked or failing stop_tree, a shutdown arriving inside spawn, an external
waiter, an owner SIGKILL, an instance rotation between spawn and delivery.

A case marked ``xfail(strict=True, raises=AssertionError)`` records a card
property that does not hold on this Runtime: its assertion fails today, and
the strict mark turns an unexpected pass into a failure. No assertion is
weakened to make a case pass.

Linux only. The sandbox census may be partial (pid 1 unknown); no case here
claims full group coverage from a census, and none proves Darwin behaviour.
"""
from __future__ import annotations

import json
import os
from builtins import AssertionError
from pathlib import Path
import signal
import subprocess
import sys
import textwrap
import threading
import time

import pytest

from runtime_protocol import platform, process_binding, services
from tests.lanes import requires_linux_tree_custody


pytestmark = [requires_linux_tree_custody, pytest.mark.needs_real_pidfd]

INSTANCE_A = "a" * 32
INSTANCE_B = "c" * 32
READY = "pack-host.ready"
LAUNCH_KEYS = {"version", "service_name", "support_root", "runtime_instance_id",
               "runtime_service_launch_id", "pid", "process_birth_id", "clock", "pgid", "sid"}
REPO = Path(__file__).resolve().parents[1]

# One child program; its behaviour is chosen by argv. Every file it writes is
# suffixed with its pid so retries never overwrite earlier evidence.
HOST = textwrap.dedent(r'''
    import os, signal, socket, subprocess, sys, time
    mode, work, ready = sys.argv[1], sys.argv[2], sys.argv[3]
    pid = os.getpid()
    def put(name, text):
        tmp = os.path.join(work, name + ".tmp-%d" % pid)
        with open(tmp, "w") as handle:
            handle.write(text)
        os.replace(tmp, os.path.join(work, name))
    fd = os.environ.get("ASTRID_RUNTIME_CUSTODY_SERVICE_LAUNCH_FD")
    packet = "none"
    if fd is not None:
        with socket.socket(fileno=int(fd)) as channel:
            channel.settimeout(5)
            try:
                data = channel.recv(16384)
                packet = data.decode("ascii") if data else "eof"
            except OSError as exc:
                packet = "error:" + type(exc).__name__
    put("packet-%d" % pid, packet)
    def grandchild(extra):
        code = ("import os,sys,time\n"
                "w,r=sys.argv[1],sys.argv[2]\n"
                "open(os.path.join(w,'grand.pid.tmp'),'w').write(str(os.getpid()))\n"
                "os.replace(os.path.join(w,'grand.pid.tmp'),os.path.join(w,'grand.pid'))\n"
                "import signal; signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "while not os.path.exists(os.path.join(w,'go')): time.sleep(0.02)\n"
                "open(r,'w').write('late')\n"
                "while True: time.sleep(1)\n")
        return subprocess.Popen([sys.executable, "-c", code, work, ready], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **extra)
    if mode in ("escape-setsid", "escape-setpgid", "member", "member-exit"):
        extra = {"escape-setsid": {"start_new_session": True},
                 "escape-setpgid": {"process_group": 0}}.get(mode, {})
        grandchild(extra)
        while not os.path.exists(os.path.join(work, "grand.pid")):
            time.sleep(0.01)
        if mode == "member-exit":
            put("leader.pid", str(pid))
            sys.exit(0)
    if mode == "ready":
        open(ready, "w").write("ready")
    if mode == "term-writer":
        def on_term(*_):
            time.sleep(0.05)
            open(ready, "w").write("late")
            put("term.seen", "1")
        signal.signal(signal.SIGTERM, on_term)
    if mode == "exit":
        put("leader.pid", str(pid))
        sys.exit(1)
    put("leader.pid", str(pid))
    while True:
        time.sleep(0.2)
''')


def _alive(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


def _wait(predicate, timeout=10.0, what="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    pytest.fail(f"did not observe {what}")


def _wait_gone(pid, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and _alive(pid):
        time.sleep(0.02)
    return not _alive(pid)


class Rig:
    """Real supervisor plus the evidence directory its children write to."""

    def __init__(self, tmp_path, reaper):
        self.tmp = tmp_path
        self.support = tmp_path / "support"
        self.support.mkdir(exist_ok=True)
        self.work = tmp_path / "work"
        self.work.mkdir(exist_ok=True)
        self.script = tmp_path / "host.py"
        self.script.write_text(HOST, encoding="utf-8")
        self.reaper = reaper

    @property
    def ready(self):
        return self.support / READY

    def supervisor(self, mode, *, restart="on-failure", ready_file=True, instance=INSTANCE_A,
                   grace=0.05, backoff=0.05, work=None):
        work = work or self.work
        row = {"name": "pack-host", "restart": restart,
               "argv": ["{python}", str(self.script), mode, str(work), str(self.ready)]}
        if ready_file:
            row["ready"] = {"file": READY, "timeout_seconds": 30}
        specs = services.parse_services({"version": 1, "services": [row]})
        config = services.ServiceConfiguration(specs, sys.executable, REPO)
        supervisor = services.ServiceSupervisor(config, support_root=self.support, realm_root=self.tmp,
            realm_id="realm", runtime_endpoint="http://localhost", log_directory=self.tmp / "logs",
            initial_backoff=backoff, max_backoff=backoff, grace=grace)
        supervisor.runtime_instance_id = instance
        self.reaper.append(supervisor)
        return supervisor

    def pid(self, name="leader.pid", work=None):
        path = (work or self.work) / name
        _wait(path.exists, what=name)
        value = int(path.read_text())
        self.reaper.append(value)
        return value

    def packets(self, work=None):
        rows = {}
        for path in sorted((work or self.work).glob("packet-*")):
            if ".tmp-" not in path.name:
                rows[int(path.name.split("-", 1)[1])] = path.read_text()
        return rows


@pytest.fixture
def rig(tmp_path):
    reaper = []
    yield Rig(tmp_path, reaper)
    for entry in reversed(reaper):
        if isinstance(entry, services.ServiceSupervisor):
            entry.begin_shutdown()
            for item in entry._services:
                if item.thread is not None:
                    item.thread.join(10)
                if item.process is not None:
                    try:
                        platform.stop_tree(item.process, grace=0.05, stop_channel=True)
                    except Exception:
                        pass
        elif isinstance(entry, int) and _alive(entry):
            try:
                os.kill(entry, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass


def _state(supervisor):
    return supervisor.snapshot()[0]


# --- (a) acknowledgement delivered, completion not reached --------------------------------

def test_a1_launch_ack_is_one_packet_and_not_readiness_or_exit_proof(rig):
    supervisor = rig.supervisor("sleep")
    supervisor.start()
    leader = rig.pid()
    packet = json.loads(rig.packets()[leader])
    # The acknowledgement is spent, carries launch identity only, and does not
    # move the service to running (no marker, stability window not reached).
    assert set(packet) == LAUNCH_KEYS
    assert packet["pid"] == leader and packet["runtime_instance_id"] == INSTANCE_A
    item = supervisor._services[0]
    assert item.launch_binding is None
    assert _state(supervisor)["state"] == "starting"
    supervisor.stop()
    assert _wait_gone(leader) and item.process is None


@pytest.mark.parametrize("mode", ["escape-setsid", "escape-setpgid"])
def test_a2_stop_completion_requires_coverage_of_every_descendant(rig, mode):
    supervisor = rig.supervisor(mode)
    supervisor.start()
    rig.pid()
    grand = rig.pid("grand.pid")
    raised = None
    try:
        supervisor.stop()
    except Exception as exc:  # a refusal would satisfy the property
        raised = exc
    assert raised is not None or _wait_gone(grand, 1.0), "uncovered descendant survived a completed stop"


def test_a3_group_member_that_ignores_term_is_drained(rig):
    supervisor = rig.supervisor("member")
    supervisor.start()
    leader, member = rig.pid(), rig.pid("grand.pid")
    supervisor.stop()
    assert _wait_gone(leader) and _wait_gone(member)


# --- (b) controller or daemon loss mid-stop and mid-launch -----------------------------------

@pytest.mark.parametrize("loss", ["external-waitpid", "popen-poll"])
def test_b1_loss_of_sole_wait_is_rejected(rig, loss):
    supervisor = rig.supervisor("member-exit")
    item = supervisor._services[0]
    # The real spawn path; the supervisor then owns it as its retained child.
    process = platform.spawn_tree([sys.executable, str(rig.script), "member-exit", str(rig.work),
        str(rig.ready)], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    leader, member = rig.pid(), rig.pid("grand.pid")
    _wait(lambda: not _alive(leader), what="leader exit")
    if loss == "external-waitpid":
        os.waitpid(leader, 0)   # another waiter consumed the wait
    else:
        process.poll()           # an unguarded poll reaped the anchor
    item.process = process
    raised = None
    try:
        supervisor.stop()
    except Exception as exc:
        raised = exc
    assert raised is not None or _wait_gone(member, 1.0), "member survived after wait was lost"


@pytest.mark.parametrize("fault", [subprocess.TimeoutExpired("x", 1), PermissionError("killpg")],
                         ids=["timeout", "permission"])
def test_b2_mid_stop_fault_retains_tree_and_retry_drains_it(rig, monkeypatch, fault):
    real, calls = platform.stop_tree, []
    def flaky(process, *args, **kwargs):
        calls.append(process.pid)
        if len(calls) == 1:
            raise fault
        return real(process, *args, **kwargs)
    monkeypatch.setattr(platform, "stop_tree", flaky)
    supervisor = rig.supervisor("ready")
    supervisor.start()
    leader = rig.pid()
    _wait(lambda: _state(supervisor)["state"] == "running", what="running")
    supervisor.stop()
    item = supervisor._services[0]
    assert calls == [leader, leader]          # the failed drain was retried on the same child
    assert _state(supervisor)["reason"] == "cleanup_failed"
    assert item.process is None and _wait_gone(leader)


def test_b3_retried_drain_removes_the_marker(rig, monkeypatch):
    real, calls = platform.stop_tree, []
    def flaky(process, *args, **kwargs):
        calls.append(process.pid)
        if len(calls) == 1:
            raise subprocess.TimeoutExpired("x", 1)
        return real(process, *args, **kwargs)
    monkeypatch.setattr(platform, "stop_tree", flaky)
    supervisor = rig.supervisor("ready")
    supervisor.start()
    leader = rig.pid()
    _wait(lambda: _state(supervisor)["state"] == "running", what="running")
    supervisor.stop()
    assert _wait_gone(leader)
    assert not rig.ready.exists(), "readiness marker survived the drain"


def test_b4_shutdown_during_launch_freezes_admission(rig, monkeypatch):
    """b4: admission freeze is atomic with the stop check and spawn_tree.

    Redefined after review. The previous b4 called ``begin_shutdown`` inside
    the patched ``spawn_tree`` on the same thread and demanded the opposite of
    b5. This cross-thread race pauses the attempt inside the launch window,
    after its stop check and admission and before the real spawn, then freezes
    from another thread. Either ``begin_shutdown`` blocks until the in-flight
    spawn is admitted and drained (b5's branch) or nothing is spawned; in both
    cases no ``spawn_tree`` call may begin after ``begin_shutdown`` returned.
    """
    real, launched, began_after_freeze = platform.spawn_tree, [], []
    entered, release, frozen = threading.Event(), threading.Event(), threading.Event()

    def paused(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        if frozen.is_set():                       # the real spawn must not follow the freeze
            began_after_freeze.append(threading.get_ident())
        process = real(*args, **kwargs)
        launched.append(process.pid)
        rig.reaper.append(process.pid)
        return process

    monkeypatch.setattr(platform, "spawn_tree", paused)
    supervisor = rig.supervisor("sleep")
    supervisor.start()
    assert entered.wait(10), "attempt did not reach the launch window"
    freezer = threading.Thread(target=lambda: (supervisor.begin_shutdown(), frozen.set()))
    freezer.start()
    freezer.join(0.3)
    release.set()                                  # let the in-flight launch finish
    freezer.join(10)
    assert not freezer.is_alive()
    supervisor._services[0].thread.join(10)
    assert began_after_freeze == [], "a spawn began after begin_shutdown returned"
    item = supervisor._services[0]
    assert item.process is None
    assert not launched or _wait_gone(launched[0]), "in-flight child was not drained"


def test_b5_child_launched_across_a_freeze_is_still_stopped(rig, monkeypatch):
    real, launched = platform.spawn_tree, []
    holder = {}
    def racing(*args, **kwargs):
        holder["supervisor"].begin_shutdown()
        process = real(*args, **kwargs)
        launched.append(process.pid)
        rig.reaper.append(process.pid)
        return process
    monkeypatch.setattr(platform, "spawn_tree", racing)
    holder["supervisor"] = supervisor = rig.supervisor("sleep")
    supervisor.start()
    supervisor._services[0].thread.join(10)
    assert len(launched) == 1 and _wait_gone(launched[0])
    assert supervisor._services[0].process is None and not rig.ready.exists()
    supervisor.stop()


HARNESS = textwrap.dedent(r'''
    import sys, time
    from pathlib import Path
    sys.path.insert(0, sys.argv[1])
    from runtime_protocol import services
    script, work, support, instance = sys.argv[2:6]
    row = {"name": "pack-host", "restart": "on-failure",
           "argv": [sys.executable, script, "sleep", work, str(Path(support) / "pack-host.ready")]}
    specs = services.parse_services({"version": 1, "services": [row]})
    config = services.ServiceConfiguration(specs, sys.executable, Path(sys.argv[1]))
    sup = services.ServiceSupervisor(config, support_root=Path(support), realm_root=Path(support),
        realm_id="realm", runtime_endpoint="http://localhost", log_directory=Path(support), grace=0.05)
    sup.runtime_instance_id = instance
    sup.start()
    while not (Path(work) / "leader.pid").exists():
        time.sleep(0.02)
    print("up", flush=True)
    while True:
        time.sleep(1)
''')


@pytest.fixture
def owner_lost(rig):
    """Owner A launches a pack-host, then dies by SIGKILL (controller loss)."""
    harness = rig.tmp / "harness.py"
    harness.write_text(HARNESS, encoding="utf-8")
    owner = subprocess.Popen([sys.executable, str(harness), str(REPO), str(rig.script), str(rig.work),
        str(rig.support), INSTANCE_A], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        assert owner.stdout.readline().strip() == b"up"
        survivor = rig.pid()
        os.kill(owner.pid, signal.SIGKILL)
        owner.wait(5)
    finally:
        if owner.poll() is None:
            owner.kill()
            owner.wait(5)
        owner.stdout.close()
    return survivor


@pytest.mark.xfail(strict=True, raises=AssertionError, reason=(
    "[declared-xfail:38-l9-owner-loss] loss of the owning supervisor process leaves its pack-host running unowned: "
    "nothing binds the private group's lifetime to the original owner"))
def test_b6_owner_loss_leaves_no_unowned_survivor(owner_lost):
    assert _wait_gone(owner_lost, 2.0), "pack-host survived the loss of its owner"


def test_b7_restart_rejects_or_drains_previous_survivor(rig, owner_lost):
    work = rig.tmp / "work-b"
    work.mkdir()
    supervisor = rig.supervisor("sleep", ready_file=False, instance=INSTANCE_B, work=work)
    supervisor.start()
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and not (work / "leader.pid").exists():
        time.sleep(0.02)
    launched = (work / "leader.pid").exists()
    if launched:
        rig.reaper.append(int((work / "leader.pid").read_text()))
    assert not (launched and _alive(owner_lost)), "fresh instance launched over a live survivor"


# --- (c) a delayed writer completing after the fault ----------------------------------------

def test_c1_in_group_delayed_marker_writer_is_fenced_by_drain(rig):
    supervisor = rig.supervisor("term-writer", grace=0.3)
    supervisor.start()
    leader = rig.pid()
    supervisor.stop()
    assert (rig.work / "term.seen").exists()     # the writer really ran during stop
    assert _wait_gone(leader) and not rig.ready.exists()


def test_c2_no_writer_publishes_marker_after_stop_returns(rig):
    supervisor = rig.supervisor("escape-setsid")
    supervisor.start()
    rig.pid()
    rig.pid("grand.pid")
    try:
        supervisor.stop()
    except Exception:
        pass
    (rig.work / "go").write_text("go")
    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline and not rig.ready.exists():
        time.sleep(0.02)
    assert not rig.ready.exists(), "marker was written after stop completed"


def _member_tree(rig):
    """A real leader with one real group member, outside any supervisor."""
    process = platform.spawn_tree([sys.executable, str(rig.script), "member", str(rig.work),
        str(rig.ready)], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rig.reaper.append(process.pid)
    _wait(lambda: (rig.work / "leader.pid").exists(), what="leader")
    return process, process.pid, rig.pid("grand.pid")


def test_descendant_coverage_ignores_unknown_rows_outside_the_subtree(rig, monkeypatch):
    """A partial census elsewhere must not block or enlarge the subtree sweep."""
    process, leader, member = _member_tree(rig)
    supervisor = rig.supervisor("sleep")
    real_census = process_binding.census

    def synthetic(*, include_topology=False):
        sample = real_census(include_topology=True)
        sample.status = "partial"
        sample.unknown[999_999] = "permission denied"           # opaque, elsewhere
        sample.topology[999_998] = {"pid": 999_998, "parent_pid": 999_997,
            "process_group": 999_998, "session_id": 999_998, "start_ticks": "1", "kind": "live"}
        return sample

    monkeypatch.setattr(process_binding, "census", synthetic)
    found = supervisor._linux_descendants(process)
    assert set(found) == {member}, found


def test_descendant_coverage_refuses_an_unknown_row_that_may_be_a_descendant(rig, monkeypatch):
    """Unknown parentage is ignored only when birth order excludes descent."""
    process, leader, _member = _member_tree(rig)
    supervisor = rig.supervisor("sleep")
    leader_ticks = int(process_binding.birth_ticks(leader))
    real_census = process_binding.census

    def synthetic(*, include_topology=False):
        sample = real_census(include_topology=True)
        sample.status = "partial"
        sample.unknown[os.getpid()] = "permission denied"
        sample.topology[os.getpid()] = {"pid": os.getpid(), "parent_pid": 999_997,
            "process_group": os.getpid(), "session_id": os.getpid(),
            "start_ticks": str(leader_ticks + 1000), "kind": "live"}
        return sample

    monkeypatch.setattr(process_binding, "census", synthetic)
    with pytest.raises(RuntimeError, match="ambiguous"):
        supervisor._linux_descendants(process)


# --- (d) rollback of a registration or marker -----------------------------------------------

class _SentSpy:
    """Owner-side view of the one launch channel; records every packet sent."""

    def __init__(self, sock, log):
        self.sock, self.log = sock, log

    def send(self, data):
        self.log.append(bytes(data))
        return self.sock.send(data)

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.sock.close()


def test_d1_registration_rolled_back_between_spawn_and_ack_is_refused_then_retried(rig, monkeypatch):
    import socket as real_socket
    real, spawned, sent = platform.spawn_tree, [], []
    def socketpair(*args):
        sender, receiver = real_socket.socketpair(*args)
        sent.append([])
        return _SentSpy(sender, sent[-1]), receiver
    monkeypatch.setattr(services, "socket", type("S", (), {"AF_UNIX": real_socket.AF_UNIX,
        "SOCK_SEQPACKET": real_socket.SOCK_SEQPACKET, "socketpair": staticmethod(socketpair)}))
    holder = {}
    def rotate(*args, **kwargs):
        process = real(*args, **kwargs)
        spawned.append(process.pid)
        rig.reaper.append(process.pid)
        if len(spawned) == 1:
            holder["supervisor"].runtime_instance_id = INSTANCE_B   # registration changed under the child
        return process
    monkeypatch.setattr(platform, "spawn_tree", rotate)
    holder["supervisor"] = supervisor = rig.supervisor("sleep")
    supervisor.start()
    _wait(lambda: len(spawned) >= 2 and spawned[1] in rig.packets(), what="retry packet")
    packets = rig.packets()
    assert sent[0] == []                            # no acknowledgement for the changed registration
    assert packets.get(spawned[0], "eof") == "eof"  # the child saw EOF, or was stopped before reading
    assert _wait_gone(spawned[0])
    retry = json.loads(packets[spawned[1]])
    assert retry["runtime_instance_id"] == INSTANCE_B and retry["pid"] == spawned[1]
    assert len(sent[1]) == 1 and json.loads(sent[1][0]) == retry   # one ack, for the retry only
    supervisor.stop()
    assert _wait_gone(spawned[1])


def test_d2_stale_marker_cannot_certify_a_new_attempt(rig):
    rig.ready.write_text("stale")
    supervisor = rig.supervisor("sleep")
    supervisor.start()
    rig.pid()
    time.sleep(0.5)
    assert not rig.ready.exists() and _state(supervisor)["state"] == "starting"
    supervisor.stop()


@pytest.mark.parametrize("marker", ["present", "removed"])
def test_d3_drain_with_marker_present_and_removed(rig, marker):
    supervisor = rig.supervisor("ready")
    supervisor.start()
    leader = rig.pid()
    _wait(lambda: _state(supervisor)["state"] == "running", what="running")
    if marker == "removed":
        rig.ready.unlink()
    supervisor.stop()
    assert _wait_gone(leader) and not rig.ready.exists()
    assert supervisor._services[0].process is None


# --- (e) retry and restart, fresh-instance non-replay -----------------------------------------

def test_e1_fresh_instance_never_replays_an_earlier_acknowledgement(rig):
    seen = []
    for index, instance in enumerate((INSTANCE_A, INSTANCE_B)):
        work = rig.tmp / f"work-{index}"
        work.mkdir()
        supervisor = rig.supervisor("sleep", ready_file=False, instance=instance, work=work)
        supervisor.start()
        leader = rig.pid(work=work)
        seen.append(json.loads(rig.packets(work)[leader]))
        supervisor.stop()
        assert _wait_gone(leader)
        item = supervisor._services[0]
        with pytest.raises(OSError, match="spent"):
            item.deliver_launch(None, support=rig.support, instance=instance,
                attempt=seen[-1]["runtime_service_launch_id"], reap_guard=supervisor._lock)
    assert [row["runtime_instance_id"] for row in seen] == [INSTANCE_A, INSTANCE_B]
    assert seen[0]["runtime_service_launch_id"] != seen[1]["runtime_service_launch_id"]
    assert seen[0]["process_birth_id"] != seen[1]["process_birth_id"]


# --- (f) a denial issued before the fault survives it ----------------------------------------

@pytest.mark.parametrize("fault", [subprocess.TimeoutExpired("x", 1), PermissionError("killpg")],
                         ids=["timeout", "permission"])
def test_f1_failed_drain_denies_relaunch_until_owner_retries(rig, monkeypatch, fault):
    real, calls, spawned = platform.stop_tree, [], []
    real_spawn = platform.spawn_tree
    def flaky(process, *args, **kwargs):
        calls.append(process.pid)
        if len(calls) == 1:
            raise fault
        return real(process, *args, **kwargs)
    def counted(*args, **kwargs):
        process = real_spawn(*args, **kwargs)
        spawned.append(process.pid)
        return process
    monkeypatch.setattr(platform, "stop_tree", flaky)
    monkeypatch.setattr(platform, "spawn_tree", counted)
    supervisor = rig.supervisor("exit", restart="always", ready_file=False)
    supervisor.start()
    item = supervisor._services[0]
    item.thread.join(10)
    time.sleep(0.5)                                # several backoff periods
    assert len(spawned) == 1 and item.process is not None   # retained, never launched over
    assert _state(supervisor)["reason"] == "cleanup_failed"
    supervisor.stop()
    assert item.process is None and len(spawned) == 1


def test_f2_shutdown_refusal_survives_a_delayed_drain(rig, monkeypatch):
    real, release, spawned = platform.stop_tree, threading.Event(), []
    real_spawn = platform.spawn_tree
    def blocked(process, *args, **kwargs):
        if threading.current_thread().name.startswith("service-"):
            release.wait(30)                       # controller stalls mid-stop
        return real(process, *args, **kwargs)
    def counted(*args, **kwargs):
        process = real_spawn(*args, **kwargs)
        spawned.append(process.pid)
        return process
    monkeypatch.setattr(platform, "stop_tree", blocked)
    monkeypatch.setattr(platform, "spawn_tree", counted)
    supervisor = rig.supervisor("sleep", grace=0.01)
    supervisor.start()
    leader = rig.pid()
    with pytest.raises(RuntimeError, match="did not complete"):
        supervisor.stop()
    item = supervisor._services[0]
    assert item.process is not None and _alive(leader)    # refusal: custody kept, no completion claimed
    release.set()                                          # the delayed writer finishes after the fault
    item.thread.join(10)
    assert supervisor._stop.is_set() and len(spawned) == 1 # the freeze is still in force
    supervisor.stop()
    assert item.process is None and _wait_gone(leader)


def test_f3_daemon_stop_keeps_supervisor_after_refused_drain():
    from runtime_protocol.daemon import RuntimeDaemon

    class Supervisor:
        def __init__(self):
            self.calls = []
        def begin_shutdown(self):
            self.calls.append("begin")
        def stop(self):
            self.calls.append("stop")
            if self.calls.count("stop") == 1:
                raise RuntimeError("Service shutdown did not complete")

    daemon = object.__new__(RuntimeDaemon)
    supervisor = Supervisor()
    cleared = []
    daemon.__dict__.update(httpd=None, door_httpd=None, door_thread=None, thread=None,
        _native_owner_listener=None, local_worker_launcher=None, service=None, instance_id=INSTANCE_A,
        service_supervisor=supervisor,
        discovery=type("D", (), {"clear": lambda self, i: cleared.append(i)})())
    with pytest.raises(RuntimeError, match="did not complete"):
        daemon.stop()
    assert daemon.service_supervisor is supervisor       # owner of the tree is retained
    daemon.stop()
    assert supervisor.calls == ["begin", "stop", "begin", "stop"] and daemon.service_supervisor is None
