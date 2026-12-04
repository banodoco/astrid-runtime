"""Shared Darwin custody control flow and separately marked native proof.

Unmarked tests use explicit native API doubles. They prove ordering/refusal and
resource ownership, never a Mach operation or native macOS qualification.
"""
from __future__ import annotations

import ctypes
import json
import os
import select
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

from astrid_runtime import custody_broker as custody
from runtime_protocol import darwin_process_binding as darwin
from runtime_protocol import platform, process_binding as binding
from runtime_protocol.local_execution_supervisor import RelayError, RetainedProcess


IDENTITY = {"pid": 73, "uid": 501, "birth_id": "birth-73", "parent_pid": 59}
PARENT = {"pid": 59, "uid": 501, "birth_id": "birth-59"}


def token(version=1, pid=73):
    return {"pid": pid, "uid": 501, "pidversion": version,
            "sha256": f"sha256:portable-{pid}-{version}",
            "words": [0, 501, 0, 0, 0, pid, 0, version]}
class PeerDouble(darwin.PeerHandle):
    """A Python control-flow double; no Mach right is created."""

    def __init__(self, fixture, kind="peer"):
        self.fixture, self.kind = fixture, kind
        self.version = fixture.version
        self._closed, self.close_count = False, 0

    @property
    def identity(self):
        return dict(IDENTITY)

    @property
    def token(self):
        return token(self.version)

    def verify(self, expected=None):
        if self._closed or self.fixture.failure == "exit":
            raise darwin.DarwinBindingError("retained reference closed or exited")
        if self.version != self.fixture.version:
            raise darwin.DarwinBindingError("task token rotated without explicit refresh")
        if expected is not None and any(expected.get(k) != IDENTITY[k] for k in ("pid", "uid", "birth_id")):
            raise darwin.DarwinBindingError("retained incarnation mismatch")
        return self.token

    def close(self):
        if not self._closed:
            self.close_count += 1
            self._closed = True
            self.fixture.events.append((self.kind + "-closed",))
            if self.fixture.failure == self.kind + "-close":
                raise darwin.DarwinBindingError("native right release failed")


class ChildDouble(PeerDouble, darwin.OwnedChildHandle):
    def __init__(self, fixture, child, guard):
        super().__init__(fixture, "child")
        self.original, self.guard = child, guard
        self._child, self._reap_guard = child, guard
        self._resume_consumed = False

    def refresh_after_exec(self):
        with self.guard:
            assert self.original is self.fixture.child
            assert self.guard is self.fixture.guard
            assert self.guard._is_owned()
            self.fixture.events.append(("refresh", self.original, self.guard))
            if self.fixture.failure == "refresh" or self.original.returncode is not None:
                raise darwin.DarwinBindingError("original child refresh refused")
            self.version = self.fixture.version
            if self.fixture.failure == "refresh-mismatch":
                self.version += 1
            return self.token


class Channel:
    def __init__(self, fixture, pid=73):
        self.fixture, self.pid = fixture, pid
        self.closed = False
        self.sent = []
        frame = {"version": 1, "command": "register_pre_exec", "run_id": "run",
                 "role": "host", "pid": pid, "ppid": 59, "argv_digest": "argv"}
        self.data = custody._canonical(frame) + b"\n"

    def settimeout(self, timeout):
        assert timeout > 0

    def recv(self, size):
        value, self.data = self.data[:size], self.data[size:]
        return value

    def sendall(self, value):
        self.fixture.events.append(("ack",))
        self.sent.append(value)
        self.fixture.version = 2
        self.fixture.stopped = True

    def close(self):
        self.closed = True


@pytest.fixture
def joined(monkeypatch, tmp_path):
    f = SimpleNamespace(version=1, stopped=False, events=[], failure=None,
                        child=SimpleNamespace(pid=73, returncode=None), guard=threading.RLock(),
                        captures=[], peer=None, target=None, signals=[])
    channel = f.channel = Channel(f)
    pending = f.pending = [channel]

    def accept():
        if not pending:
            raise TimeoutError("fixture has no further connection")
        return pending.pop(0), None

    def retain_peer(connection, *, expected=None):
        f.captures.append(("peer", connection))
        if f.failure == "peer-capture":
            raise darwin.TaskNameUnavailable("peer acquisition refused", substage="task_name_for_pid",
                                             kern_return=5, port_acquired=False)
        f.peer = PeerDouble(f)
        return f.peer

    def retain_child(child, *, reap_guard, expected=None):
        f.captures.append(("child", child, reap_guard))
        assert child is f.child and reap_guard is f.guard
        if f.failure == "child-capture":
            raise darwin.NativeTokenCaptureError("child acquisition refused", substage="task_info",
                                                kern_return=5, port_acquired=True)
        with reap_guard:
            f.target = ChildDouble(f, child, reap_guard)
            return f.target

    def resume_once(authority):
        assert authority is f.target and f.stopped
        assert f.broker.registration["suspended_release"] == "intent"
        assert ("persist", "suspended_release_intent") in f.events
        if authority._resume_consumed:
            raise darwin.DarwinBindingError("release already consumed")
        authority._resume_consumed = True
        f.events.append(("resume",))
        if f.failure == "resume":
            raise darwin.DarwinBindingError("native resume failed")
        f.stopped = False

    def signal(words, signum, *, authority=None):
        if authority is not f.target:
            raise darwin.DarwinBindingError("wrong retained target")
        if list(words) != authority.verify()["words"]:
            raise darwin.DarwinBindingError("token differs from retained target")
        f.signals.append(signum)

    def details(words):
        value = token(words[7], words[5])
        return {k: value[k] for k in ("pid", "uid", "pidversion", "sha256")}

    def forbidden(*args, **kwargs):
        pytest.fail("a PID/token observation cannot replace retained custody")

    provider = SimpleNamespace(DarwinBindingError=darwin.DarwinBindingError,
        retain_peer=retain_peer, retain_child=retain_child, resume_once=resume_once,
        signal=signal, token=forbidden, details=details,
        peer_token=lambda channel: token(f.version, channel.pid))
    monkeypatch.setattr(binding, "_platform", lambda: "darwin")
    monkeypatch.setattr(binding, "LINUX", False)
    monkeypatch.setattr(binding, "_native_backend", lambda: provider)
    monkeypatch.setattr(custody, "_peer_token", provider.peer_token)
    monkeypatch.setattr(custody, "audit_token_details", details)
    monkeypatch.setattr(custody, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(custody, "default_process_identity", lambda pid: dict(IDENTITY))
    monkeypatch.setattr(platform, "current_user", lambda: 501)
    broker = f.broker = object.__new__(custody.RoleBoundCustodyBroker)
    root = tmp_path / "socket"
    root.mkdir()

    def persist(event):
        f.events.append(("persist", event))
        if f.failure == event:
            raise OSError("durable checkpoint refused")

    broker.__dict__.update(
        listener=SimpleNamespace(accept=accept, settimeout=lambda timeout: None,
                                 close=lambda: f.events.append(("listener-closed",))),
        timeout=.1, error=None, state="accepting", sequence=0, run_id="run", role="host",
        launch_parent=SimpleNamespace(verify=lambda: dict(PARENT)),
        identity_provider=lambda pid: dict(IDENTITY), registration=None, ack=None,
        cleanup_actor=SimpleNamespace(close=lambda: f.events.append(("actor-closed",))),
        custody_generation=1, role_authority=SimpleNamespace(
            bind_pending=lambda **kw: f.events.append(("pending-bound",)),
            bind_target=lambda **kw: f.events.append(("target-bound",))),
        chain_head="chain", authority_journal=None, _persist=persist,
        _ready=threading.Event(), socket_path=root / "s", socket_root=root,
        _release_authority_scope=lambda: f.events.append(("scope-released",)),
        _retain_post_exec_connection=False, _post_exec_connection=None,
        _post_exec_authority_validated=False, _native_peer=None, _close_native_peer=None,
        _original_child=None, _original_child_reap_guard=None,
        _original_child_lock=threading.Lock(), _original_child_ready=threading.Event(),
    )
    broker.bind_original_child(f.child, reap_guard=f.guard)
    yield f
    broker.close()


def test_original_child_is_retained_before_ack_and_release_intent_precedes_resume(joined):
    f = joined
    f.broker._serve()
    assert f.broker.error is None and f.broker.state == "sealed"
    assert f.captures == [("peer", f.channel), ("child", f.child, f.guard)]
    assert f.peer.close_count == 1 and not f.target._closed
    assert f.channel.closed and len(f.channel.sent) == 1
    ordered = [("peer-closed",), ("ack",), ("refresh", f.child, f.guard), ("target-bound",),
               ("persist", "suspended_release_intent"), ("resume",),
               ("persist", "suspended_release_completed"), ("persist", "admission_sealed")]
    assert [f.events.index(value) for value in ordered] == sorted(f.events.index(value) for value in ordered)
    assert f.broker.registration["suspended_release"] == "completed"
    f.version = 3  # Explicit final-ready exec refresh of the same owned child.
    f.broker.bind_ready_token(expected_pid=73, expected_identity=IDENTITY)
    assert f.broker.registration["audit_token_pidversion"] == 3
    assert f.broker.state == "ready-bound"
    f.broker._signal_registered(token(3)["words"], platform.TERM)
    assert f.signals == [platform.TERM]
    assert len(f.captures) == 2  # No token/PID recapture.
    f.broker.close()
    f.broker.close()
    assert f.target.close_count == 1


def test_missing_original_child_never_acknowledges_or_resumes(joined):
    f = joined
    f.broker._original_child_ready.clear()
    f.broker._serve()
    assert isinstance(f.broker.error, custody.CustodyError)
    assert "original child" in str(f.broker.error)
    assert not f.captures and not f.channel.sent and not f.signals
    assert f.channel.closed and f.broker._ready.is_set()


def test_stray_peer_cannot_replace_the_original_child(joined):
    f = joined
    stray = Channel(f, pid=74)
    f.pending.insert(0, stray)
    f.broker._serve()
    assert f.broker.error is None and f.broker.state == "sealed"
    assert stray.closed and not stray.sent
    assert f.captures == [("peer", f.channel), ("child", f.child, f.guard)]


@pytest.mark.parametrize("failure", ["peer-capture", "child-capture", "peer-close", "refresh", "refresh-mismatch"])
def test_native_capture_refresh_or_release_failure_is_fatal_and_closes(joined, failure):
    f = joined
    f.failure = failure
    f.broker._serve()
    assert isinstance(f.broker.error, custody.CustodyError)
    assert f.broker.state != "sealed" and not f.broker._post_exec_authority_validated
    assert ("resume",) not in f.events and not f.signals
    assert f.channel.closed and ("scope-released",) in f.events and ("listener-closed",) in f.events
    if f.peer is not None:
        assert f.peer.close_count == 1
    if f.target is not None:
        assert f.target.close_count == 1


@pytest.mark.parametrize("failure", ["suspended_release_intent", "resume", "suspended_release_completed", "admission_sealed"])
def test_release_failure_never_retries_and_keeps_validated_target_for_cleanup(joined, failure):
    f = joined
    f.failure = failure
    f.broker._serve()
    assert f.broker.error is not None and f.broker._post_exec_authority_validated
    assert not f.target._closed and f.channel.closed
    assert f.events.count(("resume",)) == (0 if failure == "suspended_release_intent" else 1)
    with pytest.raises(custody.CustodyError, match="consumed"):
        f.broker._resume_registered_once()
    f.broker._signal_registered(token(2)["words"], platform.KILL)
    assert f.signals == [platform.KILL]


@pytest.mark.parametrize("refusal", ["closed", "exit", "words", "no-target", "peer-as-target", "signal-zero"])
def test_registered_darwin_signal_requires_live_original_target(joined, refusal):
    f = joined
    f.broker._serve()
    assert f.broker.error is None
    words, signum = token(2)["words"], platform.TERM
    if refusal == "closed":
        f.broker.close()
    elif refusal == "exit":
        f.failure = "exit"
    elif refusal == "words":
        words = token(1)["words"]
    elif refusal == "no-target":
        f.broker._native_peer = None
    elif refusal == "peer-as-target":
        f.broker._native_peer = PeerDouble(f)
    else:
        signum = 0
    with pytest.raises(custody.CustodyError):
        f.broker._signal_registered(words, signum)
    assert not f.signals and len(f.captures) == 2


@pytest.mark.parametrize("origin", ["peer", "child"])
def test_darwin_actor_retains_original_reference_and_closes(joined, origin):
    f = joined
    if origin == "peer":
        actor = custody.AuthenticatedCleanupActor.private_peer(f.channel)
        native = f.peer
    else:
        actor = custody.AuthenticatedCleanupActor.retained_child(f.child, reap_guard=f.guard)
        native = f.target
    assert actor.verify()["birth_id"] == IDENTITY["birth_id"]
    actor.close()
    actor.close()
    assert native.close_count == 1
    with pytest.raises(custody.CustodyError, match="stage=verify.token"):
        actor.verify()


def test_peer_rotation_is_not_an_actor_refresh(joined):
    f = joined
    actor = custody.AuthenticatedCleanupActor.private_peer(f.channel)
    try:
        f.version = 2
        with pytest.raises(custody.CustodyError, match="stage=verify.token"):
            actor.verify()
        assert not any(event[0] == "refresh" for event in f.events)
        assert f.target is None
    finally:
        actor.close()


def test_darwin_journal_without_native_reference_cannot_signal(joined, tmp_path, monkeypatch):
    f = joined
    monkeypatch.setattr(platform, "current_user", os.getuid)
    instance = custody.NativeProcessCustody(tmp_path, IDENTITY)
    record = {"version": custody.NATIVE_CAPABILITY_VERSION, "role": "runtime_owner",
              "target": {k: IDENTITY[k] for k in ("pid", "uid", "birth_id")},
              "controller": dict(IDENTITY), "state": "owned", "audit_token_words": token()["words"]}
    custody._atomic_owner_json(instance.path, record)
    before = instance.path.read_bytes()
    with pytest.raises(custody.CustodyError, match="retained original"):
        instance.signal(platform.TERM)
    assert instance.path.read_bytes() == before and not f.signals


def test_darwin_journal_token_mismatch_does_not_change_controller_or_signal(joined, tmp_path, monkeypatch):
    f = joined
    f.broker._serve()
    assert f.broker.error is None
    monkeypatch.setattr(platform, "current_user", os.getuid)
    instance = custody.NativeProcessCustody(tmp_path, IDENTITY, authority=f.target)
    record = {"version": custody.NATIVE_CAPABILITY_VERSION, "role": "runtime_owner",
              "target": {k: IDENTITY[k] for k in ("pid", "uid", "birth_id")},
              "controller": dict(IDENTITY), "state": "released", "audit_token_words": token(1)["words"]}
    custody._atomic_owner_json(instance.path, record)
    before = instance.path.read_bytes()
    with pytest.raises(custody.CustodyError, match="token differs"):
        instance.signal(platform.TERM)
    assert instance.path.read_bytes() == before and not f.signals


def test_original_child_handoff_cannot_be_replaced(joined):
    f = joined
    with pytest.raises(custody.CustodyError, match="already closed"):
        f.broker.bind_original_child(SimpleNamespace(pid=74), reap_guard=f.guard)
    assert f.broker._original_child is f.child
    assert not f.channel.sent and not f.captures


def test_cancelled_capture_keeps_primary_and_peer_cleanup_failure(joined, monkeypatch):
    f = joined
    primary = KeyboardInterrupt("capture cancelled")
    def cancelled(*args, **kwargs):
        raise primary
    f.failure = "peer-close"
    monkeypatch.setattr(binding, "retain_child", cancelled)
    f.broker._serve()
    assert f.broker.error is primary
    assert len(primary.native_release_errors) == 1
    assert isinstance(primary.native_release_errors[0], darwin.DarwinBindingError)
    assert f.peer.close_count == 1 and not f.channel.sent and not f.signals
    assert f.broker._native_peer is None


@pytest.mark.parametrize("kind", ["denied-before-acquisition", "failed-after-acquisition", "binding"])
def test_joined_capture_keeps_native_refusal_without_observation_fallback(joined, monkeypatch, kind):
    f = joined
    if kind == "denied-before-acquisition":
        failure = darwin.TaskNameUnavailable("task-name denied", substage="task_name_for_pid",
                                             kern_return=5, port_acquired=False)
    elif kind == "failed-after-acquisition":
        failure = darwin.NativeTokenCaptureError("token refused", substage="task_info",
                                                 kern_return=5, port_acquired=True)
    else:
        failure = darwin.DarwinBindingError("original child refused")

    def refuse(*args, **kwargs):
        raise failure

    monkeypatch.setattr(binding._native_backend(), "retain_child", refuse)
    f.broker._serve()
    assert isinstance(f.broker.error, custody.CustodyError)
    assert f.broker.error.__cause__ is failure
    assert f.peer.close_count == 1 and f.target is None
    assert not f.channel.sent and not f.signals and f.channel.closed
    assert f.broker._native_peer is None and not f.broker._post_exec_authority_validated


def test_stray_channel_close_failure_stops_retry_and_preserves_errors(joined):
    f = joined
    stray = Channel(f, pid=74)
    cleanup = OSError("channel release unresolved")
    closes = []
    def close():
        closes.append(True)
        raise cleanup
    stray.close = close
    f.pending.insert(0, stray)
    f.broker._serve()
    assert isinstance(f.broker.error, custody.CustodyError)
    assert f.broker.error.connection_close_error is cleanup
    assert closes == [True] and f.pending == [f.channel]
    assert not f.captures and not f.channel.sent and not f.signals


def test_observed_original_child_exit_refuses_signal_without_recapture(joined):
    f = joined
    f.broker._serve()
    assert f.broker.error is None
    f.child.returncode = 0
    with pytest.raises(custody.CustodyError, match="original-child"):
        f.broker._signal_registered(token(2)["words"], platform.TERM)
    assert len(f.captures) == 2 and not f.signals


def test_runtime_owner_wait_uses_the_retained_guard():
    from astrid_runtime.runtime_boundary import _poll_runtime_child
    child = SimpleNamespace(returncode=None)
    retained = RetainedProcess(child)
    child._runtime_retained_process = retained
    entered, finished = threading.Event(), threading.Event()
    failures = []

    def poll():
        assert retained.guard._is_owned()
        return None

    child.poll = poll

    def waiter():
        entered.set()
        try:
            assert _poll_runtime_child(child) is None
        except BaseException as error:
            failures.append(error)
        finally:
            finished.set()

    with retained.guard:
        thread = threading.Thread(target=waiter)
        thread.start()
        assert entered.wait(1)
        assert not finished.wait(.03)
    thread.join(timeout=1)
    assert not thread.is_alive() and finished.is_set() and not failures


@pytest.mark.parametrize("failure_at", [None, "actor", "broker"])
@pytest.mark.parametrize("primary_failure", [False, True])
def test_runtime_owner_closes_both_references_after_owned_exit_and_preserves_failure(
        monkeypatch, failure_at, primary_failure):
    from astrid_runtime import runtime_boundary as boundary
    monkeypatch.setattr(boundary, "sys", SimpleNamespace(platform="darwin", exc_info=sys.exc_info))
    closed = []

    def close(name):
        closed.append(name)
        if name == failure_at:
            raise custody.CustodyError(name + " native release failed")

    child = SimpleNamespace(_runtime_boundary_sole_reaper=True,
        _runtime_retained_process=SimpleNamespace(exit_code=0, poll=lambda: 0, close=lambda: close("actor")),
        _runtime_custody_broker=SimpleNamespace(close=lambda: close("broker")))

    def terminate():
        if failure_at is None:
            boundary.LocalRuntimeBoundary._terminate(child)
        else:
            expected = ValueError if primary_failure else boundary.BootstrapError
            with pytest.raises(expected) as caught:
                boundary.LocalRuntimeBoundary._terminate(child)
            assert isinstance(child._runtime_cleanup_error, boundary.BootstrapError)
            if primary_failure:
                assert caught.value is original
                assert caught.value.__cause__ is child._runtime_cleanup_error
            else:
                assert caught.value is child._runtime_cleanup_error

    if primary_failure:
        try:
            raise ValueError("original startup failure")
        except ValueError as original:
            terminate()
    else:
        terminate()
    assert closed == ["actor", "broker"]


@pytest.fixture
def owned_backend(monkeypatch):
    """Real Python ownership/capture code; only OS leaf observations are simulated.

    This is a Popen instance allocated without launching or initializing a child.
    Its destructor and wait entry point cannot invoke a native process operation.
    Actual Popen creation is covered only by the separately marked native test.
    """
    child = object.__new__(subprocess.Popen)
    child._child_created = False
    child.pid, child.returncode = 73, None
    child._waitpid_lock = threading.Lock()
    retained = RetainedProcess(child)
    f = SimpleNamespace(child=child, retained=retained, wait_guard=child._waitpid_lock,
        row={"pid": 73, "uid": 501, "parent_pid": os.getpid(), "status": 4,
             "start_sec": 1700000000, "start_usec": 123},
        version=1, child_signal=darwin._signals.SIG_DFL, captures=[], releases=[],
        signals=[], handles=[], drift_after_acquire=False)

    def forbidden_wait(*args, **kwargs):
        pytest.fail("uninitialized Popen must never perform a native wait")

    child._internal_poll = child.poll = child.wait = forbidden_wait

    def acquire(_task, pid, output):
        assert pid == child.pid
        assert retained.guard._is_owned() and f.wait_guard.locked()
        port = 77 + len(f.captures)
        f.captures.append((pid, port))
        output._obj.value = port
        if f.drift_after_acquire:
            f.row["start_usec"] += 1
        return 0

    def info(_port, flavor, output, count):
        assert flavor == darwin.TASK_AUDIT_TOKEN
        count._obj.value = darwin.TASK_AUDIT_TOKEN_COUNT
        ctypes.cast(output, ctypes.POINTER(darwin._AuditToken)).contents.value[:] = token(f.version)["words"]
        return 0

    def pid_for_task(_port, output):
        output._obj.value = child.pid
        return 0

    def deallocate(task, port):
        f.releases.append((task, port))
        return 0

    library = SimpleNamespace(task_name_for_pid=acquire, task_info=info,
                              pid_for_task=pid_for_task, mach_port_deallocate=deallocate)
    monkeypatch.setattr(darwin, "sys", SimpleNamespace(platform="darwin", byteorder=sys.byteorder))
    monkeypatch.setattr(platform, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(darwin._signals, "SIGCHLD", getattr(darwin._signals, "SIGCHLD", 17), raising=False)
    monkeypatch.setattr(darwin._signals, "getsignal", lambda signum: f.child_signal)
    monkeypatch.setattr(darwin, "_mach_library", lambda: (library, 1))
    monkeypatch.setattr(darwin, "read_process_info", lambda pid, **kwargs: dict(f.row))
    monkeypatch.setattr(darwin, "details", lambda words: {
        key: value for key, value in token(words[7], words[5]).items() if key != "words"})
    monkeypatch.setattr(darwin, "_send_signal", lambda words, signum: f.signals.append((list(words), signum)))
    monkeypatch.setattr(binding, "_platform", lambda: "darwin")
    monkeypatch.setattr(binding, "_native_backend", lambda: darwin)
    f.expected = darwin._public_identity(f.row)

    def capture():
        authority = binding.retain_child(child, reap_guard=retained.guard, expected=f.expected)
        f.handles.append(authority)
        return authority

    f.capture = capture
    yield f
    for authority in f.handles:
        authority.close()


def test_owned_backend_keeps_original_popen_guard_and_explicit_refresh(owned_backend):
    f = owned_backend
    authority = f.capture()
    assert type(authority) is darwin.OwnedChildHandle
    assert isinstance(f.child, subprocess.Popen)
    assert authority._child is f.child and authority._reap_guard is f.retained.guard
    assert authority._wait_guard is f.wait_guard
    old = authority._native
    f.version = 2
    with pytest.raises(darwin.DarwinBindingError, match="rotated"):
        authority.verify()
    assert len(f.captures) == 1 and not f.releases
    assert authority.refresh_after_exec() == token(2)
    assert authority._child is f.child and authority._reap_guard is f.retained.guard
    assert old.port == 0 and f.releases == [(1, 77)]
    assert f.captures == [(73, 77), (73, 78)]
    binding.resume_once(authority)
    with pytest.raises(darwin.DarwinBindingError, match="consumed"):
        binding.resume_once(authority)
    assert f.signals == [(token(2)["words"], darwin.DARWIN_SIGCONT)]
    authority.close()
    authority.close()
    assert authority._closed and authority._native.port == 0
    assert f.releases == [(1, 77), (1, 78)]


@pytest.mark.parametrize("edge", ["not-popen", "no-wait-guard", "auto-reap", "exited", "nonchild"])
def test_owned_backend_refuses_invalid_original_before_native_capture(owned_backend, edge):
    f = owned_backend
    child = f.child
    if edge == "not-popen":
        child = SimpleNamespace(pid=73, returncode=None, _waitpid_lock=f.wait_guard)
    elif edge == "no-wait-guard":
        del child._waitpid_lock
    elif edge == "auto-reap":
        f.child_signal = darwin._signals.SIG_IGN
    elif edge == "exited":
        child.returncode = 0
    else:
        f.row["parent_pid"] += 1
    with pytest.raises(binding.ProcessBindingError) as caught:
        binding.retain_child(child, reap_guard=f.retained.guard, expected=f.expected)
    assert isinstance(caught.value, darwin.DarwinBindingError)
    assert not f.captures and not f.releases and not f.signals


@pytest.mark.parametrize("action", ["refresh", "resume"])
@pytest.mark.parametrize("edge", ["exited", "wait-guard-replaced", "auto-reap", "birth-changed", "nonchild"])
def test_owned_backend_rechecks_reaper_and_birth_before_refresh_or_resume(owned_backend, action, edge):
    f = owned_backend
    authority = f.capture()
    if edge == "exited":
        f.child.returncode = 0
    elif edge == "wait-guard-replaced":
        f.child._waitpid_lock = threading.Lock()
    elif edge == "auto-reap":
        f.child_signal = darwin._signals.SIG_IGN
    elif edge == "birth-changed":
        f.row["start_usec"] += 1
    else:
        f.row["parent_pid"] += 1
    operation = authority.refresh_after_exec if action == "refresh" else lambda: binding.resume_once(authority)
    with pytest.raises(darwin.DarwinBindingError):
        operation()
    assert f.captures == [(73, 77)] and not f.signals and not f.releases
    assert not authority._resume_consumed
    assert authority._child is f.child and authority._reap_guard is f.retained.guard
    authority.close()
    assert f.releases == [(1, 77)]


def test_owned_backend_capture_race_releases_acquired_reference(owned_backend):
    f = owned_backend
    f.drift_after_acquire = True
    with pytest.raises(darwin.DarwinBindingError, match="changed while capturing"):
        f.capture()
    assert f.captures == [(73, 77)] and f.releases == [(1, 77)]
    assert not f.handles and not f.signals


def test_retained_wait_unknown_status_cannot_become_success_or_close(owned_backend):
    f = owned_backend
    closed = []
    f.retained.actor = SimpleNamespace(close=lambda: closed.append(True))

    def unknown(*, _deadstate):
        assert f.retained.guard._is_owned()
        return _deadstate

    f.child._internal_poll = unknown
    with pytest.raises(RelayError, match="wait ownership is unknown"):
        f.retained.poll()
    with pytest.raises(RelayError, match="wait ownership is unknown"):
        f.retained.wait(0)
    with pytest.raises(RelayError, match="exit remains unresolved"):
        f.retained.close()
    assert f.retained.wait_ownership_lost and f.retained.exit_code is None
    assert f.child.returncode is None and not closed


def test_retained_close_requires_its_own_positive_wait_result(owned_backend):
    f = owned_backend
    closed = []
    f.retained.actor = SimpleNamespace(close=lambda: closed.append(True))
    with pytest.raises(RelayError, match="exit remains unresolved"):
        f.retained.close()

    def exited(*, _deadstate):
        assert f.retained.guard._is_owned()
        f.child.returncode = 23
        return 23

    f.child._internal_poll = exited
    assert f.retained.wait(0) == 23 and f.retained.exit_code == f.child.returncode == 23
    f.retained.close()
    assert closed == [True]


@pytest.mark.darwin_native
def test_native_broker_retains_original_child_through_suspended_exec_ready_signal_and_close(tmp_path):
    assert sys.platform == "darwin", "requires a real macOS native venue"
    broker = custody.RoleBoundCustodyBroker(role="host", identity_provider=custody.default_process_identity,
        ledger_root=tmp_path / "admission", timeout=5, retain_post_exec_connection=True)
    child = retained = native = None
    try:
        target = [sys.executable, "-c", "import sys; print('ready',flush=True); sys.stdin.readline()"]
        environment = {**os.environ, **broker.child_environment(target, start_new_session=True)}
        child = subprocess.Popen(custody.custody_wrapper_argv(sys.executable), env=environment,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=False)
        retained = RetainedProcess(child)
        broker.bind_original_child(child, reap_guard=retained.guard)
        broker.wait_until_sealed()
        native = broker._native_peer
        assert isinstance(native, darwin.OwnedChildHandle)
        assert native._child is child and native._reap_guard is retained.guard
        assert broker.registration["suspended_release"] == "completed"
        assert select.select([child.stdout], [], [], 5)[0], "released target did not become ready"
        assert child.stdout.readline() == b"ready\n"
        retained.bind_actor()
        identity = retained.verify()
        broker.bind_ready_token(expected_pid=child.pid, expected_identity=identity)
        events = [json.loads(line)["event"] for line in broker.journal_path.read_text().splitlines()]
        assert events.index("suspended_release_intent") < events.index("suspended_release_completed")
        assert events.index("suspended_release_completed") < events.index("admission_sealed")
        with pytest.raises(custody.CustodyError, match="consumed"):
            broker._resume_registered_once()
        broker.signal(platform.TERM, expected_pid=child.pid)
        assert retained.wait(5) == -int(platform.TERM)
        retained.close()
        broker.close()
        assert native._closed and native._native.port == 0
        assert broker._post_exec_connection is None
    finally:
        try:
            if child is not None:
                # Only this original, unreaped fixture child can be cleaned up.
                # Avoid Popen.kill's implicit poll outside the retained waiter.
                if retained is None:
                    retained = RetainedProcess(child)
                with retained.guard:
                    if retained.poll() is None:
                        os.kill(child.pid, int(platform.KILL))
                retained.wait(5)
        finally:
            try:
                if retained is not None:
                    retained.close()
            finally:
                try:
                    broker.close()
                finally:
                    if child is not None:
                        for stream in (child.stdin, child.stdout, child.stderr):
                            stream.close()
