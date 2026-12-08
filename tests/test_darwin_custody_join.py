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
from tests.lanes import requires_posix_uid_metadata


IDENTITY = {"pid": 73, "uid": 501, "birth_id": "birth-73", "parent_pid": 59}
PARENT = {"pid": 59, "uid": 501, "birth_id": "birth-59"}


def token(version=1, pid=73):
    return {"pid": pid, "uid": IDENTITY["uid"], "pidversion": version,
            "sha256": f"sha256:portable-{pid}-{version}",
            "words": [0, IDENTITY["uid"], 0, 0, 0, pid, 0, version]}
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

    def verify_suspended(self):
        if self._resume_consumed or not self.fixture.stopped:
            raise darwin.DarwinBindingError("original child is not unreleased and suspended")
        return self.verify()

    def signal(self, signum, *, words=None, require_suspended=False):
        if require_suspended:
            assert self.verify_suspended()["words"] == list(words)
        return binding._native_backend().signal(words, signum, authority=self)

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
    def __init__(self, fixture, pid=73, role="host"):
        self.fixture, self.pid = fixture, pid
        self.closed = False
        self.sent = []
        frame = {"version": 1, "command": "register_pre_exec", "run_id": "run",
                 "role": role, "pid": pid, "ppid": 59, "argv_digest": "argv"}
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
    child = object.__new__(subprocess.Popen)
    child._child_created = False
    child.pid, child.returncode, child.args = 73, None, ["portable-not-spawned"]
    child._waitpid_lock = threading.Lock()
    def no_wait(*args, **kwargs):
        pytest.fail("portable fixture must not call a real process wait")
    child.poll = child.wait = child._internal_poll = no_wait
    f = SimpleNamespace(version=1, stopped=False, events=[], failure=None,
                        child=child, guard=threading.RLock(),
                        captures=[], peer=None, target=None, signals=[],
                        real_uid=platform.current_user())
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
        _original_child_lock=threading.RLock(), _original_child_ready=threading.Event(),
        _thread=SimpleNamespace(is_alive=lambda: False, join=lambda **kw: None),
        _custody_closed=False, _custody_close_error=None,
        _darwin_pre_release_token=None, _darwin_pre_release_invalidated=False, _darwin_resume_attempted=False,
    )
    broker.bind_original_child(f.child, reap_guard=f.guard)
    yield f
    unresolved = broker._custody_close_error
    if unresolved is None:
        broker.close()
    else:
        with pytest.raises(type(unresolved)) as caught:
            broker.close()
        assert caught.value is unresolved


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


@pytest.mark.parametrize("route", ["verify", "direct", "module"])
@pytest.mark.parametrize("edge", [None, "exited", "wait-guard-replaced", "auto-reap",
                                  "birth-changed", "nonchild", "wait-loss"])
def test_owned_signal_rechecks_current_reaper_and_lineage(owned_backend, route, edge):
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
    elif edge == "nonchild":
        f.row["parent_pid"] += 1
    elif edge == "wait-loss":
        def lost(*, _deadstate):
            assert f.retained.guard._is_owned()
            return _deadstate
        f.child._internal_poll = lost
        with pytest.raises(RelayError, match="wait ownership is unknown"):
            f.retained.poll()
        assert f.retained.wait_ownership_lost and f.child.returncode is None
        assert f.child._runtime_retained_wait_ownership_lost is True

    if route == "verify":
        operation = authority.verify
    elif route == "direct":
        operation = lambda: authority.signal(platform.TERM)
    else:
        operation = lambda: binding.signal(token()["words"], platform.TERM, authority=authority)
    if edge is None:
        if route == "verify":
            assert operation() == token()
            assert not f.signals
        else:
            operation()
            assert f.signals == [(token()["words"], platform.TERM)]
    else:
        with pytest.raises(darwin.DarwinBindingError):
            operation()
        assert not f.signals
    assert f.captures == [(73, 77)] and not f.releases


def test_owned_module_signal_rejects_mismatched_words_under_retained_guard(owned_backend):
    f = owned_backend
    authority = f.capture()
    with pytest.raises(darwin.DarwinBindingError, match="token differs"):
        binding.signal(token(2)["words"], platform.TERM, authority=authority)
    assert not f.signals and f.captures == [(73, 77)]


def test_owned_suspension_witness_is_not_a_release(owned_backend):
    f = owned_backend
    authority = f.capture()
    assert authority.verify_suspended() == token()
    assert not authority._resume_consumed and not f.signals
    f.row["status"] = 2
    with pytest.raises(darwin.DarwinBindingError, match="suspended"):
        authority.verify_suspended()
    assert not f.signals and not authority._resume_consumed


def test_owned_delivery_holds_all_three_locks(owned_backend, monkeypatch):
    f = owned_backend
    authority = f.capture()
    observed = []

    def deliver(words, signum):
        assert f.retained.guard._is_owned()
        assert f.wait_guard.locked() and authority._lock._is_owned()
        observed.append((words, signum))

    monkeypatch.setattr(darwin, "_send_signal", deliver)
    binding.signal(token()["words"], platform.TERM, authority=authority)
    authority.signal(platform.KILL)
    assert observed == [(token()["words"], platform.TERM), (token()["words"], platform.KILL)]


@pytest.fixture
def role_checked_failed_join(joined, monkeypatch, tmp_path, request):
    """Real role designation and real retained-wait code; only OS leaves doubled."""
    f = joined
    owner = request.node.callspec.params.get("owner", "session") if hasattr(request.node, "callspec") else "session"
    role = {"runtime": "runtime_owner", "relay": "relay", "session": "host", "host-only": "host"}[owner]
    f.broker.role = role
    f.channel = Channel(f, role=role)
    f.pending[:] = [f.channel]
    monkeypatch.setitem(IDENTITY, "uid", f.real_uid)
    monkeypatch.setitem(PARENT, "uid", f.real_uid)
    monkeypatch.setattr(platform, "current_user", lambda: f.real_uid)
    # Retain actual Python Darwin owned-child and peer handles. Only process
    # observation, Mach acquisition/read/release and signal delivery are fake.
    row = {"pid": f.child.pid, "uid": f.real_uid, "parent_pid": PARENT["pid"],
           "start_sec": 1700000000, "start_usec": 123, "status": 2}
    monkeypatch.setitem(IDENTITY, "birth_id", darwin._public_identity(row)["birth_id"])
    monkeypatch.setattr(darwin, "sys", SimpleNamespace(platform="darwin", byteorder=sys.byteorder))
    monkeypatch.setattr(darwin, "os", SimpleNamespace(getpid=lambda: PARENT["pid"]))
    monkeypatch.setattr(darwin._signals, "SIGCHLD", getattr(darwin._signals, "SIGCHLD", 17), raising=False)
    monkeypatch.setattr(darwin._signals, "getsignal", lambda signum: darwin._signals.SIG_DFL)
    monkeypatch.setattr(darwin, "_live", lambda pid: {**row, "status": 4 if f.stopped else 2})

    class TaskLeaf:
        def __init__(self, pid):
            assert pid == f.child.pid
            if f.failure == "refresh" and f.version == 2:
                raise darwin.DarwinBindingError("simulated native refresh refused")
            self.port = 77
        def read(self):
            assert self.port
            return token(f.version)
        def close(self):
            self.port = 0
        def _release_after_failure(self, primary):
            self.close()

    monkeypatch.setattr(darwin, "_MachTask", TaskLeaf)
    provider = binding._native_backend()
    def retain_peer(connection, *, expected=None):
        assert connection is f.channel
        return darwin.PeerHandle(TaskLeaf(f.child.pid), row, token(f.version), _factory=darwin._FACTORY)
    def retain_child(child, *, reap_guard, expected=None):
        assert child is f.child and reap_guard is f.guard
        f.target = darwin.retain_child(child, reap_guard=reap_guard, expected=expected)
        return f.target
    monkeypatch.setattr(provider, "retain_peer", retain_peer)
    monkeypatch.setattr(provider, "retain_child", retain_child)
    monkeypatch.setattr(provider, "resume_once", darwin.resume_once)
    monkeypatch.setattr(provider, "signal", darwin.signal)

    def send(words, signum):
        assert words == token(f.version)["words"]
        assert f.guard._is_owned() and f.child._waitpid_lock.locked()
        if signum == darwin.DARWIN_SIGCONT:
            assert f.broker.registration["suspended_release"] == "intent"
            f.events.append(("resume",))
            if f.failure == "resume":
                raise darwin.DarwinBindingError("simulated resume refused")
            f.stopped = False
        else:
            f.signals.append(signum)
    monkeypatch.setattr(darwin, "_send_signal", send)

    actor = custody.AuthenticatedCleanupActor(lambda: token(pid=PARENT["pid"]),
        lambda pid: dict(PARENT) if pid == PARENT["pid"] else None)
    authority = custody.RoleCustodyAuthority(tmp_path / "role-scope", role)
    authority.reserve_before_spawn(actor=actor, owner_epoch="epoch", admission_id="run")
    f.broker.cleanup_actor = f.broker.launch_parent = actor
    f.broker.role_authority = authority
    f.broker.owner_epoch = "epoch"
    f.broker.authority_scope_root = None
    f.broker._cleanup_deadline = None
    # The constructor matrix lets the actual launch owner create its sole
    # retained waiter. Do not construct a second waiter in that case.
    if getattr(request.node, "originalname", None) == "test_failed_admission_actual_launch_owners_preserve_primary_and_graph":
        return f
    # Keep the actual original child object. Simulate only its wait leaf, and
    # ensure every positive exit is recorded by the existing retained waiter.
    retained = RetainedProcess(f.child)
    retained.guard = f.guard
    f.retained = retained

    def poll(*, _deadstate):
        assert retained.guard._is_owned()
        if f.signals and f.signals[-1] == platform.KILL:
            f.child.returncode = -int(platform.KILL)
        return f.child.returncode

    f.child._internal_poll = poll
    return f


@requires_posix_uid_metadata
@pytest.mark.parametrize("owner", ["runtime", "session", "host-only", "relay"])
@pytest.mark.parametrize("fault", ["suspended_release_intent", "resume",
                                   "suspended_release_completed", "admission_sealed",
                                   "unvalidated", "cancel-before", "cancel-at-resume"])
def test_failed_admission_owner_uses_role_checked_cleanup_only_before_release(
        role_checked_failed_join, monkeypatch, tmp_path, owner, fault):
    from astrid_runtime import runtime_boundary as boundary
    from runtime_protocol import local_execution_supervisor as supervisor
    from runtime_protocol import local_worker_composition as composition
    from runtime_protocol.errors import ConflictError

    f = role_checked_failed_join
    broker = f.broker
    cancellation = KeyboardInterrupt("cancelled admission")
    f.failure = "refresh" if fault == "unvalidated" else fault
    if fault == "cancel-before":
        persist = broker._persist
        def cancelled(event):
            if event == "suspended_release_intent":
                raise cancellation
            persist(event)
        monkeypatch.setattr(broker, "_persist", cancelled)
    elif fault == "cancel-at-resume":
        def cancelled(native):
            assert broker.registration["suspended_release"] == "intent"
            f.events.append(("resume",))
            raise cancellation
        monkeypatch.setattr(binding, "resume_once", cancelled)
    broker._serve()
    assert broker.error is not None
    if fault.startswith("cancel-"):
        with pytest.raises(KeyboardInterrupt) as caught:
            broker.wait_until_sealed()
        assert caught.value is cancellation
    allowed = fault in {"suspended_release_intent", "cancel-before"}
    assert broker.failed_admission_never_released(f.child, reap_guard=f.guard) is allowed
    assert not broker.failed_admission_never_released(object(), reap_guard=f.guard)
    assert not broker.failed_admission_never_released(f.child, reap_guard=threading.RLock())

    # A real active designation is required by the public failed-admission
    # path. Never stand in for it with a fake successful cleanup ACK.
    original_signal = broker.role_authority.signal
    role_calls = []
    def checked(**kwargs):
        role_calls.append((kwargs["generation"], kwargs["expected_target"]["pid"]))
        return original_signal(**kwargs)
    monkeypatch.setattr(broker.role_authority, "signal", checked)

    def no_rpc(*args, **kwargs):
        pytest.fail("failed admission cannot invent a descendant cleanup ACK")

    # Simulate the Darwin branch without changing the interpreter's global
    # platform or running any process/socket operation.
    fake_sys = SimpleNamespace(platform="darwin", exc_info=sys.exc_info)
    monkeypatch.setattr(boundary, "sys", fake_sys)
    monkeypatch.setattr(composition, "sys", fake_sys)
    monkeypatch.setattr(platform, "sys", fake_sys)
    from unittest.mock import Mock
    from runtime_protocol.local_worker_composition import _PreparedWorker
    control, activation = Mock(), Mock()
    process = f.child
    process._runtime_boundary_sole_reaper = True
    process._runtime_retained_process = f.retained
    process._runtime_custody_broker = broker
    process._runtime_admission_failed = True
    if owner == "runtime":
        controller = boundary.LocalRuntimeBoundary()
        controller._process = process
        run = controller.stop
        unresolved = boundary.BootstrapError
        remains = lambda: controller._process is process
    elif owner == "session":
        session = supervisor.NativeHostSession.__new__(supervisor.NativeHostSession)
        session.retained, session.broker, session.timeout = f.retained, broker, 1
        session._darwin_admission_failed = True
        session.control, session.activation, session.observer_read_fd = control, activation, None
        run = session.reap_host
        unresolved = supervisor.RelayError
        remains = lambda: not getattr(session, "_darwin_cleanup_closed", False)
    else:
        preparer = composition.CrossProcessWorkerPreparer.__new__(composition.CrossProcessWorkerPreparer)
        preparer.cleanup_timeout_seconds = 1
        preparer._rpc = preparer._host_only_report = no_rpc
        handle = _PreparedWorker(process, "", control, {}, tmp_path / "config",
            retained=f.retained, broker=broker, host_only=owner == "host-only",
            relay=owner == "relay", activation=activation)
        handle._darwin_admission_failed = True
        preparer._active = handle
        run = lambda: preparer.abort(handle)
        unresolved = ConflictError
        remains = lambda: preparer._active is handle and not handle.closed
    if allowed:
        run()
        assert f.retained.exit_code == process.returncode == -int(platform.KILL)
        assert f.signals == [platform.KILL] and role_calls == [(1, process.pid)]
        assert not remains()
    else:
        # An ambiguous live root must also refuse before any invented ACK,
        # signal or wait. Test both this state and the later positive exit.
        with pytest.raises(unresolved, match="may have released user code"):
            run()
        assert remains() and not f.signals and not role_calls
        # Even an independently retained root exit cannot stand in for the
        # unknown graph of a potentially released child.
        def exited(*, _deadstate):
            assert f.retained.guard._is_owned()
            process.returncode = 23
            return 23
        process._internal_poll = exited
        assert f.retained.poll() == 23
        with pytest.raises(unresolved, match="may have released user code"):
            run()
        assert remains() and not f.signals and not role_calls
        control.close.assert_not_called()
        activation.close.assert_not_called()
    if fault != "unvalidated":
        with pytest.raises(custody.CustodyError, match="consumed|original-child"):
            broker._resume_registered_once()
    assert f.events.count(("resume",)) <= 1


@pytest.mark.parametrize("failure", ["early-mismatch", "refresh-cancel", "persist"])
def test_final_ready_primary_and_consumed_channel_close_remain_visible(joined, monkeypatch, failure):
    f = joined
    broker = f.broker
    broker._serve()
    assert broker.error is None
    cleanup = OSError("channel close outcome unknown")
    closes = []
    def close():
        closes.append(True)
        raise cleanup
    broker._post_exec_connection = SimpleNamespace(close=close)
    primary = KeyboardInterrupt("refresh cancelled") if failure == "refresh-cancel" else OSError("persist refused")
    identity = dict(IDENTITY)
    if failure == "early-mismatch":
        identity["birth_id"] = "foreign"
    elif failure == "refresh-cancel":
        def refresh():
            raise primary
        monkeypatch.setattr(f.target, "refresh_after_exec", refresh)
    else:
        def persist(event):
            raise primary
        monkeypatch.setattr(broker, "_persist", persist)
    expected_type = custody.CustodyError if failure == "early-mismatch" else type(primary)
    with pytest.raises(expected_type) as caught:
        broker.bind_ready_token(expected_pid=f.child.pid, expected_identity=identity)
    if failure != "early-mismatch":
        assert caught.value is primary
    assert caught.value.native_release_errors[-1] is cleanup
    assert broker.error is caught.value and broker._custody_close_error is cleanup
    for _ in range(2):
        with pytest.raises(OSError) as closed:
            broker.close()
        assert closed.value is cleanup
    assert closes == [True] and f.target.close_count == 1
    with pytest.raises(expected_type) as refused:
        broker.wait_until_sealed()
    assert refused.value is caught.value


def test_serve_native_release_failure_cannot_become_success_on_repeat_close(joined, monkeypatch):
    f = joined
    broker = f.broker
    release_error = OSError("native right release uncertain")
    original = binding.retain_child
    primary = KeyboardInterrupt("post-exec refresh cancelled")
    def retain(*args, **kwargs):
        handle = original(*args, **kwargs)
        def refresh():
            raise primary
        def close():
            handle.close_count += 1
            handle._closed = True
            raise release_error
        handle.refresh_after_exec = refresh
        handle.close = close
        return handle
    monkeypatch.setattr(binding, "retain_child", retain)
    broker._serve()
    assert broker.error is primary
    assert primary.native_release_errors[-1] is release_error
    assert broker._custody_close_error is release_error
    assert f.target.close_count == 1
    with pytest.raises(KeyboardInterrupt) as cancelled:
        broker.wait_until_sealed()
    assert cancelled.value is primary
    for _ in range(2):
        with pytest.raises(OSError) as caught:
            broker.close()
        assert caught.value is release_error
    assert f.target.close_count == 1
    assert ("actor-closed",) in f.events


def test_scope_release_retains_both_errors_without_retry(monkeypatch):
    broker = object.__new__(custody.RoleBoundCustodyBroker)
    broker._authority_scope_descriptor = 73
    broker._authority_scope_guard = threading.Lock()
    primary = KeyboardInterrupt("unlock cancelled")
    secondary = OSError("descriptor close uncertain")
    events = []
    def unlock(descriptor):
        events.append(("unlock", descriptor))
        raise primary
    def close(descriptor):
        events.append(("close", descriptor))
        raise secondary
    monkeypatch.setattr(binding, "_platform", lambda: "darwin")
    monkeypatch.setattr(platform, "unlock_file", unlock)
    monkeypatch.setattr(custody, "os", SimpleNamespace(close=close))
    for _ in range(2):
        with pytest.raises(KeyboardInterrupt) as caught:
            broker._release_authority_scope()
        assert caught.value is primary
    assert primary.native_release_errors == (secondary,)
    assert broker._authority_scope_descriptor is None
    assert events == [("unlock", 73), ("close", 73)]


def test_pre_spawn_abort_closes_independent_resources_after_primary_failure(monkeypatch):
    broker = object.__new__(custody.RoleBoundCustodyBroker)
    primary = OSError("listener close uncertain")
    secondary = OSError("scope release uncertain")
    events = []
    def fail(name, error):
        events.append(name)
        raise error
    broker.__dict__.update(
        registration=None, _original_child=None, _original_child_lock=threading.RLock(),
        timeout=.1, _thread=SimpleNamespace(is_alive=lambda: False, join=lambda **kw: None),
        listener=SimpleNamespace(close=lambda: fail("listener", primary)),
        socket_path=SimpleNamespace(unlink=lambda **kw: events.append("unlink")),
        socket_root=SimpleNamespace(rmdir=lambda: events.append("rmdir")),
        cleanup_actor=SimpleNamespace(close=lambda: events.append("actor")),
        _release_authority_scope=lambda: fail("scope", secondary))
    monkeypatch.setattr(binding, "_platform", lambda: "darwin")
    with pytest.raises(OSError) as caught:
        broker.abort_before_spawn()
    assert caught.value is primary
    assert primary.native_release_errors == (secondary,)
    assert events == ["listener", "unlink", "rmdir", "scope", "actor"]
    with pytest.raises(OSError) as closed:
        broker.close()
    assert closed.value is primary
    assert events == ["listener", "unlink", "rmdir", "scope", "actor"]


def test_final_ready_successful_write_cannot_hide_consumed_channel_failure(joined):
    f = joined
    broker = f.broker
    broker._serve()
    assert broker.error is None
    cleanup = OSError("uncertain final-ready channel release")
    closes = []
    def close():
        closes.append(True)
        raise cleanup
    broker._post_exec_connection = SimpleNamespace(close=close)
    with pytest.raises(OSError) as caught:
        broker.bind_ready_token(expected_pid=f.child.pid, expected_identity=IDENTITY)
    assert caught.value is cleanup
    assert broker.state == "ready-bound"
    for _ in range(2):
        with pytest.raises(OSError) as refused:
            broker.wait_until_sealed()
        assert refused.value is cleanup
    assert closes == [True]


def _failed_admission_owner_case(f, monkeypatch, tmp_path, owner):
    """Real owner stop/reap/abort methods with disposable transport doubles."""
    from unittest.mock import Mock
    from astrid_runtime import runtime_boundary as boundary
    from runtime_protocol import local_execution_supervisor as supervisor
    from runtime_protocol import local_worker_composition as composition
    from runtime_protocol.errors import ConflictError

    def no_rpc(*args, **kwargs):
        pytest.fail("no descendant ACK may be invented for failed admission")

    fake_sys = SimpleNamespace(platform="darwin", exc_info=sys.exc_info)
    monkeypatch.setattr(boundary, "sys", fake_sys)
    monkeypatch.setattr(composition, "sys", fake_sys)
    monkeypatch.setattr(platform, "sys", fake_sys)
    control, activation = Mock(), Mock()
    process, broker = f.child, f.broker
    process._runtime_boundary_sole_reaper = True
    process._runtime_retained_process = f.retained
    process._runtime_custody_broker = broker
    process._runtime_admission_failed = True
    if owner == "runtime":
        controller = boundary.LocalRuntimeBoundary()
        controller._process = process
        run, unresolved = controller.stop, boundary.BootstrapError
        remains = lambda: controller._process is process
    elif owner == "session":
        session = supervisor.NativeHostSession.__new__(supervisor.NativeHostSession)
        session.retained, session.broker, session.timeout = f.retained, broker, 1
        session._darwin_admission_failed = True
        session.control, session.activation, session.observer_read_fd = control, activation, None
        run, unresolved = session.reap_host, supervisor.RelayError
        remains = lambda: not getattr(session, "_darwin_cleanup_closed", False)
    else:
        preparer = composition.CrossProcessWorkerPreparer.__new__(composition.CrossProcessWorkerPreparer)
        preparer.cleanup_timeout_seconds = 1
        preparer._rpc = preparer._host_only_report = no_rpc
        handle = composition._PreparedWorker(process, "", control, {}, tmp_path / "config",
            retained=f.retained, broker=broker, host_only=owner == "host-only",
            relay=owner == "relay", activation=activation)
        handle._darwin_admission_failed = True
        preparer._active = handle
        run, unresolved = lambda: preparer.abort(handle), ConflictError
        remains = lambda: preparer._active is handle and not handle.closed
    return SimpleNamespace(run=run, unresolved=unresolved, remains=remains,
                           control=control, activation=activation)


@requires_posix_uid_metadata
@pytest.mark.parametrize("owner", ["runtime", "session", "host-only", "relay"])
@pytest.mark.parametrize("edge", ["suspension", "token", "stale-generation", "wrong-actor"])
def test_failed_admission_refusal_permanently_invalidates_no_ack_witness(
        role_checked_failed_join, monkeypatch, tmp_path, owner, edge):
    f = role_checked_failed_join
    broker = f.broker
    f.failure = "suspended_release_intent"
    broker._serve()
    assert broker.error is not None
    assert broker.role_authority.reference()["role"] == broker.role
    assert broker.role == {"runtime": "runtime_owner", "relay": "relay"}.get(owner, "host")
    assert broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    case = _failed_admission_owner_case(f, monkeypatch, tmp_path, owner)
    original_actor = broker.cleanup_actor
    original_live = darwin._live
    observed = []

    def exited(*, _deadstate):
        assert f.retained.guard._is_owned()
        f.child.returncode = 23
        return 23

    if edge == "suspension":
        f.stopped = False
        def contradiction(pid):
            row = original_live(pid)
            if row["status"] != 4:
                observed.append("not-suspended")
                # The next sole waiter may positively reap immediately.
                # In particular Runtime must not take its signal-error/poll
                # exit-race shortcut after this contradictory observation.
                f.child._internal_poll = exited
            return row
        monkeypatch.setattr(darwin, "_live", contradiction)
    elif edge == "token":
        f.version = 3
    elif edge == "stale-generation":
        broker.custody_generation += 1
    else:
        alien = {"pid": 60, "uid": f.real_uid, "birth_id": "unselected-owner"}
        broker.cleanup_actor = custody.AuthenticatedCleanupActor(
            lambda: token(pid=60), lambda pid: dict(alien) if pid == 60 else None)

    with pytest.raises((case.unresolved, custody.CustodyError)) as refused:
        case.run()
    if edge == "suspension":
        assert observed and "suspended" in str(refused.value)
    elif edge == "token":
        assert "rotated" in str(refused.value)
    else:
        assert "stale" in str(refused.value)
    assert case.remains() and not f.signals
    assert not broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    case.control.close.assert_not_called()
    case.activation.close.assert_not_called()
    # Restoring the current observations must not resurrect the historical
    # never-released claim. Nor does a true, sole-wait root exit prove the graph.
    f.stopped, f.version = True, 2
    broker.custody_generation = 1
    broker.cleanup_actor = original_actor
    monkeypatch.setattr(darwin, "_live", original_live)
    f.child._internal_poll = exited
    assert f.retained.poll() == 23
    for _ in range(2):
        with pytest.raises(case.unresolved, match="may have released user code"):
            case.run()
        assert case.remains() and not f.signals
    assert not broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    assert f.events.count(("resume",)) == 0
    case.control.close.assert_not_called()
    case.activation.close.assert_not_called()


@requires_posix_uid_metadata
@pytest.mark.parametrize("owner", ["runtime", "session", "host-only", "relay"])
def test_failed_admission_positive_original_wait_before_any_refusal(
        role_checked_failed_join, monkeypatch, tmp_path, owner):
    f = role_checked_failed_join
    f.failure = "suspended_release_intent"
    f.broker._serve()
    assert f.broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    case = _failed_admission_owner_case(f, monkeypatch, tmp_path, owner)
    def exited(*, _deadstate):
        assert f.retained.guard._is_owned()
        f.child.returncode = 23
        return 23
    f.child._internal_poll = exited
    case.run()
    assert f.retained.exit_code == f.child.returncode == 23
    assert not case.remains() and not f.signals
    assert f.events.count(("resume",)) == 0


@pytest.mark.parametrize("edge", [None, "not-stopped", "changed-during-check", "resume-consumed", "wrong-words"])
def test_suspended_only_delivery_checks_status_and_token_in_same_lock_interval(
        owned_backend, monkeypatch, edge):
    f = owned_backend
    authority = f.capture()
    sent = []
    def send(words, signum):
        assert f.retained.guard._is_owned()
        assert f.wait_guard.locked() and authority._lock._is_owned()
        sent.append((words, signum))
    monkeypatch.setattr(darwin, "_send_signal", send)
    words = token()["words"]
    if edge == "not-stopped":
        f.row["status"] = 2
    elif edge == "changed-during-check":
        verify = authority._verify_locked
        def drift(*args, **kwargs):
            result = verify(*args, **kwargs)
            f.row["status"] = 2
            return result
        monkeypatch.setattr(authority, "_verify_locked", drift)
    elif edge == "resume-consumed":
        authority._resume_consumed = True
    elif edge == "wrong-words":
        words = token(2)["words"]
    if edge is None:
        authority.signal(platform.KILL, words=words, require_suspended=True)
        assert sent == [(words, platform.KILL)]
    else:
        with pytest.raises(darwin.DarwinBindingError):
            authority.signal(platform.KILL, words=words, require_suspended=True)
        assert not sent
    assert f.captures == [(73, 77)]


def test_rejected_channel_close_failure_racing_pre_spawn_abort_cannot_be_erased(joined, monkeypatch):
    f = joined
    broker = f.broker
    # Deliberately model pre-spawn: the invalid frame never receives ACK,
    # and the broker is not allowed to publish an original child.
    broker._original_child = broker._original_child_reap_guard = None
    broker._original_child_ready.clear()
    f.channel.data = b"{}\n"
    cleanup = OSError("rejected channel close outcome uncertain")
    rejected = threading.Event()
    release = threading.Event()
    close_failed = threading.Event()
    abort_inside = threading.Event()
    allow_abort = threading.Event()
    latch_attempted = threading.Event()
    closes = []

    # Observe either the old unsynchronized assignment or the corrected
    # attempt to acquire the latch lock. Thus this test does not depend on
    # which Python thread wins a scheduling interval after close raises.
    class TrackedBroker(custody.RoleBoundCustodyBroker):
        def __setattr__(self, name, value):
            super().__setattr__(name, value)
            if name == "_custody_close_error" and value is cleanup:
                latch_attempted.set()

    class TrackedLock:
        def __init__(self):
            self.lock = threading.RLock()
        def __enter__(self):
            if threading.current_thread() is broker._thread and close_failed.is_set():
                latch_attempted.set()
            return self.lock.__enter__()
        def __exit__(self, *exc):
            return self.lock.__exit__(*exc)

    broker.__class__ = TrackedBroker
    broker._original_child_lock = TrackedLock()

    def close_channel():
        closes.append("channel")
        rejected.set()
        assert release.wait(5)
        close_failed.set()
        raise cleanup

    def close_listener():
        closes.append("listener")
        abort_inside.set()
        assert allow_abort.wait(5)

    monkeypatch.setattr(f.channel, "close", close_channel)
    monkeypatch.setattr(broker.listener, "close", close_listener)
    broker.timeout = 6
    broker._thread = threading.Thread(target=broker._serve, daemon=True)
    abort_errors = []
    def abort():
        try:
            broker.abort_before_spawn()
        except BaseException as error:
            abort_errors.append(error)

    broker._thread.start()
    abort_thread = threading.Thread(target=abort, daemon=True)
    try:
        assert rejected.wait(5)
        abort_thread.start()
        assert abort_inside.wait(5)
        # Rejected channel close has failed while pre-spawn abort is inside
        # its resource-release section. Its latch writer must synchronize.
        release.set()
        assert close_failed.wait(5)
        assert latch_attempted.wait(5)
        allow_abort.set()
        abort_thread.join(8)
        broker._thread.join(8)
        assert not abort_thread.is_alive() and not broker._thread.is_alive()
        assert abort_errors == [cleanup]
        assert broker._custody_close_error is cleanup
        assert broker.error.connection_close_error is cleanup
        assert not f.channel.sent and not f.captures
        for closer in (broker.close, broker.abort_before_spawn, broker.close):
            with pytest.raises(OSError) as caught:
                closer()
            assert caught.value is cleanup
        assert closes == ["channel", "listener"]
    finally:
        release.set()
        allow_abort.set()
        if abort_thread.ident is not None:
            abort_thread.join(8)
        broker._thread.join(8)


@pytest.mark.parametrize("failed_allocation", [2, 3, 4])
def test_host_only_partial_setup_releases_all_acquired_channels_on_cancel(
        monkeypatch, tmp_path, failed_allocation):
    from dataclasses import replace
    from test_local_worker import host_only_profile_case
    from runtime_protocol import local_worker_composition as composition
    from runtime_protocol import render_observer

    profile = replace(host_only_profile_case(), support_root=tmp_path)
    config = {**profile.host_launch, "runtime_endpoint": "http://127.0.0.1:1",
              "runtime_instance_id": "epoch", "credential_file": str(tmp_path / "credential"),
              "ready_file": str(tmp_path / "ready")}
    monkeypatch.setattr(composition, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(custody, "default_process_identity",
        lambda pid: {"pid": pid, "uid": platform.current_user(), "birth_id": "owner"})
    preparer = composition.CrossProcessWorkerPreparer(profile=profile, config=config, environment={})
    primary = KeyboardInterrupt("setup allocation cancelled")
    secondary = OSError("one acquired channel close uncertain")
    acquired, closed = [], []
    calls = []

    class Transport:
        def __init__(self, number):
            self.number = number
        def close(self):
            closed.append(self.number)
            if self.number == 0:
                raise secondary

    def pair():
        calls.append("pair")
        if len(calls) == failed_allocation:
            raise primary
        channels = Transport(len(acquired)), Transport(len(acquired) + 1)
        acquired.extend(channels)
        return channels

    def observer():
        calls.append("observer")
        assert failed_allocation == 4
        raise primary

    monkeypatch.setattr(composition, "socket", SimpleNamespace(socketpair=pair))
    monkeypatch.setattr(render_observer, "open_host_observer", observer)
    with pytest.raises(KeyboardInterrupt) as caught:
        preparer._prepare_host_only(profile, operation_id="op", channel_id="channel")
    assert caught.value is primary
    assert primary.native_release_errors == (secondary,)
    assert sorted(closed) == list(range(len(acquired))) and len(closed) == len(acquired)
    assert preparer._active is None


@requires_posix_uid_metadata
@pytest.mark.parametrize("owner", ["runtime", "session", "host-only", "relay"])
@pytest.mark.parametrize("fault", ["suspended_release_intent", "resume"])
def test_failed_admission_actual_launch_owners_preserve_primary_and_graph(
        role_checked_failed_join, monkeypatch, tmp_path, owner, fault):
    """Run the actual launch owner, not a preassembled success/ACK mock.

    The broker's admission/role/native Python paths are real; the transport,
    original Popen allocation, provider leaves and profile-verifier setup are
    synthetic. No subprocess, native signal, socket, or pipe is opened.
    """
    import builtins
    from dataclasses import replace
    from pathlib import Path
    from types import FunctionType
    from astrid_runtime import runtime_boundary as boundary
    from runtime_protocol import local_execution_supervisor as supervisor
    from runtime_protocol import local_worker_composition as composition
    from runtime_protocol import render_observer, verified_host_launch
    from runtime_protocol.local_worker import LocalWorkerProfile
    from test_local_worker import host_only_profile_case
    from test_local_execution_supervisor import _prepare_case

    f = role_checked_failed_join
    broker = f.broker
    f.failure = fault
    broker._original_child = broker._original_child_reap_guard = None
    broker._original_child_ready.clear()
    original_bind, original_wait = broker.bind_original_child, broker.wait_until_sealed
    retained_objects = []
    launch_calls, closed, transports = [], [], []

    class Transport:
        def __init__(self):
            self.number = len(transports)
            transports.append(self)
        def fileno(self):
            return 100 + self.number
        def settimeout(self, timeout):
            assert timeout > 0
        def close(self):
            closed.append(self.number)

    def bind_original(child, *, reap_guard):
        assert child is f.child
        f.guard = reap_guard
        original_bind(child, reap_guard=reap_guard)
        def poll(*, _deadstate):
            assert reap_guard._is_owned()
            if f.signals and f.signals[-1] == platform.KILL:
                child.returncode = -int(platform.KILL)
            return child.returncode
        child._internal_poll = poll

    def wait_for_admission():
        # Drive the actual broker admission while the original is already
        # retained by the real launch caller, then use its real wait boundary.
        assert broker._original_child is f.child
        broker._serve()
        original_wait()

    def launch(*args, **kwargs):
        launch_calls.append((args, kwargs))
        return f.child

    original_class = custody.RoleBoundCustodyBroker
    class SelectedBroker(original_class):
        def __new__(cls, **kwargs):
            assert kwargs["role"] == broker.role
            return broker
        def __init__(self, **kwargs):
            pass

    broker.__class__ = SelectedBroker
    monkeypatch.setattr(custody, "RoleBoundCustodyBroker", SelectedBroker)
    monkeypatch.setattr(boundary, "RoleBoundCustodyBroker", SelectedBroker)
    monkeypatch.setattr(broker, "bind_original_child", bind_original)
    monkeypatch.setattr(broker, "wait_until_sealed", wait_for_admission)
    monkeypatch.setattr(broker, "child_environment", lambda *a, **k: {})
    monkeypatch.setattr(custody, "custody_wrapper_argv", lambda executable: [executable])
    monkeypatch.setattr(boundary, "custody_wrapper_argv", lambda executable: [executable])
    monkeypatch.setattr(custody, "default_process_identity", lambda pid: dict(PARENT))
    monkeypatch.setattr(boundary, "default_process_identity", lambda pid: dict(PARENT))
    fake_sys = SimpleNamespace(platform="darwin", exc_info=sys.exc_info, executable=sys.executable)
    monkeypatch.setattr(boundary, "sys", fake_sys)
    monkeypatch.setattr(composition, "sys", fake_sys)
    monkeypatch.setattr(platform, "sys", fake_sys)
    monkeypatch.setattr(boundary, "subprocess", SimpleNamespace(
        Popen=launch, STDOUT=subprocess.STDOUT, DEVNULL=subprocess.DEVNULL,
        TimeoutExpired=subprocess.TimeoutExpired))
    monkeypatch.setattr(platform, "spawn_tree", launch)
    monkeypatch.setattr(platform, "handoff_custody_executable", lambda worker, host: host)
    fake_socket = SimpleNamespace(socketpair=lambda: (Transport(), Transport()))
    monkeypatch.setattr(composition, "socket", fake_socket)
    monkeypatch.setattr(supervisor, "socket", fake_socket)
    monkeypatch.setattr(render_observer, "open_host_observer", lambda: (801, 802))
    observer_closes = []
    monkeypatch.setattr(render_observer, "close_observer",
                        lambda fd: observer_closes.append(fd) if fd is not None else None)
    monkeypatch.setattr(verified_host_launch, "bytecode_environment", lambda *a, **k: {})
    monkeypatch.setattr(composition, "_installed_host_release", lambda *a: {})
    def forbidden(*args, **kwargs):
        pytest.fail("failed admission cannot invent a descendant cleanup ACK or prepare RPC")

    if owner == "runtime":
        controller = boundary.LocalRuntimeBoundary()
        with pytest.raises((OSError, boundary.RuntimeCustodyLaunchUncertain)) as caught:
            controller._spawn_runtime([sys.executable, "-m", "runtime_protocol"],
                                      support_root=tmp_path, stdout=None)
        assert controller._process is f.child
        retained = f.child._runtime_retained_process
        assert retained.guard is f.guard
        assert caught.value is broker.error or caught.value.__cause__ is broker.error
        if fault == "suspended_release_intent":
            controller.stop()
            assert controller._process is None
        else:
            with pytest.raises(boundary.BootstrapError, match="may have released user code"):
                controller.stop()
            assert controller._process is f.child
    elif owner == "session":
        # The actual constructor imports sys locally. Simulate only its own
        # import of sys; keep the interpreter/platform of the test runner real.
        original = supervisor.NativeHostSession.__init__
        imported = dict(vars(builtins))
        imported["__import__"] = lambda name, *a, **k: (
            fake_sys if name == "sys" else builtins.__import__(name, *a, **k))
        constructor = FunctionType(original.__code__,
            {**original.__globals__, "__builtins__": imported}, original.__name__,
            original.__defaults__, original.__closure__)
        constructor.__kwdefaults__ = original.__kwdefaults__
        monkeypatch.setattr(supervisor.NativeHostSession, "__init__", constructor)
        # Keep the actual selected_host_argv validator and projection. The
        # transport leaves are synthetic, but the complete owner/profile/
        # configuration binding must be valid before launch is even attempted.
        selected = _prepare_case()[0]["profile"]
        selected.update(worker_executable=sys.executable, host_executable=sys.executable,
                        support_root=str(tmp_path))
        preparation = supervisor.host_prepare_request(
            operation_id="op", channel_id="channel", owner_epoch="epoch",
            runtime_owner=supervisor.runtime_owner_record(PARENT, "epoch"),
            profile=selected, custody_scope=str(tmp_path / "custody"))
        config = {
            "host_python": sys.executable, "source_checkout": None,
            "pack_root": str(tmp_path / "packs"), "runtime_endpoint": "http://127.0.0.1:1",
            "credential_file": str(tmp_path / "credential"), "support_root": str(tmp_path),
            "runtime_instance_id": preparation["owner_epoch"], "ready_file": str(tmp_path / "ready"),
            "state_file": str(tmp_path / "state"), "boot_manifest_path": str(tmp_path / "boot.json"),
            "boot_manifest_hash": "sha256:" + "b" * 64, "capability_matrix": None,
            "readiness_profile_path": None, "readiness_profile_hash": None,
        }
        projected = []
        def capture_argv(argv, *, start_new_session):
            assert start_new_session is True
            projected.append(list(argv))
            return {}
        monkeypatch.setattr(broker, "child_environment", capture_argv)
        with pytest.raises((OSError, custody.CustodyError)) as caught:
            supervisor.NativeHostSession.create(preparation, config,
                timeout=1, launch_verifier=object(), retain=retained_objects.append)
        session = retained_objects[0]
        assert session.preparation == preparation and session.config == config
        assert preparation["runtime_owner"] == supervisor.runtime_owner_record(PARENT, "epoch")
        assert len(projected) == 1
        argv = projected[0]
        assert argv[:4] == [sys.executable, "-m", "astrid.core.execution.generic_host", "run"]
        for flag, value in {
            "--support-root": config["support_root"],
            "--runtime-instance-id": preparation["owner_epoch"],
            "--activation-operation-id": preparation["operation_id"],
            "--activation-channel-id": preparation["channel_id"],
            "--activation-fd": str(transports[3].fileno()),
            "--host-control-fd": str(transports[1].fileno()),
        }.items():
            assert argv[argv.index(flag) + 1] == value
        assert launch_calls[0][1]["pass_fds"] == (transports[1].fileno(), transports[3].fileno(), 802)
        retained = session.retained
        assert retained.child is f.child and retained.guard is f.guard
        assert caught.value is broker.error
        assert not hasattr(session, "bridge")
        if fault == "suspended_release_intent":
            assert session._darwin_cleanup_closed and session._darwin_cleanup_exit == -int(platform.KILL)
        else:
            assert not getattr(session, "_darwin_cleanup_closed", False)
            assert any("may have released user code" in str(error)
                       for error in caught.value.native_release_errors)
            assert session.control.number not in closed and session.activation.number not in closed
    else:
        if owner == "host-only":
            profile = replace(host_only_profile_case(), support_root=tmp_path)
            config = {**profile.host_launch, "runtime_endpoint": "http://127.0.0.1:1",
                      "runtime_instance_id": "epoch", "credential_file": str(tmp_path / "credential"),
                      "ready_file": str(tmp_path / "ready")}
            class Verifier:
                def __init__(self, **kwargs):
                    pass
                def verify(self, **kwargs):
                    return object()
                def claim(self, proof, **kwargs):
                    return kwargs["host_argv"], b"{}"
            monkeypatch.setattr(verified_host_launch, "TrustedLocalHostLaunchVerifier", Verifier)
        else:
            selected = _prepare_case()[0]["profile"]
            selected["support_root"] = str(tmp_path)
            path_fields = {"realm_root", "support_root", "worker_executable", "host_executable",
                           "engine_executable", "engine_listener_executable"}
            profile = LocalWorkerProfile(**{k: Path(v) if k in path_fields else v for k, v in selected.items()})
            config = {"runtime_instance_id": "epoch"}
            monkeypatch.setattr(composition, "_actual_executable", lambda pid: profile.worker_executable)
            monkeypatch.setattr(composition, "_file_digest", lambda path: profile.worker_artifact_digest)
        preparer = composition.CrossProcessWorkerPreparer(profile=profile, config=config, environment={},
                                                           cleanup_timeout_seconds=1)
        monkeypatch.setattr(preparer, "_rpc", forbidden)
        monkeypatch.setattr(preparer, "_host_only_report", forbidden)
        with pytest.raises((OSError, custody.CustodyError)) as caught:
            preparer.prepare(profile, operation_id="op", channel_id="channel")
        assert caught.value is broker.error
        if fault == "suspended_release_intent":
            assert preparer._active is None
            retained = None
        else:
            handle = preparer._active
            assert handle is not None and not handle.closed
            retained = handle.retained
            assert retained.child is f.child and retained.guard is f.guard
            assert any("may have released user code" in str(error)
                       for error in caught.value.native_release_errors)
            assert handle.control.number not in closed
    assert len(launch_calls) == 1
    assert len(closed) == len(set(closed))
    assert len(observer_closes) == len(set(observer_closes))
    if fault == "suspended_release_intent":
        assert f.child.returncode == -int(platform.KILL)
        assert f.signals == [platform.KILL] and f.events.count(("resume",)) == 0
    else:
        assert f.child.returncode is None
        assert not f.signals and f.events.count(("resume",)) == 1


@requires_posix_uid_metadata
@pytest.mark.parametrize("owner", ["runtime", "session", "relay"])
@pytest.mark.parametrize("fault", ["stale-generation", "wrong-actor", "wrong-pid",
                                   "wrong-signal", "identity-unavailable", "cancel-before-provider"])
def test_public_failed_admission_refusal_consumes_witness_before_owner_cleanup(
        role_checked_failed_join, monkeypatch, tmp_path, owner, fault):
    """The public role-checked API, not an owner's exception handler, latches refusal."""
    f = role_checked_failed_join
    broker = f.broker
    f.failure = "suspended_release_intent"
    broker._serve()
    assert broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    assert broker.role_authority.reference()["role"] == broker.role
    assert broker.role == {"runtime": "runtime_owner", "relay": "relay"}.get(owner, "host")
    actor, generation = broker.cleanup_actor, broker.custody_generation
    identity_provider = broker.identity_provider
    reference = broker.role_authority.reference
    cancellation = KeyboardInterrupt("role reference cancelled")
    expected_pid, signum = f.child.pid, platform.KILL
    if fault == "stale-generation":
        broker.custody_generation += 1
    elif fault == "wrong-actor":
        alien = {"pid": 60, "uid": f.real_uid, "birth_id": "unselected-owner"}
        broker.cleanup_actor = custody.AuthenticatedCleanupActor(
            lambda: token(pid=60), lambda pid: dict(alien) if pid == 60 else None)
    elif fault == "wrong-pid":
        expected_pid += 1
    elif fault == "wrong-signal":
        signum = 0
    elif fault == "identity-unavailable":
        broker.identity_provider = lambda pid: None
    else:
        def cancelled():
            raise cancellation
        monkeypatch.setattr(broker.role_authority, "reference", cancelled)
    with pytest.raises((custody.CustodyError, KeyboardInterrupt)) as caught:
        broker.signal_failed_admission(signum, expected_pid=expected_pid)
    if fault == "cancel-before-provider":
        assert caught.value is cancellation
    assert broker._darwin_pre_release_invalidated is True
    assert not broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    assert not f.signals and f.events.count(("resume",)) == 0
    # Restore the correct selection, but never restore the historical witness.
    broker.cleanup_actor, broker.custody_generation = actor, generation
    broker.identity_provider = identity_provider
    monkeypatch.setattr(broker.role_authority, "reference", reference)
    with pytest.raises(custody.CustodyError, match="witness is invalidated"):
        broker.signal_failed_admission(platform.KILL, expected_pid=f.child.pid)
    case = _failed_admission_owner_case(f, monkeypatch, tmp_path, owner)
    def exited(*, _deadstate):
        assert f.retained.guard._is_owned()
        f.child.returncode = 23
        return 23
    f.child._internal_poll = exited
    assert f.retained.poll() == 23
    with pytest.raises(case.unresolved, match="may have released user code"):
        case.run()
    assert case.remains() and not f.signals
    case.control.close.assert_not_called()
    case.activation.close.assert_not_called()


@requires_posix_uid_metadata
@pytest.mark.parametrize("owner", ["runtime", "session", "relay"])
def test_public_failed_admission_valid_role_still_delivers_and_waits(
        role_checked_failed_join, owner):
    f = role_checked_failed_join
    broker = f.broker
    f.failure = "suspended_release_intent"
    broker._serve()
    assert broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    broker.signal_failed_admission(platform.KILL, expected_pid=f.child.pid)
    assert f.signals == [platform.KILL] and f.events.count(("resume",)) == 0
    assert f.retained.wait(1) == f.child.returncode == -int(platform.KILL)
    assert broker.failed_admission_never_released(f.child, reap_guard=f.guard)


@pytest.mark.parametrize("fault", ["lock", "closed-scope", "deadline"])
def test_darwin_scope_admission_preserves_primary_and_both_release_failures(
        monkeypatch, tmp_path, fault):
    primary = KeyboardInterrupt("admission interrupted")
    unlock_error = OSError("scope unlock uncertain")
    close_error = OSError("scope descriptor release uncertain")
    calls = []

    def opened(root):
        assert root == tmp_path
        calls.append(("open", 73))
        return 73

    def lock(descriptor, *, exclusive, blocking):
        assert not exclusive and not blocking
        calls.append(("lock", descriptor))
        if fault == "lock":
            raise primary

    def unlock(descriptor):
        calls.append(("unlock", descriptor))
        raise unlock_error

    def close(descriptor):
        calls.append(("close", descriptor))
        raise close_error

    monkeypatch.setattr(binding, "_platform", lambda: "darwin")
    monkeypatch.setattr(custody, "_open_authority_scope_lock", opened)
    monkeypatch.setattr(platform, "lock_file", lock)
    monkeypatch.setattr(platform, "unlock_file", unlock)
    monkeypatch.setattr(custody, "os", SimpleNamespace(close=close))
    if fault == "closed-scope":
        (tmp_path / custody.AUTHORITY_SCOPE_CLOSED).touch()
    elif fault == "deadline":
        def deadline():
            raise primary
        monkeypatch.setattr(custody, "time", SimpleNamespace(monotonic=deadline))

    expected = custody.CustodyError if fault == "closed-scope" else KeyboardInterrupt
    with pytest.raises(expected) as caught:
        custody._acquire_scope_admission(tmp_path, timeout=1)
    if fault == "closed-scope":
        assert "scope is closed" in str(caught.value)
    else:
        assert caught.value is primary
    assert caught.value.native_release_errors == (unlock_error, close_error)
    assert calls == ([("open", 73)] + ([] if fault == "deadline" else [("lock", 73)])
                     + [("unlock", 73), ("close", 73)])


@pytest.mark.parametrize("selected", ["darwin", "linux", "win32"])
def test_scope_admission_returns_owned_descriptor_without_early_release(
        monkeypatch, tmp_path, selected):
    calls = []
    monkeypatch.setattr(binding, "_platform", lambda: selected)
    monkeypatch.setattr(custody, "_open_authority_scope_lock", lambda root: 73)
    def lock(descriptor, *, exclusive, blocking):
        calls.append(("lock", descriptor, exclusive, blocking))
    monkeypatch.setattr(platform, "lock_file", lock)
    monkeypatch.setattr(platform, "unlock_file", lambda fd: pytest.fail("unexpected unlock"))
    monkeypatch.setattr(custody, "os", SimpleNamespace(close=lambda fd: pytest.fail("unexpected close")))
    assert custody._acquire_scope_admission(tmp_path, timeout=1) == 73
    assert calls == [("lock", 73, False, False)]


@pytest.mark.parametrize("fault", ["owner-only", "path-length"])
@pytest.mark.parametrize("remove_fails", [False, True])
def test_darwin_socket_root_setup_consumes_removal_and_preserves_primary(
        monkeypatch, tmp_path, fault, remove_fails):
    primary = KeyboardInterrupt("owner-only setup cancelled")
    secondary = OSError("root removal uncertain")
    actual_root = tmp_path / "socket-root"
    actual_root.mkdir()
    calls = []

    class RootPath(type(actual_root)):
        def rmdir(self):
            calls.append("remove")
            if remove_fails:
                raise secondary
            return super().rmdir()

    def create(*, prefix, dir):
        assert prefix == "runtime-cb-" and dir == tmp_path
        calls.append("create")
        return str(actual_root)

    def owner_only(root):
        assert root == actual_root
        calls.append("owner-only")
        if fault == "owner-only":
            raise primary

    monkeypatch.setattr(binding, "_platform", lambda: "darwin")
    monkeypatch.setattr(platform, "handoff_socket_parent", lambda: tmp_path)
    monkeypatch.setattr(platform, "owner_only", owner_only)
    monkeypatch.setattr(custody, "Path", RootPath)
    monkeypatch.setattr(custody, "tempfile", SimpleNamespace(mkdtemp=create))
    monkeypatch.setattr(custody, "DARWIN_UNIX_SOCKET_PATH_MAX_BYTES", 1 if fault == "path-length" else 65535)
    expected = KeyboardInterrupt if fault == "owner-only" else custody.CustodyError
    with pytest.raises(expected) as caught:
        custody._create_compact_socket_root()
    if fault == "owner-only":
        assert caught.value is primary
    else:
        assert "AF_UNIX limit" in str(caught.value)
    assert getattr(caught.value, "native_release_errors", ()) == ((secondary,) if remove_fails else ())
    assert calls == ["create", "owner-only", "remove"]
    assert actual_root.exists() is remove_fails


@pytest.mark.parametrize("fault", [("blocking", 801), ("inheritable", 801),
                                   ("blocking", 802), ("inheritable", 802)])
def test_darwin_observer_fallback_partial_setup_closes_each_end_once(
        monkeypatch, fault):
    from runtime_protocol import render_observer

    primary = KeyboardInterrupt("observer configuration cancelled")
    errors = {801: OSError("read end close uncertain"), 802: OSError("write end close uncertain")}
    calls = []

    def configure(kind, descriptor, value):
        assert value is False
        calls.append((kind, descriptor))
        if (kind, descriptor) == fault:
            raise primary

    def close(descriptor):
        calls.append(("close", descriptor))
        raise errors[descriptor]

    monkeypatch.setattr(platform, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(render_observer, "os", SimpleNamespace(
        name="posix", O_NONBLOCK=4, O_CLOEXEC=8,
        pipe=lambda: (801, 802),
        set_blocking=lambda fd, value: configure("blocking", fd, value),
        set_inheritable=lambda fd, value: configure("inheritable", fd, value),
        close=close))
    with pytest.raises(KeyboardInterrupt) as caught:
        render_observer.open_host_observer()
    assert caught.value is primary
    assert primary.native_release_errors == (errors[801], errors[802])
    assert calls[-2:] == [("close", 801), ("close", 802)]
    assert calls.count(("close", 801)) == calls.count(("close", 802)) == 1
    assert calls[calls.index(fault) + 1:] == [("close", 801), ("close", 802)]


@pytest.mark.parametrize("selected", ["darwin", "linux", "win32"])
def test_observer_close_api_preserves_other_platforms_and_surfaces_darwin_error(
        monkeypatch, selected):
    from runtime_protocol import render_observer

    error = OSError("consumed close outcome uncertain")
    calls = []
    def close(descriptor):
        calls.append(descriptor)
        raise error
    monkeypatch.setattr(platform, "sys", SimpleNamespace(platform=selected))
    monkeypatch.setattr(render_observer, "os", SimpleNamespace(close=close))
    assert render_observer.close_observer(None) is None
    if selected == "darwin":
        with pytest.raises(OSError) as caught:
            render_observer.close_observer(801)
        assert caught.value is error
    else:
        assert render_observer.close_observer(801) is None
    assert calls == [801]


@pytest.mark.parametrize("selected", ["darwin", "linux", "win32"])
def test_observer_open_api_preserves_descriptor_projection(
        monkeypatch, selected):
    from runtime_protocol import render_observer
    from runtime_protocol.errors import ConflictError

    calls = []
    def pipe():
        calls.append(("pipe",))
        return 801, 802
    monkeypatch.setattr(platform, "sys", SimpleNamespace(platform=selected))
    monkeypatch.setattr(render_observer, "os", SimpleNamespace(
        name="nt" if selected == "win32" else "posix",
        O_NONBLOCK=4, O_CLOEXEC=8, pipe=pipe,
        set_blocking=lambda fd, value: calls.append(("blocking", fd, value)),
        set_inheritable=lambda fd, value: calls.append(("inheritable", fd, value)),
        close=lambda fd: calls.append(("close", fd))))
    if selected == "win32":
        # On native Windows this same portable projection still represents a
        # non-Windows host. Native pipe behavior has its own transport tests.
        if sys.platform == "win32":
            monkeypatch.setattr(render_observer, "sys", SimpleNamespace(platform="linux"))
        with pytest.raises(ConflictError, match="unavailable on Windows"):
            render_observer.open_host_observer()
        assert calls == []
        with pytest.raises(ConflictError, match="unavailable on Windows"):
            render_observer.validate_windows_observer_write(802)
    else:
        assert render_observer.open_host_observer() == (801, 802)
        assert calls == [("pipe",), ("blocking", 801, False), ("inheritable", 801, False),
                         ("blocking", 802, False), ("inheritable", 802, False)]
        assert render_observer.close_observer(801) is None
        assert render_observer.close_observer(802) is None
        assert calls[-2:] == [("close", 801), ("close", 802)]


@requires_posix_uid_metadata
@pytest.mark.parametrize("owner", ["host-only", "relay"])
@pytest.mark.parametrize("fault", ["shutdown-cancel", "close-error", "disconnected"])
def test_terminal_first_cleanup_consumes_channels_and_never_admits_graph_success(
        role_checked_failed_join, monkeypatch, tmp_path, owner, fault):
    from runtime_protocol import local_worker_composition as composition, render_observer
    from runtime_protocol.errors import ConflictError

    f = role_checked_failed_join
    f.failure = "suspended_release_intent"
    f.broker._serve()
    assert f.broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    monkeypatch.setattr(composition, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(platform, "sys", SimpleNamespace(platform="darwin"))
    cancellation = KeyboardInterrupt("terminal shutdown cancelled")
    control_error = OSError("control close uncertain")
    activation_error = OSError("activation close uncertain")
    observer_error = OSError("observer close uncertain")
    events = []

    class Transport:
        def __init__(self, name):
            self.name = name
        def shutdown(self, how):
            assert how == composition.socket.SHUT_RDWR
            events.append((self.name, "shutdown"))
            if self.name == "control":
                if fault == "shutdown-cancel":
                    raise cancellation
                if fault == "disconnected":
                    raise OSError("peer already disconnected")
        def close(self):
            events.append((self.name, "close"))
            if fault != "disconnected":
                raise control_error if self.name == "control" else activation_error

    def close_observer_fd(descriptor):
        events.append(("observer", descriptor))
        if fault != "disconnected":
            raise observer_error

    monkeypatch.setattr(render_observer, "os", SimpleNamespace(close=close_observer_fd))
    preparer = composition.CrossProcessWorkerPreparer.__new__(composition.CrossProcessWorkerPreparer)
    preparer.cleanup_timeout_seconds = 1
    def forbidden(*args, **kwargs):
        pytest.fail("terminal transport release cannot invent a graph ACK")
    preparer._rpc = preparer._host_only_report = forbidden
    control = Transport("control")
    activation = Transport("activation") if owner == "host-only" else None
    handle = composition._PreparedWorker(f.child, "", control, {}, tmp_path / "config",
        retained=f.retained, broker=f.broker, host_only=owner == "host-only",
        relay=owner == "relay", activation=activation,
        observer_read_fd=801 if owner == "host-only" else None)
    handle._darwin_admission_failed = True
    preparer._active = handle
    primary = cancellation if fault == "shutdown-cancel" else control_error
    expected_events = [("control", "shutdown"), ("control", "close")]
    if owner == "host-only":
        expected_events += [("activation", "shutdown"), ("activation", "close"), ("observer", 801)]
    if fault == "disconnected":
        preparer.release_failed_cleanup_channels(handle)
    else:
        with pytest.raises(type(primary)) as caught:
            preparer.release_failed_cleanup_channels(handle)
        assert caught.value is primary
        secondary = ([control_error] if fault == "shutdown-cancel" else [])
        if owner == "host-only":
            secondary += [activation_error, observer_error]
        assert getattr(primary, "native_release_errors", ()) == tuple(secondary)
        assert handle._darwin_terminal_close_error is primary
        assert handle._darwin_cleanup_close_error is primary
        assert control in handle._darwin_consumed_channels
        if activation is not None:
            assert activation in handle._darwin_consumed_channels
    assert handle.control is handle.activation is handle.observer_read_fd is None
    assert events == expected_events
    assert handle.cleanup_abandoned and not handle.closed and preparer._active is handle
    # Positive root exit cannot make the terminal graph disposition successful.
    def exited(*, _deadstate):
        assert f.retained.guard._is_owned()
        f.child.returncode = 23
        return 23
    f.child._internal_poll = exited
    assert f.retained.poll() == 23
    for _ in range(2):
        if fault == "disconnected":
            with pytest.raises(ConflictError, match="exceeded terminal shutdown custody"):
                preparer.abort(handle)
            preparer.release_failed_cleanup_channels(handle)
        else:
            with pytest.raises(type(primary)) as refused:
                preparer.abort(handle)
            assert refused.value is primary
            with pytest.raises(type(primary)) as repeated:
                preparer.release_failed_cleanup_channels(handle)
            assert repeated.value is primary
        assert handle.cleanup_abandoned and not handle.closed and preparer._active is handle
        assert events == expected_events and not f.signals


@requires_posix_uid_metadata
@pytest.mark.parametrize("owner", ["host-only", "relay"])
def test_terminal_close_error_survives_concurrent_late_abort_error(
        role_checked_failed_join, monkeypatch, tmp_path, owner):
    from runtime_protocol import local_worker_composition as composition, render_observer

    f = role_checked_failed_join
    f.failure = "suspended_release_intent"
    f.broker._serve()
    assert f.broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    monkeypatch.setattr(composition, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(platform, "sys", SimpleNamespace(platform="darwin"))
    def exited(*, _deadstate):
        assert f.retained.guard._is_owned()
        f.child.returncode = 23
        return 23
    f.child._internal_poll = exited
    assert f.retained.poll() == 23

    terminal_error = OSError("terminal channel close uncertain")
    late_error = OSError("late ordinary custody close uncertain")
    entered, release = threading.Event(), threading.Event()
    calls = []
    ordinary_errors = []

    class Transport:
        def shutdown(self, how):
            calls.append("shutdown")
        def close(self):
            calls.append("close")
            raise terminal_error

    original_close = f.broker.close
    def ordinary_close():
        entered.set()
        assert release.wait(5)
        original_close()
        raise late_error

    preparer = composition.CrossProcessWorkerPreparer.__new__(composition.CrossProcessWorkerPreparer)
    preparer.cleanup_timeout_seconds = 1
    control = Transport()
    handle = composition._PreparedWorker(f.child, "", control, {}, tmp_path / "config",
        retained=f.retained, broker=f.broker, host_only=owner == "host-only",
        relay=owner == "relay")
    handle._darwin_admission_failed = True
    preparer._active = handle
    def forbidden(*args, **kwargs):
        pytest.fail("terminal cleanup cannot invent a graph ACK")
    preparer._rpc = preparer._host_only_report = forbidden
    monkeypatch.setattr(f.broker, "close", ordinary_close)
    def abort():
        try:
            preparer.abort(handle)
        except BaseException as error:
            ordinary_errors.append(error)

    thread = threading.Thread(target=abort, daemon=True)
    thread.start()
    try:
        # The real ordinary abort is outside its resolution lock, closing
        # retained custody, after a positive wait but before graph completion.
        assert entered.wait(5)
        with pytest.raises(OSError) as terminal:
            preparer.release_failed_cleanup_channels(handle)
        assert terminal.value is terminal_error
        assert handle._darwin_terminal_close_error is terminal_error
        assert handle.control is None and handle.cleanup_abandoned and not handle.closed
        release.set()
        thread.join(6)
        assert not thread.is_alive()
        assert ordinary_errors == [late_error]
        # The legacy ordinary disposition can now contain the late error,
        # but terminal uncertainty remains permanently recorded separately.
        assert handle._darwin_terminal_close_error is terminal_error
        for _ in range(2):
            with pytest.raises(OSError) as repeated:
                preparer.release_failed_cleanup_channels(handle)
            assert repeated.value is terminal_error
            assert terminal_error.native_release_errors == (late_error,)
        assert calls == ["shutdown", "close"]
        assert handle.cleanup_abandoned and not handle.closed and preparer._active is handle
        assert not f.signals
    finally:
        release.set()
        thread.join(6)
        monkeypatch.setattr(f.broker, "close", original_close)


@requires_posix_uid_metadata
@pytest.mark.parametrize("owner", ["session", "host-only"])
def test_observer_close_uncertainty_remains_latched_by_retained_host_owner(
        role_checked_failed_join, monkeypatch, tmp_path, owner):
    from unittest.mock import Mock
    from runtime_protocol import local_execution_supervisor as supervisor
    from runtime_protocol import local_worker_composition as composition, render_observer

    f = role_checked_failed_join
    f.failure = "suspended_release_intent"
    f.broker._serve()
    assert f.broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    monkeypatch.setattr(composition, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(platform, "sys", SimpleNamespace(platform="darwin"))
    def exited(*, _deadstate):
        assert f.retained.guard._is_owned()
        f.child.returncode = 23
        return 23
    f.child._internal_poll = exited
    assert f.retained.poll() == 23

    primary = OSError("observer release uncertain after owned exit")
    calls = []
    def close(descriptor):
        calls.append(descriptor)
        raise primary
    monkeypatch.setattr(render_observer, "os", SimpleNamespace(close=close))
    control, activation = Mock(), Mock()
    if owner == "session":
        handle = supervisor.NativeHostSession.__new__(supervisor.NativeHostSession)
        handle.retained, handle.broker, handle.timeout = f.retained, f.broker, 1
        handle._darwin_admission_failed = True
        handle.control, handle.activation, handle.observer_read_fd = control, activation, 801
        run = handle.reap_host
        unresolved = lambda: not getattr(handle, "_darwin_cleanup_closed", False)
    else:
        preparer = composition.CrossProcessWorkerPreparer.__new__(composition.CrossProcessWorkerPreparer)
        preparer.cleanup_timeout_seconds = 1
        handle = composition._PreparedWorker(f.child, "", control, {}, tmp_path / "config",
            retained=f.retained, broker=f.broker, host_only=True,
            activation=activation, observer_read_fd=801)
        handle._darwin_admission_failed = True
        preparer._active = handle
        def forbidden(*args, **kwargs):
            pytest.fail("no descendant ACK may be invented")
        preparer._rpc = preparer._host_only_report = forbidden
        run = lambda: preparer.abort(handle)
        unresolved = lambda: not handle.closed and preparer._active is handle
    for _ in range(2):
        with pytest.raises(OSError) as caught:
            run()
        assert caught.value is primary
        assert handle._darwin_cleanup_close_error is primary
        assert handle.observer_read_fd is None
        assert unresolved()
        assert calls == [801] and not f.signals
    control.close.assert_called_once_with()
    activation.close.assert_called_once_with()


@pytest.fixture
def scope_open_leaves(monkeypatch, tmp_path):
    """Actual scope-open/admission code with test-local filesystem/lock leaves."""
    import stat

    f = SimpleNamespace(
        root=tmp_path, sys=SimpleNamespace(platform="darwin"), calls=[],
        root_metadata=SimpleNamespace(st_mode=stat.S_IFDIR | 0o700),
        fd_metadata=SimpleNamespace(st_mode=stat.S_IFREG | 0o600),
        fault=None, primary=KeyboardInterrupt("scope descriptor setup cancelled"),
        close_error=None)
    # Copy only the OS leaves used by the helper. In particular do not patch
    # the process-wide os.open/fstat/close used by pytest or other threads.
    fake_os = SimpleNamespace(path=os.path, O_RDWR=os.O_RDWR, O_CREAT=os.O_CREAT,
                              O_NOFOLLOW=getattr(os, "O_NOFOLLOW", 0))

    def mkdir(root, *, parents, exist_ok):
        assert root == f.root and parents is True and exist_ok is True
        f.calls.append("mkdir")

    def lstat(root):
        assert root == f.root
        f.calls.append("lstat")
        return f.root_metadata

    def owner_only(value):
        if (value == f.root if f.sys.platform == "win32" else value is f.root_metadata):
            f.calls.append("root-owner")
            return f.fault != "root-foreign"
        assert (value == 73 if f.sys.platform == "win32" else value is f.fd_metadata)
        f.calls.append("fd-owner")
        if f.fault == "owner-check":
            raise f.primary
        return f.fault != "fd-foreign"

    def opened(path, flags, mode):
        assert path == f.root / custody.AUTHORITY_SCOPE_LOCK
        assert flags == fake_os.O_RDWR | fake_os.O_CREAT | getattr(fake_os, "O_NOFOLLOW", 0)
        assert mode == 0o600
        f.calls.append("open")
        if f.fault == "open":
            raise f.primary
        return 73

    def inheritable(descriptor, value):
        assert descriptor == 73 and value is False
        f.calls.append("inheritable")
        if f.fault == "inheritable":
            raise f.primary

    def fstat(descriptor):
        assert descriptor == 73
        f.calls.append("fstat")
        if f.fault == "fstat":
            raise f.primary
        if f.fault == "fd-nonregular":
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700)
        return f.fd_metadata

    def close(descriptor):
        assert descriptor == 73
        f.calls.append("close")
        if f.close_error is not None:
            raise f.close_error

    def lock(descriptor, *, exclusive, blocking):
        assert descriptor == 73 and exclusive is False and blocking is False
        f.calls.append("shared-lock")

    fake_os.lstat, fake_os.open = lstat, opened
    fake_os.set_inheritable, fake_os.fstat, fake_os.close = inheritable, fstat, close
    monkeypatch.setattr(binding, "_platform", lambda: f.sys.platform)
    monkeypatch.setattr(custody, "sys", f.sys)
    monkeypatch.setattr(custody, "os", fake_os)
    monkeypatch.setattr(custody, "_mkdir_owner_only", mkdir)
    monkeypatch.setattr(platform, "is_owner_only", owner_only)
    monkeypatch.setattr(platform, "lock_file", lock)
    monkeypatch.setattr(platform, "unlock_file",
                        lambda fd: pytest.fail("untransferred descriptor must not unlock"))
    f.os = fake_os
    return f


@pytest.mark.parametrize("route", ["open", "admission"])
@pytest.mark.parametrize("fault", ["inheritable", "fstat", "fd-nonregular",
                                   "fd-foreign", "owner-check"])
@pytest.mark.parametrize("release", ["ok", "close-error", "close-cancel"])
def test_darwin_scope_open_post_open_failure_consumes_close_and_keeps_primary(
        scope_open_leaves, route, fault, release):
    f = scope_open_leaves
    f.fault = fault
    if fault == "fstat":
        f.primary = OSError("scope metadata observation failed")
    if release == "close-error":
        f.close_error = OSError("scope-open fd release uncertain")
    elif release == "close-cancel":
        f.close_error = KeyboardInterrupt("scope-open fd release interrupted")
    run = (lambda: custody._open_authority_scope_lock(f.root)) if route == "open" else (
        lambda: custody._acquire_scope_admission(f.root, timeout=1))
    refusal = fault in {"fd-nonregular", "fd-foreign"}
    with pytest.raises(custody.CustodyError if refusal else type(f.primary)) as caught:
        run()
    if refusal:
        assert str(caught.value) == "custody authority scope lock is not owner-only"
    else:
        assert caught.value is f.primary
    assert getattr(caught.value, "native_release_errors", ()) == (
        () if f.close_error is None else (f.close_error,))
    expected = ["mkdir", "lstat", "root-owner", "open", "inheritable"]
    if fault != "inheritable":
        expected.append("fstat")
    if fault in {"fd-foreign", "owner-check"}:
        expected.append("fd-owner")
    expected.append("close")
    assert f.calls == expected
    # The admission caller has received no descriptor on this failure path.
    # It cannot independently close the same fd or attempt to unlock it.
    assert f.calls.count("close") == 1 and "shared-lock" not in f.calls


@pytest.mark.parametrize("fault", ["root-foreign", "root-nondirectory", "open"])
def test_darwin_scope_open_before_transfer_failure_does_not_close(
        scope_open_leaves, fault):
    import stat
    f = scope_open_leaves
    f.fault = fault
    if fault == "root-nondirectory":
        f.root_metadata.st_mode = stat.S_IFREG | 0o600
    if fault == "open":
        f.primary = OSError("scope lock open refused")
    with pytest.raises(type(f.primary) if fault == "open" else custody.CustodyError) as caught:
        custody._acquire_scope_admission(f.root, timeout=1)
    if fault == "open":
        assert caught.value is f.primary
        assert f.calls == ["mkdir", "lstat", "root-owner", "open"]
    elif fault == "root-foreign":
        assert str(caught.value) == "custody authority scope is not owner-only"
        assert f.calls == ["mkdir", "lstat", "root-owner"]
    else:
        assert str(caught.value) == "custody authority scope is not owner-only"
        assert f.calls == ["mkdir", "lstat"]
    assert "close" not in f.calls and "shared-lock" not in f.calls


@pytest.mark.parametrize("selected", ["darwin", "linux", "win32"])
@pytest.mark.parametrize("route", ["open", "admission"])
def test_scope_open_success_transfers_descriptor_and_keeps_lock_contract(
        scope_open_leaves, selected, route):
    f = scope_open_leaves
    f.sys.platform = selected
    if route == "open":
        descriptor = custody._open_authority_scope_lock(f.root)
    else:
        descriptor = custody._acquire_scope_admission(f.root, timeout=1)
    assert descriptor == 73
    assert f.calls == ["mkdir", "lstat", "root-owner", "open", "inheritable",
                       "fstat", "fd-owner"] + (["shared-lock"] if route == "admission" else [])
    assert "close" not in f.calls


@pytest.mark.parametrize("selected", ["linux", "win32"])
@pytest.mark.parametrize("release", ["ok", "close-error"])
def test_scope_open_other_platform_validation_refusal_preserves_prior_behavior(
        scope_open_leaves, selected, release):
    f = scope_open_leaves
    f.sys.platform = selected
    f.fault = "fd-foreign"
    if release == "close-error":
        f.close_error = OSError("legacy validation close failure")
    with pytest.raises(OSError if f.close_error is not None else custody.CustodyError) as caught:
        custody._open_authority_scope_lock(f.root)
    if f.close_error is not None:
        assert caught.value is f.close_error
    else:
        assert str(caught.value) == "custody authority scope lock is not owner-only"
    assert f.calls == ["mkdir", "lstat", "root-owner", "open", "inheritable",
                       "fstat", "fd-owner", "close"]
    # This comparison characterizes unchanged non-Darwin behavior, not a
    # claim that its exception composition has been hardened.
    assert not getattr(caught.value, "native_release_errors", ())


def _role_guard_release_leaves(f, monkeypatch, *, fail_on, unlock_error=None, close_error=None):
    """Simulate only the role cleanup.lock fd and its lock/release leaves.

    Keep the real owner-only designation record, actor checks, token binding,
    public role reference/signal and all non-guard filesystem reads intact.
    """
    authority = f.broker.role_authority
    guard_path = authority.root / "cleanup.lock"
    real_os = custody.os
    observed = real_os.lstat(guard_path)
    assert platform.is_owner_only(observed)
    original_lock, original_unlock = platform.lock_file, platform.unlock_file
    leaf = SimpleNamespace(calls=[], descriptors=[], held=set(), consumed=set())

    class GuardFilesystem:
        def __getattr__(self, name):
            return getattr(real_os, name)

        def open(self, path, *args, **kwargs):
            if path != guard_path:
                return real_os.open(path, *args, **kwargs)
            assert args == (real_os.O_RDWR | real_os.O_CREAT | getattr(real_os, "O_NOFOLLOW", 0), 0o600)
            assert not kwargs
            descriptor = 1000000 + len(leaf.descriptors)
            leaf.descriptors.append(descriptor)
            leaf.calls.append(("open", descriptor))
            return descriptor

        def fstat(self, descriptor):
            if descriptor not in leaf.descriptors:
                return real_os.fstat(descriptor)
            assert descriptor not in leaf.consumed
            leaf.calls.append(("fstat", descriptor))
            return observed

        def close(self, descriptor):
            if descriptor not in leaf.descriptors:
                return real_os.close(descriptor)
            assert descriptor not in leaf.consumed
            leaf.consumed.add(descriptor)
            leaf.calls.append(("close", descriptor))
            if leaf.descriptors.index(descriptor) + 1 == fail_on and close_error is not None:
                raise close_error

    def lock(descriptor, *, exclusive=True, blocking=True):
        if descriptor not in leaf.descriptors:
            return original_lock(descriptor, exclusive=exclusive, blocking=blocking)
        assert descriptor not in leaf.held and descriptor not in leaf.consumed
        leaf.held.add(descriptor)
        leaf.calls.append(("lock", descriptor, exclusive, blocking))

    def unlock(descriptor):
        if descriptor not in leaf.descriptors:
            return original_unlock(descriptor)
        assert descriptor in leaf.held and descriptor not in leaf.consumed
        leaf.calls.append(("unlock", descriptor))
        if leaf.descriptors.index(descriptor) + 1 == fail_on and unlock_error is not None:
            raise unlock_error
        leaf.held.remove(descriptor)

    monkeypatch.setattr(custody, "os", GuardFilesystem())
    monkeypatch.setattr(platform, "lock_file", lock)
    monkeypatch.setattr(platform, "unlock_file", unlock)
    return leaf


@requires_posix_uid_metadata
@pytest.mark.parametrize("owner", ["runtime", "session", "host-only", "relay"])
@pytest.mark.parametrize("fault,release", [
    ("stale-generation", "unlock"), ("stale-generation", "close"), ("stale-generation", "both"),
    ("cancel-identity", "unlock"), ("cancel-identity", "close"), ("cancel-identity", "both"),
    ("delivered", "unlock"), ("delivered", "close"), ("delivered", "both"),
    ("valid", "ok"),
])
def test_actual_role_guard_preserves_primary_release_and_no_ack_graph_fence(
        role_checked_failed_join, monkeypatch, tmp_path, owner, fault, release):
    f = role_checked_failed_join
    broker = f.broker
    f.failure = "suspended_release_intent"
    broker._serve()
    assert broker.failed_admission_never_released(f.child, reap_guard=f.guard)
    role = {"runtime": "runtime_owner", "relay": "relay"}.get(owner, "host")
    assert broker.role_authority.reference()["role"] == role == broker.role
    generation = broker.custody_generation
    identity_provider = broker.identity_provider
    cancellation = KeyboardInterrupt("actual role identity observation cancelled")
    unlock_error = OSError("role guard unlock outcome uncertain") if release in {"unlock", "both"} else None
    close_error = KeyboardInterrupt("role guard close outcome uncertain") if release in {"close", "both"} else None
    # Public failed-admission takes a reference guard first, then the actual
    # signal guard. Fail release of the second, not the preparatory read.
    leaf = _role_guard_release_leaves(f, monkeypatch, fail_on=2,
                                      unlock_error=unlock_error, close_error=close_error)
    original_send = darwin._send_signal
    def send(words, signum):
        assert len(leaf.descriptors) == 2
        assert leaf.descriptors[-1] in leaf.held
        assert leaf.descriptors[-1] not in leaf.consumed
        return original_send(words, signum)
    monkeypatch.setattr(darwin, "_send_signal", send)

    if fault == "stale-generation":
        broker.custody_generation += 1
    elif fault == "cancel-identity":
        def cancelled(pid):
            assert pid == f.child.pid and leaf.descriptors[-1] in leaf.held
            raise cancellation
        broker.identity_provider = cancelled

    if fault == "valid":
        broker.signal_failed_admission(platform.KILL, expected_pid=f.child.pid)
        assert broker.failed_admission_never_released(f.child, reap_guard=f.guard)
        assert not broker._darwin_pre_release_invalidated
        assert f.signals == [platform.KILL]
    else:
        expected = (custody.CustodyError if fault == "stale-generation" else
                    KeyboardInterrupt if fault == "cancel-identity" else
                    type(unlock_error or close_error))
        with pytest.raises(expected) as caught:
            broker.signal_failed_admission(platform.KILL, expected_pid=f.child.pid)
        if fault == "stale-generation":
            assert str(caught.value) == "stale cleanup actor or custody generation"
        elif fault == "cancel-identity":
            assert caught.value is cancellation
        else:
            assert caught.value is (unlock_error or close_error)
        secondary = tuple(error for error in (unlock_error, close_error)
                          if error is not None and error is not caught.value)
        assert getattr(caught.value, "native_release_errors", ()) == secondary
        assert broker._darwin_pre_release_invalidated
        assert not broker.failed_admission_never_released(f.child, reap_guard=f.guard)
        assert f.signals == ([platform.KILL] if fault == "delivered" else [])

    assert len(leaf.descriptors) == 2
    expected_calls = []
    for descriptor in leaf.descriptors:
        expected_calls += [("open", descriptor), ("fstat", descriptor),
                           ("lock", descriptor, False, False),
                           ("unlock", descriptor), ("close", descriptor)]
    assert leaf.calls == expected_calls
    assert leaf.consumed == set(leaf.descriptors)

    # Restore the original live role inputs, never the contradicted witness.
    broker.custody_generation = generation
    broker.identity_provider = identity_provider
    case = _failed_admission_owner_case(f, monkeypatch, tmp_path, owner)
    if fault == "valid":
        assert f.retained.wait(1) == -int(platform.KILL)
        case.run()
        assert not case.remains() and f.signals == [platform.KILL]
    else:
        with pytest.raises(custody.CustodyError, match="witness is invalidated"):
            broker.signal_failed_admission(platform.KILL, expected_pid=f.child.pid)
        if fault == "delivered":
            assert f.retained.wait(1) == -int(platform.KILL)
        else:
            def exited(*, _deadstate):
                assert f.retained.guard._is_owned()
                f.child.returncode = 23
                return 23
            f.child._internal_poll = exited
            assert f.retained.poll() == 23
        # A delivered signal can precede release uncertainty; neither its
        # return value nor later root exit is a successful graph receipt.
        for _ in range(2):
            with pytest.raises(case.unresolved, match="may have released user code"):
                case.run()
            assert case.remains()
        assert f.signals == ([platform.KILL] if fault == "delivered" else [])
        case.control.close.assert_not_called()
        case.activation.close.assert_not_called()
    assert leaf.calls == expected_calls
    assert f.events.count(("resume",)) == 0


@requires_posix_uid_metadata
@pytest.mark.parametrize("exclusive", [False, True])
def test_actual_role_guard_success_keeps_shared_and_exclusive_modes(
        role_checked_failed_join, monkeypatch, exclusive):
    f = role_checked_failed_join
    f.failure = "suspended_release_intent"
    f.broker._serve()
    leaf = _role_guard_release_leaves(f, monkeypatch, fail_on=None)
    with f.broker.role_authority._guard(exclusive=exclusive):
        assert len(leaf.descriptors) == 1
        descriptor = leaf.descriptors[0]
        assert descriptor in leaf.held and descriptor not in leaf.consumed
        # Read the actual role record within the guard, not a fixture ACK.
        assert f.broker.role_authority._read()["state"] == "active"
    assert leaf.calls == [("open", descriptor), ("fstat", descriptor),
                          ("lock", descriptor, exclusive, False),
                          ("unlock", descriptor), ("close", descriptor)]
    assert leaf.consumed == {descriptor} and not leaf.held
    assert not f.signals


@requires_posix_uid_metadata
def test_actual_role_guard_legacy_linux_unlock_failure_keeps_prior_behavior(
        role_checked_failed_join, monkeypatch):
    f = role_checked_failed_join
    f.failure = "suspended_release_intent"
    f.broker._serve()
    primary = KeyboardInterrupt("role guard body cancelled")
    release = OSError("legacy role unlock failure")
    leaf = _role_guard_release_leaves(f, monkeypatch, fail_on=1, unlock_error=release)
    monkeypatch.setattr(binding, "_platform", lambda: "linux")
    monkeypatch.setattr(custody, "sys", SimpleNamespace(platform="linux"))
    with pytest.raises(OSError) as caught:
        with f.broker.role_authority._guard(exclusive=False):
            raise primary
    assert caught.value is release
    descriptor = leaf.descriptors[0]
    assert leaf.calls == [("open", descriptor), ("fstat", descriptor),
                          ("lock", descriptor, False, False), ("unlock", descriptor)]
    assert not leaf.consumed and not f.signals
    # This is intentionally a compatibility witness with fake descriptors,
    # not a claim that the legacy non-Darwin release path is hardened.
    monkeypatch.setattr(binding, "_platform", lambda: "darwin")
    monkeypatch.setattr(custody, "sys", SimpleNamespace(platform="darwin"))


@pytest.fixture
def scope_close_leaves(scope_open_leaves, monkeypatch):
    """Actual scope-open and scope-close protocol, simulated descriptor leaves."""
    f = scope_open_leaves
    f.primary = KeyboardInterrupt("authority scope close interrupted")
    f.fault = None
    f.release_errors = {}
    f.opened_fds, f.consumed_fds = set(), set()
    f.clock, f.deadline = 100.0, 100.01
    original_open = f.os.open
    for name in ("O_WRONLY", "O_EXCL", "O_RDONLY", "O_DIRECTORY"):
        setattr(f.os, name, getattr(os, name, 0))

    def opened(path, flags, *args):
        if path == f.root / custody.AUTHORITY_SCOPE_LOCK:
            descriptor = original_open(path, flags, *args)
        elif path == f.root / custody.AUTHORITY_SCOPE_CLOSED:
            assert flags == f.os.O_WRONLY | f.os.O_CREAT | f.os.O_EXCL | f.os.O_NOFOLLOW
            assert args == (0o600,)
            f.calls.append("marker-open")
            if f.fault == "marker-open":
                raise f.primary
            if f.fault == "already-closed":
                raise FileExistsError("scope close marker already exists")
            descriptor = 74
        else:
            assert path == f.root
            assert flags == f.os.O_RDONLY | f.os.O_DIRECTORY and not args
            f.calls.append("directory-open")
            if f.fault == "directory-open":
                raise f.primary
            descriptor = 75
        assert descriptor not in f.opened_fds
        f.opened_fds.add(descriptor)
        return descriptor

    def write(descriptor, payload):
        assert descriptor == 74 and descriptor in f.opened_fds - f.consumed_fds
        assert payload == custody._canonical({
            "version": "astrid.plan-a.authority-scope-close/v1", "closed": True}) + b"\n"
        f.calls.append("marker-write")
        if f.fault == "marker-write":
            raise f.primary
        return len(payload)

    def sync(descriptor):
        assert descriptor in {74, 75} and descriptor in f.opened_fds - f.consumed_fds
        stage = "marker-fsync" if descriptor == 74 else "directory-fsync"
        f.calls.append(stage)
        if f.fault == stage:
            raise f.primary

    def lock(descriptor, *, exclusive=True, blocking=True):
        assert descriptor == 73 and descriptor in f.opened_fds - f.consumed_fds
        assert exclusive is True and blocking is False
        f.calls.append("exclusive-drain")
        if f.fault == "drain-lock":
            raise f.primary
        if f.fault == "timeout":
            raise BlockingIOError("scope admission is still live")

    def sleep(seconds):
        assert 0 < seconds <= 0.01
        f.calls.append("drain-sleep")
        f.clock = f.deadline

    def unlock(descriptor):
        assert descriptor == 73 and descriptor in f.opened_fds - f.consumed_fds
        f.calls.append("scope-unlock")
        if "unlock" in f.release_errors:
            raise f.release_errors["unlock"]

    def close(descriptor):
        assert descriptor in f.opened_fds - f.consumed_fds
        f.consumed_fds.add(descriptor)
        stage = {73: "scope-close", 74: "marker-close", 75: "directory-close"}[descriptor]
        f.calls.append(stage)
        if stage in f.release_errors:
            raise f.release_errors[stage]

    f.os.open, f.os.write, f.os.fsync, f.os.close = opened, write, sync, close
    monkeypatch.setattr(platform, "lock_file", lock)
    monkeypatch.setattr(platform, "unlock_file", unlock)
    monkeypatch.setattr(custody, "time", SimpleNamespace(monotonic=lambda: f.clock, sleep=sleep))
    return f


@pytest.mark.parametrize("fault", ["marker-open", "marker-write", "marker-fsync",
                                   "marker-close", "directory-open", "directory-fsync",
                                   "directory-close", "drain-lock", "drained", "timeout"])
def test_darwin_scope_close_preserves_primary_across_inner_and_outer_release_failures(
        scope_close_leaves, fault):
    f = scope_close_leaves
    f.fault = fault
    unlock_error = OSError("scope unlock uncertain")
    scope_error = KeyboardInterrupt("scope descriptor close interrupted")
    f.release_errors.update(unlock=unlock_error, **{"scope-close": scope_error})
    inner_error = OSError("inner scope marker/directory descriptor release uncertain")
    if fault in {"marker-write", "marker-fsync", "marker-close"}:
        f.release_errors["marker-close"] = inner_error
    if fault in {"directory-fsync", "directory-close"}:
        f.release_errors["directory-close"] = inner_error

    body_failed = fault in {"marker-open", "marker-write", "marker-fsync",
                            "directory-open", "directory-fsync", "drain-lock"}
    primary = (f.primary if body_failed else inner_error
               if fault in {"marker-close", "directory-close"} else unlock_error)
    with pytest.raises(type(primary)) as caught:
        custody.close_authority_scope(f.root, deadline=f.deadline)
    assert caught.value is primary
    secondaries = []
    if body_failed and fault in {"marker-write", "marker-fsync", "directory-fsync"}:
        secondaries.append(inner_error)
    if primary is not unlock_error:
        secondaries.append(unlock_error)
    secondaries.append(scope_error)
    assert caught.value.native_release_errors == tuple(secondaries)

    setup = ["mkdir", "lstat", "root-owner", "open", "inheritable", "fstat", "fd-owner"]
    expected = setup + ["marker-open"]
    if fault != "marker-open":
        expected += ["marker-write"]
        if fault != "marker-write":
            expected += ["marker-fsync"]
        expected += ["marker-close"]
        if fault not in {"marker-write", "marker-fsync", "marker-close"}:
            expected += ["directory-open"]
            if fault != "directory-open":
                expected += ["directory-fsync", "directory-close"]
                if fault not in {"directory-fsync", "directory-close"}:
                    expected += ["exclusive-drain"]
                    if fault == "timeout":
                        expected += ["drain-sleep"]
    assert f.calls == expected + ["scope-unlock", "scope-close"]
    assert f.consumed_fds == f.opened_fds
    assert f.calls.count("scope-close") == 1
    assert f.calls.count("marker-close") == (74 in f.opened_fds)
    assert f.calls.count("directory-close") == (75 in f.opened_fds)


@pytest.mark.parametrize("selected", ["darwin", "linux", "win32"])
@pytest.mark.parametrize("fault", ["new-marker", "already-closed", "timeout"])
def test_scope_close_success_and_drain_deadline_preserve_existing_receipt(
        scope_close_leaves, selected, fault):
    f = scope_close_leaves
    f.sys.platform = selected
    f.fault = fault
    result = custody.close_authority_scope(f.root, deadline=f.deadline)
    errors = ([{
        "stage": "drain", "type": "TimeoutError",
        "message": "custody authority scope admission drain exceeded its deadline",
    }] if fault == "timeout" else [])
    assert result == {
        "version": "astrid.plan-a.authority-scope-close/v1",
        "closed": True, "drained": fault != "timeout", "errors": errors,
        "deadline_monotonic": f.deadline,
    }
    expected = ["mkdir", "lstat", "root-owner", "open", "inheritable", "fstat", "fd-owner", "marker-open"]
    if fault != "already-closed":
        expected += ["marker-write", "marker-fsync", "marker-close",
                     "directory-open", "directory-fsync", "directory-close"]
    expected += ["exclusive-drain"]
    if fault == "timeout":
        expected += ["drain-sleep"]
    assert f.calls == expected + ["scope-unlock", "scope-close"]
    assert f.consumed_fds == f.opened_fds


@pytest.mark.parametrize("selected", ["linux", "win32"])
def test_scope_close_non_darwin_keeps_prior_nested_finally_error_precedence(
        scope_close_leaves, selected):
    f = scope_close_leaves
    f.sys.platform = selected
    f.fault = "marker-fsync"
    marker_error = OSError("legacy marker close failure")
    unlock_error = OSError("legacy scope unlock failure")
    scope_error = OSError("legacy scope close failure")
    f.release_errors.update(unlock=unlock_error,
                            **{"marker-close": marker_error, "scope-close": scope_error})
    with pytest.raises(OSError) as caught:
        custody.close_authority_scope(f.root, deadline=f.deadline)
    # This is the pre-existing non-Darwin priority, not a hardening claim.
    assert caught.value is scope_error
    assert not getattr(caught.value, "native_release_errors", ())
    assert f.calls == ["mkdir", "lstat", "root-owner", "open", "inheritable", "fstat",
                       "fd-owner", "marker-open", "marker-write", "marker-fsync",
                       "marker-close", "scope-unlock", "scope-close"]
    assert f.consumed_fds == f.opened_fds == {73, 74}
