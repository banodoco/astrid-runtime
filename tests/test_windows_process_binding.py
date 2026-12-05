"""Retained Windows authority: portable refusal tests and real native lifetimes.

Portable injections exercise ordering only. The registered Windows nodes below
must execute on Windows before this backend can be qualified.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from runtime_protocol import platform, windows_handoff as windows
from tests.lanes import requires_windows_process_and_lock_apis


PEER = {"pid": 52, "uid": 17, "birth_id": "windows-creation:123456789"}


class Channel:
    family = socket.AF_INET

    def __init__(self):
        self.closed = False
        self.local = ("127.0.0.1", 3141)
        self.remote = ("127.0.0.1", 2718)

    def fileno(self): return -1 if self.closed else 901
    def getsockname(self): return self.local
    def getpeername(self): return self.remote
    def set_inheritable(self, value): pass
    def close(self): self.closed = True


@pytest.fixture
def handles(monkeypatch):
    state = SimpleNamespace(handles={}, opened=[], closed=[], duplicated=[], terminated=[],
                            next_handle=100, observed=dict(PEER), alive=True,
                            access=windows._ACTION_ACCESS, tcp_pid=PEER["pid"])
    def allocate(pid, access):
        state.next_handle += 1
        handle = state.next_handle
        state.handles[handle] = (pid, access)
        return handle
    def opened(pid):
        state.opened.append(pid)
        return allocate(pid, state.access), state.access
    def duplicate(handle, *, access=None):
        pid, original_access = state.handles[handle]
        assert access is None or access & original_access == access
        state.duplicated.append((handle, access))
        return allocate(pid, original_access if access is None else access)
    def close(handle):
        assert handle in state.handles, "handle closed twice"
        del state.handles[handle]
        state.closed.append(handle)
    def read(handle):
        assert handle in state.handles, "verified a closed handle"
        if not state.alive:
            raise windows.WindowsBindingError("Windows retained process owner exited")
        return dict(state.observed)
    def terminate(handle):
        assert handle in state.handles, "acted through a closed handle"
        assert state.handles[handle][1] & windows._TERMINATE
        state.terminated.append(handle)
    monkeypatch.setattr(windows, "_open_process", opened)
    monkeypatch.setattr(windows, "_duplicate_process", duplicate)
    monkeypatch.setattr(windows, "_close_process", close)
    monkeypatch.setattr(windows, "_handle_identity", read)
    monkeypatch.setattr(windows, "_terminate_process", terminate)
    monkeypatch.setattr(windows, "tcp_peer_pid", lambda channel: state.tcp_pid)
    monkeypatch.setattr(platform, "current_user", lambda: PEER["uid"])
    monkeypatch.setattr(platform, "process_identity", lambda *args, **kwargs: pytest.fail("retained authority reopened PID"))
    monkeypatch.setattr(platform, "handoff_token", lambda *args: pytest.fail("retained authority reopened token PID"))
    yield state
    for peer, _ in list(windows._pins.values()):
        if peer._handle in state.handles:
            peer.close()
    assert not state.handles, "retained native handle leaked"


def test_windows_retained_handle_survives_transport_close_without_reopening(handles):
    channel = Channel()
    assert windows.pin_peer(channel, PEER) == PEER
    pin = windows._pins[channel][0]
    with windows.retain_peer(channel, expected=PEER) as retained:
        assert retained._handle != pin._handle
        assert handles.duplicated == [(pin._handle, None)]
        captured = retained._handle
        windows._close_channel(channel)
        assert channel.closed and pin._handle is None
        assert retained.verify()["pid"] == PEER["pid"]
        windows.signal(retained.token["words"], platform.TERM, authority=retained)
        assert handles.terminated == [captured]
        assert handles.opened == [PEER["pid"]]
    retained.close()
    assert handles.closed.count(captured) == 1
    with pytest.raises(windows.WindowsBindingError, match="closed"):
        retained.verify()


def test_windows_retained_snapshots_cannot_change_authority(handles):
    channel = Channel()
    windows.pin_peer(channel, PEER)
    with windows.retain_peer(channel) as retained:
        observed, token = retained.identity, retained.token
        observed["pid"] = 999
        token["words"][1] = 999
        assert retained.identity == PEER and retained.verify()["pid"] == PEER["pid"]
        assert retained.authority == "windows-process-handle"
        with pytest.raises(windows.WindowsBindingError, match="differs"):
            windows.signal(token["words"], platform.KILL, authority=retained)
        assert not handles.terminated


@pytest.mark.parametrize("change", ["pid", "uid", "birth", "exit", "endpoint", "tcp_pid"])
def test_windows_original_pin_refuses_replaced_or_exited_owner(handles, change):
    channel = Channel()
    windows.pin_peer(channel, PEER)
    if change == "pid": handles.observed["pid"] += 1
    if change == "uid": handles.observed["uid"] += 1
    if change == "birth": handles.observed["birth_id"] = "windows-creation:999"
    if change == "exit": handles.alive = False
    if change == "endpoint": channel.remote = ("127.0.0.1", 2719)
    if change == "tcp_pid": handles.tcp_pid += 1
    with pytest.raises(windows.WindowsBindingError):
        windows.retain_peer(channel)
    with pytest.raises(windows.WindowsBindingError):
        windows.pin_peer(channel, PEER)  # Must not discard the old pin and reopen.
    assert handles.opened == [PEER["pid"]] and not handles.terminated


def test_windows_read_only_pin_cannot_upgrade_or_terminate(handles):
    handles.access = windows._OBSERVE_ACCESS
    channel = Channel()
    windows.pin_peer(channel, PEER)
    with windows.retain_peer(channel) as retained:
        assert retained.access == windows._OBSERVE_ACCESS
        assert retained.verify()["pid"] == PEER["pid"]
        with pytest.raises(windows.WindowsBindingError, match="no termination access"):
            retained.signal(platform.KILL)
    assert handles.duplicated[0][1] is None
    assert handles.opened == [PEER["pid"]] and not handles.terminated


@pytest.mark.parametrize("signum", [0, False, True, -1, 2, 10])
def test_windows_unsupported_signals_do_not_act(handles, signum):
    channel = Channel()
    windows.pin_peer(channel, PEER)
    with windows.retain_peer(channel) as retained:
        with pytest.raises(windows.WindowsBindingError, match="outside the admitted set"):
            retained.signal(signum)
        with pytest.raises(windows.WindowsBindingError, match="outside the admitted set"):
            windows.signal(retained.token["words"], signum, authority=retained)
    assert not handles.terminated


def test_windows_unbound_socket_token_or_popen_shaped_object_has_no_authority(handles):
    with pytest.raises(windows.WindowsBindingError, match="no retained process authority"):
        windows.retain_peer(Channel(), expected=PEER)
    with pytest.raises(windows.WindowsBindingError, match="requires retained native authority"):
        windows.signal(windows._identity_token(PEER)["words"], platform.TERM)
    with pytest.raises(windows.WindowsBindingError, match="retained Popen"):
        windows.retain_child(SimpleNamespace(pid=52, _handle=100), reap_guard=threading.RLock())
    assert not handles.opened and not handles.terminated


def test_windows_failed_capture_closes_native_handle(handles):
    handles.observed["birth_id"] = "windows-creation:999"
    with pytest.raises(windows.WindowsBindingError, match="incarnation"):
        windows.pin_peer(Channel(), PEER)
    assert len(handles.closed) == 1 and not handles.handles


def test_windows_failed_context_entry_closes_retained_handle(handles):
    channel = Channel()
    windows.pin_peer(channel, PEER)
    retained = windows.retain_peer(channel)
    captured = retained._handle
    handles.alive = False
    with pytest.raises(windows.WindowsBindingError, match="exited"):
        with retained:
            pytest.fail("exited owner entered custody context")
    assert retained._handle is None and handles.closed.count(captured) == 1


@pytest.mark.parametrize("outcome", ["still-open", "consumed", "recycled"])
@pytest.mark.parametrize("error_type", [windows.WindowsBindingError, OSError, KeyboardInterrupt])
def test_windows_failed_close_keeps_disposition_without_retry(monkeypatch, outcome, error_type):
    # These are synthetic handles only. Either native outcome must leave the
    # wrapper unable to use the old integer, even if it now names another object.
    captured = 701
    original, replacement = object(), object()
    state = {"object": original}
    attempts, uses = [], []
    failure = error_type("injected uncertain CloseHandle outcome")
    retained = windows.PeerHandle(captured, PEER, windows._ACTION_ACCESS)

    def close(handle):
        attempts.append(handle)
        assert handle == captured
        if outcome == "consumed":
            state["object"] = None
        elif outcome == "recycled":
            state["object"] = replacement
        raise failure

    def unexpected(*args, **kwargs):
        uses.append((args, kwargs))
        pytest.fail("uncertain handle was used as native authority")

    monkeypatch.setattr(windows, "_close_process", close)
    for name in ("_open_process", "_handle_identity", "_duplicate_process", "_terminate_process"):
        monkeypatch.setattr(windows, name, unexpected)
    with pytest.raises(error_type) as first:
        retained.close()
    assert first.value is failure
    assert retained._handle == captured  # Diagnostic disposition, never retry authority.
    assert retained._close_state == "failed" and retained._close_error is failure
    assert retained.identity == PEER
    expected_object = original if outcome == "still-open" else replacement if outcome == "recycled" else None
    assert state["object"] is expected_object

    for operation in (retained.close, retained.verify, retained._duplicate,
                      lambda: retained.signal(platform.TERM),
                      lambda: windows.signal(retained.token["words"], platform.KILL, authority=retained),
                      retained.__enter__, lambda: retained.__exit__(None, None, None)):
        with pytest.raises(windows.WindowsBindingError, match="close disposition is unresolved") as repeat:
            operation()
        assert repeat.value.__cause__ is failure
    assert attempts == [captured] and uses == []
    assert state["object"] is expected_object
    assert retained._close_error is failure and retained._handle == captured


def test_windows_close_blocks_reentrant_use_before_native_outcome(monkeypatch):
    captured = 702
    retained = windows.PeerHandle(captured, PEER, windows._ACTION_ACCESS)
    failure = windows.WindowsBindingError("injected close failure")
    attempts = []

    def unexpected(*args, **kwargs):
        pytest.fail("close-in-progress handle was used")

    def close(handle):
        attempts.append(handle)
        assert retained._close_state == "closing" and retained._handle == captured
        # RLock permits same-thread reentry; the close state must still refuse it.
        for operation in (retained.close, retained.verify, retained._duplicate,
                          lambda: retained.signal(platform.TERM)):
            with pytest.raises(windows.WindowsBindingError, match="close disposition is unresolved"):
                operation()
        raise failure

    monkeypatch.setattr(windows, "_close_process", close)
    for name in ("_handle_identity", "_duplicate_process", "_terminate_process"):
        monkeypatch.setattr(windows, name, unexpected)
    with pytest.raises(windows.WindowsBindingError) as caught:
        retained.close()
    assert caught.value is failure and attempts == [captured]
    assert retained._close_state == "failed" and retained._close_error is failure


@pytest.mark.parametrize("phase", ["entry", "exit"])
def test_windows_context_cleanup_failure_preserves_primary_error(monkeypatch, phase):
    captured = 703
    retained = windows.PeerHandle(captured, PEER, windows._ACTION_ACCESS)
    primary = windows.WindowsBindingError("original verification failure") if phase == "entry" else RuntimeError("body failure")
    cleanup = windows.WindowsBindingError("native release outcome unresolved")
    attempts = []

    def read(handle):
        assert handle == captured
        if phase == "entry":
            raise primary
        return dict(PEER)

    def close(handle):
        attempts.append(handle)
        raise cleanup

    monkeypatch.setattr(windows, "_handle_identity", read)
    monkeypatch.setattr(windows, "_close_process", close)
    with pytest.raises(windows.WindowsBindingError) as caught:
        with retained:
            assert phase == "exit"
            raise primary
    assert caught.value is cleanup and cleanup.__context__ is primary
    assert retained._close_error is cleanup and retained._close_state == "failed"
    with pytest.raises(windows.WindowsBindingError, match="close disposition is unresolved") as repeat:
        retained.close()
    assert repeat.value.__cause__ is cleanup and cleanup.__context__ is primary
    assert attempts == [captured] and retained._handle == captured


def test_windows_failed_channel_pin_close_still_closes_transport_without_rebinding(monkeypatch):
    captured = 704
    retained = windows.PeerHandle(captured, PEER, windows._ACTION_ACCESS)
    channel = Channel()
    failure = windows.WindowsBindingError("injected channel-pin close failure")
    attempts = []

    def close(handle):
        attempts.append(handle)
        raise failure

    def unexpected(*args, **kwargs):
        pytest.fail("failed channel pin was reopened or reused")

    monkeypatch.setattr(windows, "_close_process", close)
    for name in ("_open_process", "_handle_identity", "_duplicate_process", "_terminate_process"):
        monkeypatch.setattr(windows, name, unexpected)
    monkeypatch.setitem(windows._pins, channel, (retained, (channel.local, channel.remote)))
    with pytest.raises(windows.WindowsBindingError) as first:
        windows._close_channel(channel)
    assert first.value is failure and channel.closed
    assert windows._pins[channel][0] is retained
    for operation in (lambda: windows._close_channel(channel),
                      lambda: windows.pin_peer(channel, PEER),
                      lambda: windows.retain_peer(channel, expected=PEER)):
        with pytest.raises(windows.WindowsBindingError, match="close disposition is unresolved") as repeat:
            operation()
        assert repeat.value.__cause__ is failure
    assert attempts == [captured]
    assert retained._close_state == "failed" and retained._handle == captured


@pytest.fixture
def provisional_case(monkeypatch):
    # Separate synthetic registries deliberately retain uncertain outcomes;
    # the existing handles fixture's no-leak assertion stays unchanged.
    children, cases = [], []

    def make(path, phase, outcome="success", *, primary_type=windows.WindowsBindingError,
             cleanup_type=windows.WindowsBindingError, dispatch=False):
        from runtime_protocol import process_binding

        original_handle, captured = 801, 802
        original, acquired, replacement = object(), object(), object()
        primary = primary_type("injected provisional validation failure")
        cleanup = cleanup_type("injected uncertain provisional close")
        primary_cause, cleanup_cause = RuntimeError("primary cause"), OSError("native close cause")
        primary.__cause__, cleanup.__cause__ = primary_cause, cleanup_cause
        registry = {} if path == "capture" else {original_handle: original}
        case = SimpleNamespace(path=path, phase=phase, outcome=outcome, captured=captured,
                               original_handle=original_handle, original=original,
                               acquired=acquired, replacement=replacement, registry=registry,
                               primary=primary, cleanup=cleanup, primary_cause=primary_cause,
                               cleanup_cause=cleanup_cause, owners=[], attempts=[], reads=[],
                               acquisitions=[], terminations=[], guard_depth=0, child=None,
                               acquiring=False)
        source = windows.PeerHandle(original_handle, PEER, windows._ACTION_ACCESS) if path == "duplicate" else None
        case.source = source
        initialize = windows.PeerHandle.__init__

        def initialize_owner(owner, handle, observed, access):
            initialize(owner, handle, observed, access)
            case.owners.append(owner)

        monkeypatch.setattr(windows.PeerHandle, "__init__", initialize_owner)

        class Guard:
            def __enter__(self):
                case.guard_depth += 1
            def __exit__(self, *_exc):
                case.guard_depth -= 1

        guard = Guard()

        def acquire(kind, value, access=None):
            assert len(case.owners) == 1
            owner = case.owners[0]
            assert owner._handle is None and owner._identity is None and owner._words is None
            # The owner exists before acquisition, but cannot yet act.
            for operation in (owner.verify, owner._duplicate, lambda: owner.signal(platform.TERM)):
                with pytest.raises(windows.WindowsBindingError, match="not bound"):
                    operation()
            if path == "child":
                assert case.guard_depth == 1 and access == windows._ACTION_ACCESS
            elif kind == "duplicate":
                assert access is None
            assert value == (PEER["pid"] if kind == "open" else original_handle)
            case.acquisitions.append((kind, value, access))
            if phase == "acquire":
                raise primary
            registry[captured] = acquired
            return captured

        def opened(pid):
            assert path == "capture", "provisional authority reopened by PID"
            return acquire("open", pid), windows._ACTION_ACCESS

        def duplicate(handle, *, access=None):
            assert path != "capture"
            return acquire("duplicate", handle, access)

        def read(handle):
            assert handle in registry, "queried consumed or recycled authority"
            case.reads.append(handle)
            if handle == original_handle:
                assert registry[handle] is original
                if phase == "source":
                    raise primary
                return dict(PEER)
            if path == "child" and case.acquiring:
                assert case.guard_depth == 1
            assert handle == captured and registry[handle] is acquired
            assert case.owners[0]._handle == captured
            if phase == "identity" or (phase == "verify" and (
                    path == "duplicate" or case.reads.count(captured) == 2)):
                raise primary
            return dict(PEER)

        def close(handle):
            assert handle == captured, "closed the source pin or Popen handle"
            if path == "child" and case.acquiring:
                assert case.guard_depth == 1
            assert case.owners[0]._close_state == "closing"
            case.attempts.append(handle)
            assert len(case.attempts) == 1, "retried an uncertain numeric handle"
            if outcome in ("success", "consumed"):
                registry.pop(handle)
            elif outcome == "recycled":
                registry[handle] = replacement
            if outcome != "success":
                raise cleanup

        def terminate(handle):
            case.terminations.append(handle)
            pytest.fail("provisional or failed owner terminated a process")

        monkeypatch.setattr(windows, "_open_process", opened)
        monkeypatch.setattr(windows, "_duplicate_process", duplicate)
        monkeypatch.setattr(windows, "_handle_identity", read)
        monkeypatch.setattr(windows, "_close_process", close)
        monkeypatch.setattr(windows, "_terminate_process", terminate)
        monkeypatch.setattr(windows, "tcp_peer_pid", lambda channel: PEER["pid"])
        monkeypatch.setattr(platform, "current_user", lambda: PEER["uid"])
        monkeypatch.setattr(platform, "process_identity", lambda *args: pytest.fail("provisional owner reopened a PID"))
        if phase == "token":
            def token(observed):
                assert case.owners[0]._handle == captured
                assert case.owners[0]._words is None
                raise primary
            monkeypatch.setattr(windows, "_identity_token", token)
        if path == "capture":
            assert not dispatch
            case.invoke = lambda: windows._capture_peer(Channel(), PEER)[0]
        elif path == "duplicate":
            channel = Channel()
            if dispatch:
                monkeypatch.setattr(process_binding, "_platform", lambda: "win32")
                monkeypatch.setitem(windows._pins, channel, (source, (channel.local, channel.remote)))
                case.invoke = lambda: process_binding.retain_peer(channel, expected=PEER)
            else:
                case.invoke = lambda: source._duplicate(PEER)
        else:
            assert path == "child"
            # A genuine Popen instance without invoking Popen.__init__ or
            # starting a process. Teardown disables destructor work on all OSes.
            child = subprocess.Popen.__new__(subprocess.Popen)
            child._child_created = False
            children.append(child)
            child.pid, child._handle, child.returncode = PEER["pid"], original_handle, 0
            child._child_created = True
            case.child = child
            if dispatch:
                monkeypatch.setattr(process_binding, "_platform", lambda: "win32")
            provider = process_binding if dispatch else windows
            case.invoke = lambda: provider.retain_child(child, reap_guard=guard, expected=PEER)
        operation = case.invoke

        def invoke():
            case.acquiring = True
            try:
                return operation()
            finally:
                case.acquiring = False

        case.invoke = invoke
        cases.append(case)
        return case

    yield make
    for child in children:
        child._child_created = False
    for case in cases:
        assert case.guard_depth == 0


@pytest.mark.parametrize("path,phase", [
    ("duplicate", "token"), ("duplicate", "verify"),
    ("capture", "identity"), ("capture", "token"), ("capture", "verify"),
    ("child", "identity"), ("child", "token"), ("child", "verify"),
])
def test_windows_provisional_cleanup_success_preserves_primary(provisional_case, path, phase):
    case = provisional_case(path, phase)
    with pytest.raises(windows.WindowsBindingError) as caught:
        case.invoke()
    assert caught.value is case.primary and case.primary.__cause__ is case.primary_cause
    assert case.attempts == [case.captured] and case.captured not in case.registry
    owner, = case.owners
    assert owner._handle is None and owner._close_state == "closed"
    assert owner._close_error is None and owner._close_disposition is None
    assert not hasattr(case.primary, "unresolved_disposition")
    if path != "capture":
        assert case.registry[case.original_handle] is case.original
        assert (case.source if path == "duplicate" else case.child)._handle == case.original_handle
    assert case.terminations == [] and case.guard_depth == 0


@pytest.mark.parametrize("path", ["duplicate", "capture", "child"])
def test_windows_provisional_success_transfers_only_validated_owner(provisional_case, path):
    case = provisional_case(path, None)
    retained = case.invoke()
    assert retained is case.owners[0] and retained.identity == PEER
    assert retained.verify()["pid"] == PEER["pid"]
    assert retained._handle == case.captured and case.attempts == []
    # Successful ownership transfer ends retain_child's acquisition guard.
    retained.close()
    retained.close()
    assert case.attempts == [case.captured] and case.captured not in case.registry
    if path != "capture":
        assert case.registry[case.original_handle] is case.original


@pytest.mark.parametrize("path,phase", [
    ("duplicate", "acquire"), ("capture", "acquire"), ("child", "acquire"),
    ("duplicate", "source"),
])
def test_windows_provisional_refusal_before_acquisition_never_closes(provisional_case, path, phase):
    case = provisional_case(path, phase)
    with pytest.raises(windows.WindowsBindingError) as caught:
        case.invoke()
    assert caught.value is case.primary and case.attempts == []
    assert case.captured not in case.registry and case.terminations == []
    assert not hasattr(case.primary, "unresolved_disposition")
    if phase == "source":
        assert case.owners == [] and case.acquisitions == []
    else:
        assert len(case.owners) == 1 and case.owners[0]._handle is None
    if path != "capture":
        assert case.registry[case.original_handle] is case.original


@pytest.mark.parametrize("path,phase", [
    ("duplicate", "token"), ("duplicate", "verify"),
    ("capture", "identity"), ("capture", "token"), ("capture", "verify"),
    ("child", "identity"), ("child", "token"), ("child", "verify"),
])
@pytest.mark.parametrize("outcome", ["still-open", "consumed", "recycled"])
def test_windows_provisional_cleanup_uncertainty_preserves_errors_without_retry(provisional_case, path, phase, outcome):
    case = provisional_case(path, phase, outcome)
    with pytest.raises(windows.WindowsBindingError, match="possible handle leak") as caught:
        case.invoke()
    error, owner = caught.value, case.owners[0]
    assert error.primary_error is case.primary and error.cleanup_error is case.cleanup
    assert isinstance(error.__cause__, ExceptionGroup)
    assert error.__cause__.exceptions == (case.primary, case.cleanup)
    assert case.primary.__cause__ is case.primary_cause and case.cleanup.__cause__ is case.cleanup_cause
    assert error.unresolved_owner is owner and owner._close_error is case.cleanup
    assert owner._close_state == "failed" and owner._handle == case.captured
    assert dict(error.unresolved_disposition) == {
        "operation": {"duplicate": "PeerHandle._duplicate", "capture": "_capture_peer", "child": "retain_child"}[path],
        "handle_value": case.captured, "access": windows._ACTION_ACCESS,
        "state": "unresolved", "close_attempts": 1, "release_confirmed": False,
        "retry_allowed": False, "possible_leak": True,
    }
    assert case.cleanup.unresolved_disposition is error.unresolved_disposition
    with pytest.raises(TypeError):
        error.unresolved_disposition["retry_allowed"] = True
    before = (list(case.acquisitions), list(case.reads), dict(case.registry))
    for operation in (owner.close, owner.verify, owner._duplicate,
                      lambda: owner.signal(platform.TERM), owner.__enter__,
                      lambda: owner.__exit__(None, None, None)):
        with pytest.raises(windows.WindowsBindingError, match="close disposition is unresolved") as repeat:
            operation()
        assert repeat.value.__cause__ is case.cleanup
        assert repeat.value.unresolved_disposition is error.unresolved_disposition
    assert (case.acquisitions, case.reads, case.registry) == before
    assert case.attempts == [case.captured] and case.terminations == []
    if outcome == "consumed":
        assert case.captured not in case.registry
    else:
        assert case.registry[case.captured] is (case.acquired if outcome == "still-open" else case.replacement)
    if path != "capture":
        assert case.registry[case.original_handle] is case.original
        assert (case.source if path == "duplicate" else case.child)._handle == case.original_handle


@pytest.mark.parametrize("path", ["duplicate", "capture", "child"])
@pytest.mark.parametrize("primary_type,cleanup_type", [
    (KeyboardInterrupt, windows.WindowsBindingError), (SystemExit, windows.WindowsBindingError),
    (windows.WindowsBindingError, KeyboardInterrupt), (windows.WindowsBindingError, SystemExit),
    (KeyboardInterrupt, SystemExit),
])
def test_windows_provisional_cleanup_preserves_cancellation(provisional_case, path, primary_type, cleanup_type):
    case = provisional_case(path, "verify", "consumed", primary_type=primary_type,
                            cleanup_type=cleanup_type, dispatch=path != "capture")
    selected = case.primary if not isinstance(case.primary, Exception) else case.cleanup
    with pytest.raises(type(selected)) as caught:
        case.invoke()
    assert caught.value is selected and not isinstance(selected, Exception)
    assert selected.primary_error is case.primary and selected.cleanup_error is case.cleanup
    assert case.primary.__cause__ is case.primary_cause and case.cleanup.__cause__ is case.cleanup_cause
    assert selected.unresolved_owner is case.owners[0]
    assert selected.unresolved_disposition["possible_leak"] is True
    assert any("primary_error and cleanup_error" in note for note in selected.__notes__)
    assert any(str(case.primary) in note and str(case.cleanup) in note for note in selected.__notes__)
    assert case.attempts == [case.captured] and case.captured not in case.registry
    assert case.terminations == [] and case.guard_depth == 0


@pytest.mark.parametrize("path", ["duplicate", "capture", "child"])
@pytest.mark.parametrize("primary_type", [KeyboardInterrupt, SystemExit])
def test_windows_provisional_cleanup_success_keeps_cancellation(provisional_case, path, primary_type):
    case = provisional_case(path, "verify", primary_type=primary_type, dispatch=path != "capture")
    with pytest.raises(primary_type) as caught:
        case.invoke()
    assert caught.value is case.primary and case.primary.__cause__ is case.primary_cause
    assert case.attempts == [case.captured] and case.captured not in case.registry
    assert not hasattr(case.primary, "unresolved_disposition")
    assert case.owners[0]._close_state == "closed" and case.guard_depth == 0


@pytest.mark.parametrize("path", ["duplicate", "child"])
def test_windows_provisional_cleanup_evidence_survives_dispatcher(provisional_case, path):
    from runtime_protocol import process_binding
    case = provisional_case(path, "verify", "recycled", dispatch=True)
    with pytest.raises(process_binding.ProcessBindingError) as caught:
        case.invoke()
    native = caught.value.__cause__
    assert isinstance(native, windows.WindowsBindingError)
    assert native.primary_error is case.primary and native.cleanup_error is case.cleanup
    assert native.__cause__.exceptions == (case.primary, case.cleanup)
    assert native.unresolved_owner is case.owners[0]
    assert native.unresolved_disposition["handle_value"] == case.captured
    assert native.unresolved_disposition["release_confirmed"] is False
    assert case.primary.__cause__ is case.primary_cause and case.cleanup.__cause__ is case.cleanup_cause
    assert case.registry[case.captured] is case.replacement
    assert case.registry[case.original_handle] is case.original
    assert case.attempts == [case.captured] and case.terminations == []


@pytest.fixture
def post_duplicate_case(provisional_case, monkeypatch):
    """Inject only after a real provider duplicate has passed its own checks."""
    def make(path, phase=None, outcome="success", *, primary_type=windows.WindowsBindingError,
             cleanup_type=windows.WindowsBindingError, race=False, dispatch=False):
        # Construct the competing owner before the acquisition fixture starts
        # tracking this call's provisional owner. Neither is a native handle.
        winner = windows.PeerHandle(803, PEER, windows._ACTION_ACCESS) if race else None
        case = provisional_case("duplicate", None, outcome, primary_type=primary_type,
                                cleanup_type=cleanup_type)
        case.path, case.phase, case.channel = path, phase, Channel()
        case.winner, case.winner_object = winner, object()
        case.close_calls, case.finalizers = [], []
        case.channel_verifications = case.peer_verifications = 0
        case.race_installed, case.verify_hook = False, None
        endpoints = (case.channel.local, case.channel.remote)
        if winner is not None:
            case.registry[803] = case.winner_object

        class Pins(dict):
            def __contains__(self, channel):
                if race and channel is case.channel and not case.race_installed:
                    dict.__setitem__(self, channel, (winner, endpoints))
                    case.race_installed = True
                return super().__contains__(channel)

            def __setitem__(self, channel, value):
                if channel is case.channel and case.phase == "install-before":
                    raise case.primary
                super().__setitem__(channel, value)
                if channel is case.channel and case.phase == "install-after":
                    raise case.primary

        case.pins = Pins()
        if path == "retain":
            dict.__setitem__(case.pins, case.channel, (case.source, endpoints))
        monkeypatch.setattr(windows, "_pins", case.pins)
        read, close = windows._handle_identity, windows.PeerHandle.close
        get_endpoints, peer_verify = windows._endpoints, windows.PeerHandle.verify
        channel_verify = windows.verify_peer

        def read_identity(handle):
            if winner is not None and handle == 803:
                assert case.registry[handle] is case.winner_object
                return dict(PEER)
            return read(handle)

        def close_owner(owner, *, primary_error=None, operation="PeerHandle.close"):
            case.close_calls.append((owner, primary_error, operation))
            return close(owner, primary_error=primary_error, operation=operation)

        def endpoint(channel):
            if channel is case.channel and case.phase == "endpoints":
                raise case.primary
            return get_endpoints(channel)

        def tcp_pid(channel):
            if channel is case.channel and case.phase == "pid-query":
                raise case.primary
            return PEER["pid"] + (channel is case.channel and case.phase == "pid-mismatch")

        def verify_owner(owner, expected=None):
            if owner._handle == case.captured:
                case.peer_verifications += 1
                if case.phase == "peer-verify" and case.peer_verifications == 2:
                    raise case.primary
            return peer_verify(owner, expected)

        def verify_channel(channel, expected=None):
            if channel is case.channel:
                case.channel_verifications += 1
                if case.verify_hook is not None:
                    case.verify_hook()
            observed = channel_verify(channel, expected)
            if channel is case.channel and (
                    case.phase in ("final-verify", "winner-verify")
                    or (case.phase == "retain-verify" and case.channel_verifications == 2)):
                raise case.primary
            return observed

        def finalize(channel, callback):
            assert channel is case.channel
            finalizer = SimpleNamespace(alive=True)

            def invoke():
                if finalizer.alive:
                    finalizer.alive = False
                    return callback()

            finalizer.invoke = invoke
            case.finalizers.append(finalizer)
            if case.phase == "finalizer":
                # Even a partially registered callback must not re-close an
                # owner whose explicit error cleanup has already run.
                raise case.primary
            return finalizer

        monkeypatch.setattr(windows, "_handle_identity", read_identity)
        monkeypatch.setattr(windows.PeerHandle, "close", close_owner)
        monkeypatch.setattr(windows, "_endpoints", endpoint)
        monkeypatch.setattr(windows, "tcp_peer_pid", tcp_pid)
        monkeypatch.setattr(windows.PeerHandle, "verify", verify_owner)
        monkeypatch.setattr(windows, "verify_peer", verify_channel)
        monkeypatch.setattr(windows, "weakref", SimpleNamespace(finalize=finalize))
        if path == "pin":
            assert not dispatch
            case.invoke = lambda: windows.pin_peer(case.channel, PEER, authority=case.source)
        else:
            assert path == "retain" and not race
            from runtime_protocol import process_binding
            if dispatch:
                monkeypatch.setattr(process_binding, "_platform", lambda: "win32")
            provider = process_binding if dispatch else windows
            case.invoke = lambda: provider.retain_peer(case.channel, expected=PEER)
        return case
    return make


def _assert_post_duplicate_disposition(case, error, operation, *, uncertain):
    owner, = case.owners
    assert case.attempts == [case.captured] and case.terminations == []
    assert case.registry[case.original_handle] is case.original
    assert case.source._handle == case.original_handle and case.source._close_state == "open"
    assert case.primary.__cause__ is case.primary_cause
    assert case.cleanup.__cause__ is case.cleanup_cause
    if uncertain:
        assert error.primary_error is case.primary and error.cleanup_error is case.cleanup
        assert error.unresolved_owner is owner and owner._close_error is case.cleanup
        assert owner._close_state == "failed" and owner._handle == case.captured
        assert dict(error.unresolved_disposition) == {
            "operation": operation, "handle_value": case.captured, "access": windows._ACTION_ACCESS,
            "state": "unresolved", "close_attempts": 1, "release_confirmed": False,
            "retry_allowed": False, "possible_leak": True,
        }
        assert case.cleanup.unresolved_disposition is error.unresolved_disposition
        if isinstance(case.primary, Exception) and isinstance(case.cleanup, Exception):
            assert isinstance(error, windows.WindowsBindingError)
            assert error.__cause__.exceptions == (case.primary, case.cleanup)
        else:
            selected = case.primary if not isinstance(case.primary, Exception) else case.cleanup
            assert error is selected
            assert any(str(case.primary) in note and str(case.cleanup) in note for note in error.__notes__)
        if case.outcome == "consumed":
            assert case.captured not in case.registry
        else:
            assert case.registry[case.captured] is (case.acquired if case.outcome == "still-open" else case.replacement)
    else:
        assert error is case.primary and not hasattr(error, "unresolved_disposition")
        assert owner._handle is None and owner._close_state == "closed"
        assert case.captured not in case.registry
    before = (list(case.acquisitions), list(case.reads), dict(case.registry), list(case.close_calls))
    if uncertain:
        for operation in (owner.verify, owner._duplicate, lambda: owner.signal(platform.TERM)):
            with pytest.raises(windows.WindowsBindingError, match="close disposition is unresolved") as caught:
                operation()
            assert caught.value.__cause__ is case.cleanup
            assert caught.value.unresolved_disposition is error.unresolved_disposition
    for finalizer in case.finalizers:
        finalizer.invoke()
        finalizer.invoke()
        assert not finalizer.alive
    assert (case.acquisitions, case.reads, case.registry, case.close_calls) == before
    # A published failed/closed owner remains a refusal tombstone. Retrying
    # this channel must not reopen a PID or acquire replacement authority.
    case.phase = None
    if case.pins.get(case.channel, (None,))[0] is owner:
        for operation in (lambda: windows.pin_peer(case.channel, PEER, authority=case.source),
                          lambda: windows.verify_peer(case.channel, PEER)):
            with pytest.raises(windows.WindowsBindingError) as caught:
                operation()
            if uncertain:
                assert caught.value.unresolved_disposition is error.unresolved_disposition
        assert case.pins[case.channel][0] is owner
        assert (case.acquisitions, case.reads, case.registry, case.close_calls) == before
    if case.path == "retain":
        assert case.pins[case.channel][0] is case.source
        assert windows.verify_peer(case.channel, PEER) == PEER


@pytest.mark.parametrize("path,phase,operation", [
    ("pin", "endpoints", "pin_peer.validate"), ("pin", "pid-query", "pin_peer.validate"),
    ("pin", "peer-verify", "pin_peer.validate"), ("pin", "install-before", "pin_peer.install"),
    ("pin", "install-after", "pin_peer.install"), ("pin", "finalizer", "pin_peer.install"),
    ("pin", "final-verify", "pin_peer.install"), ("retain", "retain-verify", "retain_peer"),
])
@pytest.mark.parametrize("primary_type", [windows.WindowsBindingError, KeyboardInterrupt, SystemExit])
def test_windows_post_duplicate_cleanup_success_keeps_primary(post_duplicate_case, path, phase, operation, primary_type):
    from runtime_protocol import process_binding
    case = post_duplicate_case(path, phase, primary_type=primary_type, dispatch=path == "retain")
    wrapped = path == "retain" and isinstance(case.primary, Exception)
    with pytest.raises(process_binding.ProcessBindingError if wrapped else primary_type) as caught:
        case.invoke()
    error = caught.value.__cause__ if wrapped else caught.value
    assert case.close_calls == [(case.owners[0], case.primary, operation)]
    _assert_post_duplicate_disposition(case, error, operation, uncertain=False)


@pytest.mark.parametrize("path,phase,operation", [
    ("pin", "endpoints", "pin_peer.validate"), ("pin", "pid-query", "pin_peer.validate"),
    ("pin", "peer-verify", "pin_peer.validate"), ("pin", "install-before", "pin_peer.install"),
    ("pin", "install-after", "pin_peer.install"), ("pin", "finalizer", "pin_peer.install"),
    ("pin", "final-verify", "pin_peer.install"), ("retain", "retain-verify", "retain_peer"),
])
@pytest.mark.parametrize("outcome", ["still-open", "consumed", "recycled"])
def test_windows_post_duplicate_uncertainty_preserves_both_errors(post_duplicate_case, path, phase, operation, outcome):
    from runtime_protocol import process_binding
    case = post_duplicate_case(path, phase, outcome, dispatch=path == "retain")
    with pytest.raises(process_binding.ProcessBindingError if path == "retain" else windows.WindowsBindingError) as caught:
        case.invoke()
    error = caught.value.__cause__ if path == "retain" else caught.value
    assert case.close_calls == [(case.owners[0], case.primary, operation)]
    _assert_post_duplicate_disposition(case, error, operation, uncertain=True)


@pytest.mark.parametrize("path,phase,operation", [
    ("pin", "peer-verify", "pin_peer.validate"), ("pin", "final-verify", "pin_peer.install"),
    ("retain", "retain-verify", "retain_peer"),
])
@pytest.mark.parametrize("primary_type,cleanup_type", [
    (KeyboardInterrupt, windows.WindowsBindingError), (SystemExit, windows.WindowsBindingError),
    (windows.WindowsBindingError, KeyboardInterrupt), (windows.WindowsBindingError, SystemExit),
    (KeyboardInterrupt, SystemExit),
])
def test_windows_post_duplicate_uncertainty_keeps_cancellation(post_duplicate_case, path, phase, operation,
                                                             primary_type, cleanup_type):
    case = post_duplicate_case(path, phase, "recycled", primary_type=primary_type,
                               cleanup_type=cleanup_type, dispatch=path == "retain")
    selected = case.primary if not isinstance(case.primary, Exception) else case.cleanup
    with pytest.raises(type(selected)) as caught:
        case.invoke()
    assert caught.value is selected and case.close_calls == [(case.owners[0], case.primary, operation)]
    _assert_post_duplicate_disposition(case, caught.value, operation, uncertain=True)


@pytest.mark.parametrize("outcome", ["success", "still-open", "consumed", "recycled"])
def test_windows_pin_post_duplicate_pid_mismatch_retains_primary(post_duplicate_case, outcome):
    case = post_duplicate_case("pin", "pid-mismatch", outcome)
    with pytest.raises(windows.WindowsBindingError) as caught:
        case.invoke()
    owner, primary, operation = case.close_calls[0]
    assert len(case.close_calls) == 1 and owner is case.owners[0] and operation == "pin_peer.validate"
    assert isinstance(primary, windows.WindowsBindingError) and "incarnation changed" in str(primary)
    assert case.channel not in case.pins and case.channel_verifications == 0
    case.primary, case.primary_cause = primary, primary.__cause__
    _assert_post_duplicate_disposition(case, caught.value, operation, uncertain=outcome != "success")


@pytest.mark.parametrize("path,cleanup", [("pin", "explicit"), ("pin", "finalizer"), ("retain", "explicit")])
def test_windows_post_duplicate_success_preserves_independent_owners(post_duplicate_case, path, cleanup):
    case = post_duplicate_case(path, dispatch=path == "retain")
    result = case.invoke()
    owner, = case.owners
    assert result == PEER if path == "pin" else result is owner
    assert owner.verify(PEER)["pid"] == PEER["pid"] and case.attempts == []
    if cleanup == "explicit":
        owner.close()
    for finalizer in case.finalizers:
        finalizer.invoke()
        finalizer.invoke()
    assert case.attempts == [case.captured] and case.captured not in case.registry
    assert len(case.close_calls) == 1 and case.close_calls[0][0] is owner
    assert owner._close_state == "closed" and owner._handle is None
    assert case.source.verify(PEER)["pid"] == PEER["pid"]
    assert case.source._handle == case.original_handle and case.registry[case.original_handle] is case.original
    if path == "retain":
        assert windows.verify_peer(case.channel, PEER) == PEER and case.finalizers == []


@pytest.mark.parametrize("outcome", ["success", "still-open", "consumed", "recycled"])
@pytest.mark.parametrize("cleanup_type", [windows.WindowsBindingError, OSError, KeyboardInterrupt, SystemExit])
def test_windows_pin_race_loser_close_runs_once_and_preserves_winner(post_duplicate_case, outcome, cleanup_type):
    case = post_duplicate_case("pin", outcome=outcome, cleanup_type=cleanup_type, race=True)
    if outcome == "success":
        assert case.invoke() == PEER
        assert case.channel_verifications == 1
    else:
        with pytest.raises(cleanup_type) as caught:
            case.invoke()
        assert caught.value is case.cleanup and case.cleanup.__cause__ is case.cleanup_cause
        assert case.channel_verifications == 0
        assert caught.value.unresolved_owner is case.owners[0]
        assert caught.value.unresolved_disposition["operation"] == "pin_peer.race_loser"
        assert caught.value.unresolved_disposition["possible_leak"] is True
        assert caught.value.unresolved_disposition["retry_allowed"] is False
        before = (list(case.reads), dict(case.registry), list(case.acquisitions))
        for operation in (case.owners[0].verify, case.owners[0]._duplicate,
                          lambda: case.owners[0].signal(platform.TERM)):
            with pytest.raises(windows.WindowsBindingError, match="close disposition is unresolved"):
                operation()
        assert (case.reads, case.registry, case.acquisitions) == before
    assert case.close_calls == [(case.owners[0], None, "pin_peer.race_loser")]
    assert case.attempts == [case.captured] and case.finalizers == [] and case.terminations == []
    if outcome in ("success", "consumed"):
        assert case.captured not in case.registry
    else:
        assert case.registry[case.captured] is (case.acquired if outcome == "still-open" else case.replacement)
    assert case.pins[case.channel][0] is case.winner
    assert case.winner.verify(PEER)["pid"] == PEER["pid"] and case.winner._handle == 803
    assert case.registry[803] is case.winner_object and case.winner._close_state == "open"
    assert case.source.verify(PEER)["pid"] == PEER["pid"]


@pytest.mark.parametrize("primary_type", [windows.WindowsBindingError, KeyboardInterrupt, SystemExit])
def test_windows_pin_winner_verification_failure_never_recloses_loser(post_duplicate_case, primary_type):
    case = post_duplicate_case("pin", "winner-verify", primary_type=primary_type, race=True)
    with pytest.raises(primary_type) as caught:
        case.invoke()
    assert caught.value is case.primary and caught.value.__cause__ is case.primary_cause
    assert case.close_calls == [(case.owners[0], None, "pin_peer.race_loser")]
    assert case.attempts == [case.captured] and case.captured not in case.registry
    assert case.channel_verifications == 1 and case.finalizers == []
    assert case.pins[case.channel][0] is case.winner and case.winner._close_state == "open"
    assert case.winner.verify(PEER)["pid"] == PEER["pid"]
    assert case.registry[case.original_handle] is case.original


@pytest.mark.parametrize("outcome", ["success", "recycled"])
def test_windows_pin_publication_serializes_cleanup_with_channel_close(post_duplicate_case, outcome):
    case = post_duplicate_case("pin", "final-verify", outcome, primary_type=KeyboardInterrupt)
    entered, release, closing, closed = (threading.Event() for _ in range(4))
    errors, close_errors = [], []

    def pause_verification():
        assert case.pins[case.channel][0] is case.owners[0]
        entered.set()
        assert release.wait(5)

    def install():
        try:
            case.invoke()
        except BaseException as exc:
            errors.append(exc)

    def close_channel():
        closing.set()
        try:
            windows._close_channel_pin(case.channel)
        except BaseException as exc:
            close_errors.append(exc)
        finally:
            closed.set()

    case.verify_hook = pause_verification
    installer, closer = threading.Thread(target=install), threading.Thread(target=close_channel)
    try:
        installer.start()
        assert entered.wait(5)
        closer.start()
        assert closing.wait(5) and not closed.wait(0.05)
        assert case.attempts == [] and case.owners[0]._close_state == "open"
    finally:
        release.set()
        installer.join(5)
        if closer.ident is not None:
            closer.join(5)
    assert not installer.is_alive() and not closer.is_alive()
    assert errors == [case.primary] and len(case.close_calls) == 2
    if outcome == "success":
        assert close_errors == []
    else:
        assert len(close_errors) == 1 and close_errors[0].__cause__ is case.cleanup
        assert close_errors[0].unresolved_disposition is errors[0].unresolved_disposition
    case.verify_hook = None
    _assert_post_duplicate_disposition(case, errors[0], "pin_peer.install", uncertain=outcome != "success")


@pytest.mark.parametrize("phase", ["peer-verify", "final-verify"])
@pytest.mark.parametrize("outcome", ["still-open", "consumed", "recycled"])
@pytest.mark.parametrize("primary_type", [windows.WindowsBindingError, KeyboardInterrupt])
def test_windows_listener_post_duplicate_uncertainty_refuses_before_ack(post_duplicate_case, monkeypatch,
                                                                      phase, outcome, primary_type):
    from tests.test_windows_worker_handoff import Channel as HandoffChannel, _listener
    case = post_duplicate_case("pin", phase, outcome, primary_type=primary_type)
    rogue, child = HandoffChannel(b"a" * 64), HandoffChannel(b"a" * 64)
    case.channel = rogue
    listener = _listener(rogue, child)
    pin = windows.pin_peer
    monkeypatch.setattr(windows, "pin_peer", lambda channel, expected: pin(channel, expected, authority=case.source))
    try:
        with pytest.raises(primary_type) as caught:
            listener.accept(PEER)
        error = caught.value
        if phase == "final-verify":
            native = error.transport_primary_error
            assert error.transport_cleanup_error.__cause__ is case.cleanup
            assert len(case.close_calls) == 2  # Explicit close plus a refused transport cleanup.
        else:
            native = error
            assert len(case.close_calls) == 1
        if primary_type is KeyboardInterrupt:
            assert error is case.primary
        assert native.primary_error is case.primary and native.cleanup_error is case.cleanup
        assert native.unresolved_owner is case.owners[0]
        assert native.unresolved_disposition["possible_leak"] is True
        assert native.unresolved_disposition["retry_allowed"] is False
        assert case.primary.__cause__ is case.primary_cause and case.cleanup.__cause__ is case.cleanup_cause
        assert case.attempts == [case.captured] and len(case.acquisitions) == 1
        assert rogue.closed and not rogue.sent and not child.closed and not child.sent
        assert not listener.used and bytes(child.data) == b"a" * 64
        assert case.registry[case.original_handle] is case.original
        before = list(case.close_calls)
        for finalizer in case.finalizers:
            finalizer.invoke()
        assert case.close_calls == before and case.attempts == [case.captured]
    finally:
        listener.close()


def test_windows_listener_pin_validation_with_successful_cleanup_retries(handles, monkeypatch):
    from tests.test_windows_worker_handoff import Channel as HandoffChannel, _listener
    rogue, child = HandoffChannel(b"a" * 64), HandoffChannel(b"a" * 64)
    listener = _listener(rogue, child)
    verify = windows.verify_peer
    refusal = windows.WindowsBindingError("ordinary pin validation refusal")

    def verify_channel(channel, expected=None):
        observed = verify(channel, expected)
        if channel is rogue:
            raise refusal
        return observed

    monkeypatch.setattr(windows, "verify_peer", verify_channel)
    try:
        assert listener.accept(PEER) is child
        assert rogue.closed and not rogue.sent and child.sent == b"\x01" and listener.used
        assert not hasattr(refusal, "unresolved_disposition")
        assert handles.opened == [PEER["pid"], PEER["pid"]] and handles.closed == [101]
    finally:
        windows._close_channel(child)
        listener.close()
    assert handles.closed == [101, 102] and not handles.handles and child.closed


@pytest.fixture
def provisional_listener_case(monkeypatch):
    def make(phase, outcome, *, primary_type=windows.WindowsBindingError,
             cleanup_type=windows.WindowsBindingError, transport_type=None):
        from tests.test_windows_worker_handoff import _mock_windows_role_broker

        case = _mock_windows_role_broker(monkeypatch, provider="windows")
        case.primary = primary_type("listener provisional identity failure")
        case.cleanup_error = cleanup_type("listener uncertain native close")
        case.primary_cause, case.cleanup_cause = RuntimeError("primary cause"), OSError("close cause")
        case.primary.__cause__ = case.primary_cause
        case.cleanup_error.__cause__ = case.cleanup_cause
        case.transport_error = transport_type("transport cleanup failure") if transport_type else None
        case.captured = 803
        case.acquired, case.replacement = object(), object()
        case.registry, case.opened, case.attempts = {}, [], []

        def opened(pid):
            case.opened.append(pid)
            assert case.opened == [PEER["pid"]], "listener continued after unresolved cleanup"
            case.registry[case.captured] = case.acquired
            return case.captured, windows._ACTION_ACCESS

        def read(handle):
            assert handle == case.captured and case.registry[handle] is case.acquired
            if phase == "identity":
                raise case.primary
            return dict(PEER)

        def close(handle):
            case.attempts.append(handle)
            assert case.attempts == [case.captured], "listener retried an uncertain handle"
            if outcome == "consumed":
                case.registry.pop(handle)
            elif outcome == "recycled":
                case.registry[handle] = case.replacement
            raise case.cleanup_error

        def unexpected(*args, **kwargs):
            pytest.fail("failed listener capture obtained further native authority")

        monkeypatch.setattr(windows, "_open_process", opened)
        monkeypatch.setattr(windows, "_handle_identity", read)
        monkeypatch.setattr(windows, "_close_process", close)
        monkeypatch.setattr(windows, "_duplicate_process", unexpected)
        monkeypatch.setattr(windows, "_terminate_process", unexpected)
        monkeypatch.setattr(windows, "tcp_peer_pid", lambda channel: PEER["pid"])
        monkeypatch.setattr(platform, "current_user", lambda: PEER["uid"])
        if case.transport_error is not None:
            def close_transport():
                case.rogue.closed = True
                raise case.transport_error
            case.rogue.close = close_transport
        return case

    return make


@pytest.mark.parametrize("phase", ["identity", "observation-close"])
@pytest.mark.parametrize("outcome", ["still-open", "consumed", "recycled"])
@pytest.mark.parametrize("transport_failure", [False, True])
def test_windows_listener_unresolved_capture_refuses_before_ack(provisional_listener_case, phase, outcome, transport_failure):
    case = provisional_listener_case(phase, outcome, transport_type=OSError if transport_failure else None)
    broker = case.broker
    try:
        broker._serve()
        error = broker.error
        assert isinstance(error, windows.WindowsBindingError)
        native_error = error.transport_primary_error if transport_failure else error
        if transport_failure:
            assert error.transport_cleanup_error is case.transport_error
            assert error.__cause__.exceptions == (native_error, case.transport_error)
        if phase == "identity":
            assert native_error.primary_error is case.primary
            assert native_error.cleanup_error is case.cleanup_error
            assert native_error.__cause__.exceptions == (case.primary, case.cleanup_error)
        else:
            # observe_peer's no-argument close must also be terminal, while
            # preserving the exact first close exception.
            assert native_error is case.cleanup_error
        assert case.primary.__cause__ is case.primary_cause
        assert case.cleanup_error.__cause__ is case.cleanup_cause
        assert error.unresolved_disposition["possible_leak"] is True
        assert error.unresolved_disposition["release_confirmed"] is False
        assert native_error.unresolved_owner._close_state == "failed"
        assert case.attempts == [case.captured] and case.opened == [PEER["pid"]]
        assert case.rogue.closed and not case.rogue.sent
        assert not case.child.closed and not case.child.sent
        assert not broker.listener.used and broker.listener.socket.closed
        assert broker.registration is None and broker.ack is None
        assert broker.state == "accepting" and broker._ready.is_set()
        assert broker._native_peer is None and broker._close_native_peer is None
        assert not broker._post_exec_authority_validated
        assert case.captures == [] and case.provider_calls == [] and case.events == []
        assert case.cleanup == ["unlink", "rmdir", "scope"]
        if outcome == "consumed":
            assert case.captured not in case.registry
        else:
            assert case.registry[case.captured] is (case.acquired if outcome == "still-open" else case.replacement)
    finally:
        broker.close()
    assert case.attempts == [case.captured] and case.cleanup[-1] == "actor"


@pytest.mark.parametrize("cancellation", ["primary", "close", "transport"])
def test_windows_listener_cleanup_keeps_cancellation_and_prior_failures(provisional_listener_case, cancellation):
    case = provisional_listener_case(
        "identity", "consumed",
        primary_type=KeyboardInterrupt if cancellation == "primary" else windows.WindowsBindingError,
        cleanup_type=SystemExit if cancellation == "close" else windows.WindowsBindingError,
        transport_type=KeyboardInterrupt if cancellation == "transport" else OSError,
    )
    selected = {"primary": case.primary, "close": case.cleanup_error, "transport": case.transport_error}[cancellation]
    try:
        case.broker._serve()
        error = case.broker.error
        assert error is selected and not isinstance(error, Exception)
        assert error.transport_cleanup_error is case.transport_error
        native_error = error.transport_primary_error
        assert native_error.primary_error is case.primary
        assert native_error.cleanup_error is case.cleanup_error
        assert case.primary.__cause__ is case.primary_cause
        assert case.cleanup_error.__cause__ is case.cleanup_cause
        assert error.unresolved_disposition["retry_allowed"] is False
        assert any(str(native_error) in note and str(case.transport_error) in note for note in error.__notes__)
        assert case.attempts == [case.captured] and case.captured not in case.registry
        assert case.rogue.closed and not case.rogue.sent and not case.child.sent and not case.child.closed
        assert not case.broker.listener.used and case.broker.ack is None and case.broker.registration is None
    finally:
        case.broker.close()
    assert case.attempts == [case.captured]


def test_windows_listener_capture_refusal_with_successful_cleanup_retries(monkeypatch):
    from tests.test_windows_worker_handoff import Channel as HandoffChannel, _listener

    handles, opened, closed = {}, [], []
    sequence = iter((804, 805))
    refusal = windows.WindowsBindingError("ordinary capture refusal")
    rogue, child = HandoffChannel(b"b" * 64), HandoffChannel(b"a" * 64)
    listener = _listener(rogue, child)

    def open_process(pid):
        handle = next(sequence)
        opened.append(handle)
        handles[handle] = dict(PEER)
        return handle, windows._ACTION_ACCESS

    def read(handle):
        if handle == 804:
            raise refusal
        return dict(handles[handle])

    def close(handle):
        assert handle in handles, "successful capture cleanup closed twice"
        handles.pop(handle)
        closed.append(handle)

    monkeypatch.setattr(windows, "_open_process", open_process)
    monkeypatch.setattr(windows, "_handle_identity", read)
    monkeypatch.setattr(windows, "_close_process", close)
    monkeypatch.setattr(windows, "tcp_peer_pid", lambda channel: PEER["pid"])
    monkeypatch.setattr(platform, "current_user", lambda: PEER["uid"])
    try:
        assert listener.accept() is child
        assert rogue.closed and not rogue.sent
        assert child.sent == b"\x01" and listener.used
        assert opened == [804, 805] and closed == [804]
        assert not hasattr(refusal, "unresolved_disposition")
    finally:
        windows._close_channel(child)
        listener.close()
    assert closed == [804, 805] and not handles and child.closed


def test_windows_close_is_serialized_with_verification_and_termination(handles, monkeypatch):
    channel = Channel()
    windows.pin_peer(channel, PEER)
    retained = windows.retain_peer(channel)
    captured = retained._handle
    entered, release, closed = threading.Event(), threading.Event(), threading.Event()
    errors = []
    def terminate(handle):
        assert handle == captured and handle in handles.handles
        entered.set()
        assert release.wait(5)
        assert handle in handles.handles
        handles.terminated.append(handle)
    monkeypatch.setattr(windows, "_terminate_process", terminate)
    def signal():
        try: retained.signal(platform.TERM)
        except BaseException as exc: errors.append(exc)
    def close():
        try: retained.close()
        except BaseException as exc: errors.append(exc)
        finally: closed.set()
    actor, closer = threading.Thread(target=signal), threading.Thread(target=close)
    try:
        actor.start()
        assert entered.wait(5)
        closer.start()
        assert not closed.wait(0.05)
        assert captured in handles.handles
    finally:
        release.set()
        actor.join(5)
        if closer.ident is not None: closer.join(5)
        retained.close()
    assert not actor.is_alive() and not closer.is_alive() and not errors
    assert handles.terminated == [captured] and handles.closed.count(captured) == 1


@pytest.mark.parametrize("failure", [None, "exit", "endpoint", "unbound", "construct", "inherit"])
def test_windows_inherited_adoption_uses_original_handle_and_releases_it(handles, monkeypatch, failure):
    bootstrap = Channel()
    windows.pin_peer(bootstrap, PEER)
    original = windows.retain_peer(bootstrap)
    original_handle = original._handle
    windows._close_channel(bootstrap)
    inherited = Channel()
    monkeypatch.setattr(windows.socket, "socket", lambda *, fileno: inherited)
    def fail(*args, **kwargs):
        raise OSError("native socket failure")
    if failure == "construct": monkeypatch.setattr(windows.socket, "socket", fail)
    if failure == "inherit": inherited.set_inheritable = fail
    monkeypatch.setattr(windows, "_inherited_peer", None if failure == "unbound" else original)
    monkeypatch.setattr(windows, "_inherited_owner", dict(PEER))
    endpoint = (inherited.local, inherited.remote)
    monkeypatch.setattr(windows, "_inherited_sockets", {901: endpoint if failure != "endpoint" else ()})
    if failure == "exit": handles.alive = False
    try:
        if failure is None:
            assert windows.adopt_socket(901) is inherited
            assert windows.verify_peer(inherited) == PEER
        else:
            error = OSError if failure in ("construct", "inherit") else windows.ConflictError
            with pytest.raises(error):
                windows.adopt_socket(901)
            assert inherited.closed == (failure != "construct")
        assert windows._inherited_peer is None and not windows._inherited_sockets
        if failure != "unbound": assert original_handle in handles.closed
        assert handles.opened == [PEER["pid"]]
    finally:
        original.close()
        windows._close_channel(inherited)


def test_windows_failed_worker_module_entry_releases_pending_owner_handle(handles, monkeypatch):
    bootstrap, inherited = Channel(), Channel()
    bootstrap.sendall = lambda data: None
    inherited.detach = lambda: 901
    windows.pin_peer(bootstrap, PEER)
    monkeypatch.setattr(windows, "connect", lambda *args, **kwargs: bootstrap)
    monkeypatch.setattr(windows.socket, "socket", lambda *, fileno: inherited)
    monkeypatch.setitem(sys.modules, "msvcrt", SimpleNamespace())
    monkeypatch.setattr(os, "set_handle_inheritable", lambda *args: None, raising=False)
    monkeypatch.setattr(windows, "_inherited_peer", None)
    monkeypatch.setattr(windows, "_inherited_owner", None)
    monkeypatch.setattr(windows, "_inherited_sockets", {})
    monkeypatch.setenv("ASTRID_RUNTIME_WORKER_BOOTSTRAP", json.dumps({
        "endpoint": "fixture", "files": {}, "sockets": [901], "argv": [],
    }))
    def fail(argv):
        assert windows._inherited_peer is not None and 901 in windows._inherited_sockets
        raise RuntimeError("worker entry failed")
    monkeypatch.setattr(windows, "enter_module", fail)
    with pytest.raises(RuntimeError, match="worker entry failed"):
        windows.run_worker()
    assert bootstrap.closed and not handles.handles
    assert windows._inherited_peer is None and not windows._inherited_sockets


def _native_process(command="import time; time.sleep(60)", *arguments):
    return subprocess.Popen([windows.python_executable(sys.executable), "-u", "-c", command, *arguments],
                            cwd=Path(__file__).resolve().parents[1],
                            stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)


def _reap(child):
    if child.poll() is None:
        child.kill()
    child.communicate(timeout=10)


@pytest.fixture
def native_child():
    child = _native_process()
    try:
        yield child
    finally:
        _reap(child)


_CONNECTING_CHILD = r'''
import struct, sys, time
from runtime_protocol import windows_handoff as windows
channel = windows.connect(sys.argv[1], timeout=10)
try:
    channel.sendall(b"R")
    command = channel.recv(1)
    if command == b"S":
        shared = channel.share(int(sys.argv[2]))
        channel.sendall(struct.pack("!I", len(shared)) + shared)
        channel.recv(1)
    elif not command:
        # Closing the transport must not revoke a separately retained process
        # handle. Stay alive so the parent can prove allowed action afterward.
        time.sleep(60)
finally:
    channel.close()
'''


@pytest.fixture
def native_channel():
    listener = windows.Listener(timeout=10)
    child = channel = None
    try:
        child = _native_process(_CONNECTING_CHILD, listener.endpoint, str(os.getpid()))
        expected = platform.handoff_child_identity(child)
        channel = listener.accept(expected)
        assert windows.read_exact(channel, 1, deadline=time.monotonic() + 10) == b"R"
        yield channel, child, windows.identity(expected)
    finally:
        if channel is not None: channel.close()
        listener.close()
        if child is not None: _reap(child)


def _no_reopen(monkeypatch):
    monkeypatch.setattr(windows, "_open_process", lambda pid: pytest.fail("retained operation opened PID"))
    monkeypatch.setattr(platform, "process_identity", lambda *args, **kwargs: pytest.fail("retained operation observed PID"))
    monkeypatch.setattr(platform, "handoff_token", lambda *args: pytest.fail("retained operation reopened token"))


@requires_windows_process_and_lock_apis
def test_windows_native_self_and_child_birth_match_captured_handles(native_child, monkeypatch):
    observed_self = windows.identity(platform.process_identity(os.getpid()))
    handle, access = windows._open_process(os.getpid())
    with windows.PeerHandle(handle, windows._handle_identity(handle), access) as self_peer:
        assert self_peer.identity == observed_self
        assert self_peer.token["words"] == platform.handoff_token(os.getpid())["words"]
    expected = windows.identity(platform.handoff_child_identity(native_child))
    original = int(native_child._handle)
    with windows.retain_child(native_child, reap_guard=threading.RLock(), expected=expected) as retained:
        assert retained._handle != original
        assert not os.get_handle_inheritable(retained._handle)
        assert retained.identity == expected
        assert retained.token["words"] == platform.handoff_token(native_child.pid)["words"]
        _no_reopen(monkeypatch)
        assert retained.verify()["pid"] == native_child.pid
    assert platform._windows_process_active(original), "closing duplicate closed Popen's handle"


@requires_windows_process_and_lock_apis
def test_windows_native_retained_peer_outlives_channel_and_terminates_owned_child(native_channel, monkeypatch):
    channel, child, expected = native_channel
    with windows.retain_peer(channel, expected=expected) as retained:
        _no_reopen(monkeypatch)
        assert windows.peer_token(channel) == retained.token
        # Keep the channel object referenced: pin cleanup must occur on close,
        # independently of Python collection and independent retained authority.
        pin = windows._pins[channel][0]
        channel.close()
        assert pin._handle is None and retained._handle is not None
        assert retained.verify(expected)["pid"] == child.pid
        windows.signal(retained.token["words"], platform.TERM, authority=retained)
        child.wait(timeout=10)
        with pytest.raises(windows.WindowsBindingError, match="exited"):
            retained.verify()
    retained.close()
    with pytest.raises(windows.WindowsBindingError, match="closed"):
        retained.signal(platform.KILL)


@requires_windows_process_and_lock_apis
def test_windows_native_signal_refusals_leave_original_child_alive(native_child, monkeypatch):
    with windows.retain_child(native_child, reap_guard=threading.RLock()) as retained:
        _no_reopen(monkeypatch)
        for signum in (0, False, True, -1, 2, 10):
            with pytest.raises(windows.WindowsBindingError, match="outside the admitted set"):
                windows.signal(retained.token["words"], signum, authority=retained)
        for field, value in (("pid", native_child.pid + 1), ("uid", retained.identity["uid"] ^ 1),
                             ("birth_id", "windows-creation:1")):
            wrong = {**retained.identity, field: value}
            with pytest.raises(windows.WindowsBindingError, match="incarnation"):
                retained.verify(wrong)
            with pytest.raises(windows.WindowsBindingError, match="incarnation"):
                windows.signal(windows._identity_token(wrong)["words"], platform.KILL, authority=retained)
        with pytest.raises(windows.WindowsBindingError, match="requires retained native authority"):
            windows.signal(retained.token["words"], platform.TERM)
        assert native_child.poll() is None


@requires_windows_process_and_lock_apis
def test_windows_native_read_only_duplicate_preserves_actual_access(native_child, monkeypatch):
    kernel = windows._handle_api()
    handle = kernel.OpenProcess(windows._OBSERVE_ACCESS, False, native_child.pid)
    assert handle
    with windows.PeerHandle(handle, windows._handle_identity(handle), windows._OBSERVE_ACCESS) as source:
        with source._duplicate() as retained:
            _no_reopen(monkeypatch)
            assert retained.access == windows._OBSERVE_ACCESS
            assert not os.get_handle_inheritable(retained._handle)
            with pytest.raises(windows.WindowsBindingError, match="no termination access"):
                retained.signal(platform.TERM)
            assert not kernel.TerminateProcess(retained._handle, 1)
            assert ctypes.get_last_error() == 5  # actual OS permission, not a mocked mask
            assert native_child.poll() is None


@requires_windows_process_and_lock_apis
def test_windows_native_exited_owner_with_exit_code_259_is_refused():
    child = _native_process("import sys; sys.stdin.buffer.read(1); raise SystemExit(259)")
    try:
        with windows.retain_child(child, reap_guard=threading.RLock()) as retained:
            child.stdin.write(b"X")
            child.stdin.flush()
            assert child.wait(timeout=10) == 259
            with pytest.raises(windows.WindowsBindingError, match="exited"):
                retained.verify()
            with pytest.raises(windows.WindowsBindingError, match="exited"):
                retained.signal(platform.KILL)
    finally:
        _reap(child)


@requires_windows_process_and_lock_apis
def test_windows_native_carried_socket_does_not_replace_exited_original_owner(native_channel, monkeypatch):
    channel, child, expected = native_channel
    carried = None
    try:
        with windows.retain_peer(channel, expected=expected) as retained:
            channel.sendall(b"S")
            size, = struct.unpack("!I", windows.read_exact(channel, 4, deadline=time.monotonic() + 10))
            assert 0 < size <= 4096
            carried = socket.fromshare(windows.read_exact(channel, size, deadline=time.monotonic() + 10))
            carried.set_inheritable(False)
            channel.sendall(b"X")
            assert child.wait(timeout=10) == 0
            assert carried.fileno() >= 0
            _no_reopen(monkeypatch)
            with pytest.raises(windows.WindowsBindingError, match="exited"):
                retained.verify(expected)
            with pytest.raises(windows.WindowsBindingError, match="exited"):
                windows.signal(retained.token["words"], platform.TERM, authority=retained)
    finally:
        if carried is not None: carried.close()


@requires_windows_process_and_lock_apis
def test_windows_native_inherited_adoption_preserves_original_handle(monkeypatch):
    # The socket creator is this process. Its captured process handle must be
    # carried through adoption even though the bootstrap transport has closed.
    left, right = socket.socketpair(socket.AF_INET)
    handle, access = windows._open_process(os.getpid())
    source = windows.PeerHandle(handle, windows._handle_identity(handle), access)
    adopted = None
    try:
        descriptor = right.fileno()
        endpoints = right.getsockname(), right.getpeername()
        monkeypatch.setattr(windows, "_inherited_owner", source.identity)
        monkeypatch.setattr(windows, "_inherited_peer", source)
        monkeypatch.setattr(windows, "_inherited_sockets", {descriptor: endpoints})
        _no_reopen(monkeypatch)
        adopted = windows.adopt_socket(right.detach())
        assert source._handle is None
        with windows.retain_peer(adopted) as retained:
            assert retained.identity["pid"] == os.getpid()
            adopted.close()
            assert retained.verify()["pid"] == os.getpid()
    finally:
        source.close()
        left.close()
        right.close()
        if adopted is not None: adopted.close()


@requires_windows_process_and_lock_apis
def test_windows_native_worker_bootstrap_carries_owner_handle_through_real_adoption():
    parent, inherited = socket.socketpair(socket.AF_INET)
    process = None
    expected = windows.identity(platform.process_identity(os.getpid()))
    code = r'''
import json, sys
from runtime_protocol import platform, windows_handoff as windows
expected = json.loads(sys.argv[2])
original = windows._inherited_peer
assert original is not None
def no_reopen(*args, **kwargs):
    raise AssertionError("bootstrap owner PID was reopened during adoption")
windows._open_process = no_reopen
platform.process_identity = no_reopen
control = platform.handoff_adopt_socket(int(sys.argv[1]))
with windows.retain_peer(control, expected=expected) as retained:
    assert original._handle is None and windows._inherited_peer is None
    control.sendall(b"R")
    assert control.recv(1) == b"X"
    control.close()
    report = {"identity": retained.identity, "token_pid": retained.verify(expected)["pid"],
              "pin_closed": windows._pins[control][0]._handle is None}
    print(json.dumps(report), flush=True)
'''
    try:
        process = platform.spawn_tree([sys.executable, "-u", "-c", code,
                                      str(inherited.fileno()), json.dumps(expected)],
                                     pass_fds=(inherited.fileno(),), close_fds=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        inherited.close()
        parent.settimeout(10)
        assert parent.recv(1) == b"R"
        parent.sendall(b"X")
        output, errors = process.communicate(timeout=10)
        assert process.returncode == 0, (output, errors)
        assert json.loads(output) == {"identity": expected, "token_pid": os.getpid(), "pin_closed": True}
    finally:
        parent.close()
        inherited.close()
        if process is not None:
            try:
                _reap(process)
            finally:
                process._runtime_job.close()


@requires_windows_process_and_lock_apis
def test_windows_native_close_signal_race_keeps_original_handle_custody(native_child):
    retained = windows.retain_child(native_child, reap_guard=threading.RLock())
    start = threading.Barrier(2, timeout=5)
    outcomes = []
    def signal():
        try:
            start.wait()
            retained.signal(platform.TERM)
            outcomes.append("terminated")
        except windows.WindowsBindingError as exc:
            outcomes.append(str(exc))
    def close():
        start.wait()
        retained.close()
    actor, closer = threading.Thread(target=signal), threading.Thread(target=close)
    try:
        actor.start()
        closer.start()
        actor.join(10)
        closer.join(10)
        assert not actor.is_alive() and not closer.is_alive()
        assert len(outcomes) == 1
        assert outcomes[0] == "terminated" or "authority is closed" in outcomes[0]
        if outcomes[0] == "terminated":
            native_child.wait(timeout=10)
        else:
            assert native_child.poll() is None
        assert retained._handle is None
        # Popen still owns its own valid native reference, live or signaled.
        assert platform._windows_process_active(native_child._handle) == (outcomes[0] != "terminated")
    finally:
        retained.close()


@requires_windows_process_and_lock_apis
def test_windows_native_repeated_retention_and_channel_close_release_handles(request):
    if not getattr(request.config, "_windows_handle_count_isolated", False):
        # The oracle counts every handle in its process. Run the same node in
        # a fresh pytest process so earlier tests cannot affect that interval.
        # Acquire native_channel only there, with its normal pytest teardown.
        import xml.etree.ElementTree as ET

        report = request.getfixturevalue("tmp_path") / "handle-count.xml"
        code = r'''
import sys, pytest
class IsolatedHandleCount:
    def pytest_configure(self, config):
        config._windows_handle_count_isolated = True
raise SystemExit(pytest.main(sys.argv[1:], plugins=[IsolatedHandleCount()]))
'''
        process = platform.spawn_tree(
            [sys.executable, "-u", "-c", code,
             "-p", "pytest_timeout", "-o", "addopts=", "-o", "timeout=600",
             "-o", "xfail_strict=true", "-vv", "-rA", "-m", "",
             "--process-control", request.config.getoption("--process-control"),
             "--junitxml", str(report), request.node.nodeid],
            cwd=Path(__file__).resolve().parents[1],
            close_fds=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            # Leave cleanup time inside the enclosing 600-second hang guard.
            output, _ = process.communicate(timeout=540)
            print(output, end="")
            receipt = report.read_text(encoding="utf-8") if report.is_file() else ""
            print(receipt)
            assert process.returncode == 0, output
            assert receipt, "isolated handle-count node produced no JUnit receipt"
            result = ET.fromstring(receipt)
            cases = result.findall(".//testcase")
            assert [(case.get("classname"), case.get("name")) for case in cases] == [
                ("tests.test_windows_process_binding", request.node.name)
            ], receipt
            assert not any(result.findall(f".//{tag}") for tag in ("failure", "error", "skipped")), receipt
        except subprocess.TimeoutExpired as error:
            if error.output:
                print(error.output, end="")
            raise
        finally:
            # Retained Job custody includes the fixture child, even if pytest
            # times out or fails. Cleanup errors remain failures with context.
            try:
                platform.stop_tree(process, grace=0, stop_channel=True)
            finally:
                try:
                    process._runtime_job.close()
                finally:
                    _reap(process)
        return

    native_channel = request.getfixturevalue("native_channel")
    from ctypes import wintypes

    channel, child, expected = native_channel
    kernel = windows._handle_api()
    kernel.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel.GetProcessHandleCount.restype = wintypes.BOOL
    def count():
        value = wintypes.DWORD()
        assert kernel.GetProcessHandleCount(kernel.GetCurrentProcess(), ctypes.byref(value))
        return value.value
    # Warm native library/token observations before comparing handle counts.
    windows.verify_peer(channel, expected)
    before = count()
    for _ in range(20):
        with windows.retain_peer(channel, expected=expected) as retained:
            assert retained.verify()["pid"] == child.pid
        assert retained._handle is None and retained._close_state == "closed"
    del retained
    assert count() == before
    pin = windows._pins[channel][0]
    channel.close()
    assert pin._handle is None
    assert count() <= before - 2  # socket and captured process handle, with object still referenced
