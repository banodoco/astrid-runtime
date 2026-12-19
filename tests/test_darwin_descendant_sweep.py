"""38-L9 Darwin descendant sweep, runnable on Linux through a fake binding.

The hosted Darwin proof lives in tests/test_darwin_service_l9.py. These tests
pin the routing and fail-closed contract of the same code with a fake task
binding; they are not a native Darwin signal proof.
"""
from __future__ import annotations

import os
import signal
import threading
from types import SimpleNamespace

import pytest

from runtime_protocol import darwin_process_binding as darwin
from runtime_protocol import services


class _FakeTask:
    """Stands in for a retained Mach task-name right captured for one pid."""

    instances = []

    def __init__(self, pid):
        self.pid = pid
        self.closed = False
        self.instances.append(self)

    def read(self):
        return {"pid": self.pid, "uid": 501, "pidversion": 7,
                "sha256": "sha256:" + "0" * 64,
                "words": [self.pid, 501, 7, 0, 0, 0, 0, 0]}

    def close(self):
        self.closed = True

    def _release_after_failure(self, error):
        self.closed = True


def _fake_live(pid):
    return {"pid": pid, "uid": 501, "parent_pid": 1,
            "start_sec": 100, "start_usec": 5, "status": 1}


@pytest.fixture
def fake_binding(monkeypatch):
    sent, killed = [], []
    monkeypatch.setattr(darwin, "_live", _fake_live)
    monkeypatch.setattr(darwin, "_MachTask", _FakeTask)
    monkeypatch.setattr(darwin, "_send_signal", lambda words, signum: sent.append((list(words), signum)))
    monkeypatch.setattr(os, "kill", lambda pid, signum: killed.append((pid, signum)))
    _FakeTask.instances = []
    return sent, killed


def _expected(pid=4242):
    return {"pid": pid, "uid": 501, "birth_id": darwin._ps_lstart_birth(100),
            "start_sec": 100, "start_usec": 5}


def test_kill_observed_signals_only_the_captured_incarnation(fake_binding):
    sent, killed = fake_binding
    darwin.kill_observed(4242, _expected())
    assert sent == [([4242, 501, 7, 0, 0, 0, 0, 0], signal.SIGKILL)]
    assert killed == []  # Never a bare-pid signal.
    assert _FakeTask.instances[-1].closed  # The retained right is released.


@pytest.mark.parametrize("change", ["pid", "uid", "birth_id", "start_usec"])
def test_kill_observed_refuses_a_reused_or_mismatched_pid(fake_binding, change):
    sent, killed = fake_binding
    expected = _expected()
    expected[change] = {"pid": 4243, "uid": 502, "birth_id": darwin._ps_lstart_birth(99),
                       "start_usec": 6}[change]
    with pytest.raises(darwin.DarwinBindingError):
        darwin.kill_observed(4242, expected)
    assert sent == [] and killed == []


def _row(pid, parent_pid):
    return {"pid": pid, "uid": 501, "parent_pid": parent_pid, "pgid": parent_pid,
            "status": 1, "start_sec": 100, "start_usec": 5}


def _owner(**changes):
    """The original owner of pid 100: unreaped, with the identity its census row carries."""
    fields = {"pid": 100, "guard": threading.RLock(), "exit_code": None,
              "identity": darwin._public_identity(_row(100, 1))}
    return SimpleNamespace(**{**fields, **changes})


def _observed(row, include_exit):
    """What the real reader returns: `status` only when include_exit is requested."""
    observed = dict(row)
    if not include_exit:
        observed.pop("status", None)
    return observed


def _sweep(monkeypatch, *, kill):
    supervisor = object.__new__(services.ServiceSupervisor)
    helper = _row(4242, 100)
    monkeypatch.setattr(darwin, "_darwin_process_records", lambda: [_row(100, 1), helper])
    monkeypatch.setattr(darwin, "read_process_info",
                        lambda pid, include_exit=False: _observed(helper, include_exit) if pid == 4242 else None)
    monkeypatch.setattr(darwin, "kill_observed", kill)
    clock = {"now": 0.0}

    def monotonic():
        clock["now"] += 0.5
        return clock["now"]

    monkeypatch.setattr(services, "time", SimpleNamespace(monotonic=monotonic, sleep=lambda delay: None))
    return supervisor, helper


def test_refused_signal_makes_the_darwin_sweep_raise(monkeypatch):
    calls = []

    def refuse(pid, expected):
        calls.append((pid, expected))
        raise darwin.DarwinBindingError("signal refused")

    supervisor, _helper = _sweep(monkeypatch, kill=refuse)
    with pytest.raises(RuntimeError, match="signal refused"):
        supervisor._cover_darwin_descendants(_owner())
    assert calls[0][0] == 4242
    assert calls[0][1]["birth_id"] == darwin._ps_lstart_birth(100)
    assert calls[0][1]["start_usec"] == 5


def test_darwin_sweep_raises_when_a_target_survives(monkeypatch):
    supervisor, _helper = _sweep(monkeypatch, kill=lambda pid, expected: None)
    with pytest.raises(RuntimeError, match="Service tree retains an uncovered descendant"):
        supervisor._cover_darwin_descendants(_owner())


def test_darwin_sweep_returns_only_after_the_target_is_gone(monkeypatch):
    state = {"killed": False}

    def kill(pid, expected):
        assert pid == 4242
        state["killed"] = True

    supervisor, helper = _sweep(monkeypatch, kill=kill)
    monkeypatch.setattr(darwin, "read_process_info",
                        lambda pid, include_exit=False: None if state["killed"] else _observed(helper, include_exit))
    assert supervisor._cover_darwin_descendants(_owner()) is None


def test_darwin_sweep_fails_closed_when_the_census_cannot_be_listed(monkeypatch):
    supervisor = object.__new__(services.ServiceSupervisor)

    def unavailable():
        raise darwin.DarwinBindingError("census unavailable")

    monkeypatch.setattr(darwin, "_darwin_process_records", unavailable)
    with pytest.raises(RuntimeError, match="census unavailable"):
        supervisor._cover_darwin_descendants(_owner())


def test_a_zombie_descendant_counts_as_gone_and_is_not_signalled(monkeypatch):
    killed = []
    supervisor, helper = _sweep(monkeypatch, kill=lambda pid, expected: killed.append(pid))
    zombie = dict(helper, status=5)
    monkeypatch.setattr(darwin, "read_process_info",
                        lambda pid, include_exit=False: _observed(zombie, include_exit))
    assert supervisor._cover_darwin_descendants(_owner()) is None
    assert killed == []


def test_a_reaped_owner_signals_nothing(monkeypatch):
    killed = []
    supervisor, _helper = _sweep(monkeypatch, kill=lambda pid, expected: killed.append(pid))
    assert supervisor._cover_darwin_descendants(_owner(exit_code=0)) is None
    assert killed == []


def test_a_recycled_owner_pid_signals_nothing(monkeypatch):
    killed = []
    supervisor, _helper = _sweep(monkeypatch, kill=lambda pid, expected: killed.append(pid))
    recycled = dict(_owner().identity, birth_id="another-incarnation")
    assert supervisor._cover_darwin_descendants(_owner(identity=recycled)) is None
    assert killed == []


def test_an_owner_without_a_retained_identity_signals_nothing(monkeypatch):
    killed = []
    supervisor, _helper = _sweep(monkeypatch, kill=lambda pid, expected: killed.append(pid))
    assert supervisor._cover_darwin_descendants(_owner(identity=None)) is None
    assert killed == []


def test_an_absent_owner_row_signals_nothing(monkeypatch):
    killed = []
    supervisor, helper = _sweep(monkeypatch, kill=lambda pid, expected: killed.append(pid))
    monkeypatch.setattr(darwin, "_darwin_process_records", lambda: [helper])
    assert supervisor._cover_darwin_descendants(_owner()) is None
    assert killed == []


def test_the_owner_stays_unreaped_while_its_subtree_is_signalled(monkeypatch):
    held = []

    class Guard:
        depth = 0

        def __enter__(self):
            self.depth += 1

        def __exit__(self, *exc):
            self.depth -= 1

    guard = Guard()

    def kill(pid, expected):
        held.append(guard.depth)

    supervisor, helper = _sweep(monkeypatch, kill=kill)
    state = {"killed": False}
    monkeypatch.setattr(darwin, "read_process_info",
        lambda pid, include_exit=False: None if held else _observed(helper, include_exit))
    assert supervisor._cover_darwin_descendants(_owner(guard=guard)) is None
    assert held == [1]
