"""Portable checks of the foreground protocol using a controlled native census."""

from types import SimpleNamespace

import pytest

from runtime_protocol import darwin_process_binding as darwin, services


@pytest.fixture
def exchange(monkeypatch):
    host = dict(pid=41, parent_pid=40, uid=71, pgid=41, start_sec=17, start_usec=1, status=3)
    task = dict(host, pid=42, parent_pid=41, pgid=42, start_usec=2)
    rows = [host, task]
    sessions = {41: 41, 42: 42}
    replies = []
    owner = services._DarwinHost(SimpleNamespace(pid=41))
    owner.identity = darwin._public_identity(host)
    owner.admissions, owner.waits = {}, {}
    owner.attempt, owner.phase = "a" * 32, "running"
    monkeypatch.setattr(owner, "check_owner", lambda: None)
    monkeypatch.setattr(owner, "send", replies.append)
    monkeypatch.setattr(darwin, "_darwin_process_records", lambda: list(rows))
    monkeypatch.setattr(services.os, "geteuid", lambda: 71, raising=False)
    monkeypatch.setattr(services.os, "getsid", sessions.__getitem__, raising=False)
    return owner, rows, sessions, replies


def test_task_wait_precedes_freeze_and_cannot_replay(exchange):
    owner, rows, _, replies = exchange
    key = [42, 41, 17, 2]
    owner.event(["admit_scope", owner.attempt, key])
    rows.pop()
    owner.event(["wait", owner.attempt, [*key, 7]])
    assert replies == [["ack", owner.attempt, "admit_scope"], ["ack", owner.attempt, "wait"]]
    owner.coverage({41})
    with pytest.raises(RuntimeError, match="repeated"):
        owner.event(["wait", owner.attempt, [*key, 7]])
    # A reparented survivor remains in the retired task's process group.
    rows.append(dict(rows[0], pid=43, parent_pid=1, pgid=42))
    with pytest.raises(RuntimeError, match="member survives"):
        owner.coverage({41})


@pytest.mark.parametrize("kind", ["regular", "stale", "foreign", "session", "group", "uid",
                                  "zombie", "unknown", "after-freeze"])
def test_scope_does_not_authorize_unproved_or_escaped_children(exchange, kind):
    owner, rows, sessions, replies = exchange
    if kind == "session":
        sessions[42] = 41
    if kind == "group":
        rows[1]["pgid"] = 41
    if kind == "uid":
        rows[1]["uid"] += 1
    if kind == "zombie":
        rows[1]["status"] = 5
    if kind == "stale":
        rows[1]["start_usec"] += 1
    if kind == "foreign":
        rows[1]["parent_pid"] = 40
    if kind == "unknown":
        rows.append(dict(rows[1], pid=43, pgid=42, parent_pid=1))
    if kind == "after-freeze":
        owner.phase = "draining"
    with pytest.raises(RuntimeError):
        owner.event(["admit" if kind == "regular" else "admit_scope", owner.attempt, [42, 41, 17, 2]])
    assert not replies


def test_synthetic_wait_cannot_hide_a_live_task(exchange):
    owner, _, _, replies = exchange
    owner.event(["admit_scope", owner.attempt, [42, 41, 17, 2]])
    owner.phase = "draining"
    with pytest.raises(RuntimeError, match="member survives"):
        owner.event(["wait", owner.attempt, [42, 41, 17, 2, 0]])
    assert replies == [["ack", owner.attempt, "admit_scope"]]


@pytest.mark.parametrize("kind", ["crossed", "live", "replay", "wrong-child", "wrong-attempt", "late-admission"])
def test_drain_checks_a_wait_queued_before_the_freeze(exchange, kind):
    owner, rows, _, replies = exchange
    key = [42, 41, 17, 2]
    owner.event(["admit_scope", owner.attempt, key])
    if kind != "live":
        rows.pop()
    owner.registration = (1, 2, "d" * 64)
    owner.check_registration = lambda **kwargs: None
    owner.process.stdin = SimpleNamespace(close=lambda: None)
    owner.wait = lambda timeout: 0
    owner.handle = owner.channel = SimpleNamespace(close=lambda: None)
    wait = ["wait", owner.attempt, [*key, 7]]
    if kind == "wrong-child":
        wait[2][3] += 1
    elif kind == "wrong-attempt":
        wait[1] = "b" * 32
    elif kind == "late-admission":
        wait = ["admit_scope", owner.attempt, [43, 41, 17, 3]]
    frames = [wait] * (2 if kind == "replay" else 1)
    deadlines = []

    def receive(deadline):
        deadlines.append(deadline)
        if frames:
            return frames.pop(0)
        if owner.phase == "freezing":
            return ["sealed", owner.attempt, owner.nonce, "ack"]
        return ["settled", owner.attempt, owner.nonce, owner.registration[2], True]

    owner.receive = receive
    if kind != "crossed":
        with pytest.raises(RuntimeError):
            owner.drain(1)
        assert [r[2] for r in replies if r[0] == "ack"] == (
            ["admit_scope", "wait"] if kind == "replay" else ["admit_scope"])
        return
    owner.drain(1)
    assert owner.phase == "complete"
    assert owner.waits == {42: [*key, 7]}
    assert len(deadlines) == 3 and len(set(deadlines)) == 1
    assert [r[2] for r in replies if r[0] == "ack"] == ["admit_scope", "wait", "sealed"]
