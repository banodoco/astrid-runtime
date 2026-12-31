"""Portable checks of the foreground protocol using a controlled native census."""

import json
import socket
import threading
import time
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


LIMIT = services._DARWIN_FRAME_LIMIT


def _frame_of(size, *, fill="x"):
    """One JSON frame whose payload (without the newline) is exactly ``size`` bytes."""
    overhead = len(json.dumps(["a", ""], separators=(",", ":")))
    frame = json.dumps(["a", fill * (size - overhead)], separators=(",", ":")).encode()
    assert len(frame) == size
    return frame


class _Log:
    def __init__(self):
        self.lines = []

    def write(self, text):
        self.lines.append(text)


@pytest.fixture
def wire(exchange, monkeypatch):
    """The census fixture's host, reading and replying over a real socketpair."""
    owner, rows, sessions, _ = exchange
    runtime, agent = socket.socketpair()
    # Drop the recorder `exchange` installed so the host's own `send` writes to `channel`. Through
    # monkeypatch, so its undo has an attribute to remove instead of failing the whole test at teardown.
    monkeypatch.delattr(owner, "send")
    owner.channel, owner.log = runtime, _Log()
    owner.process = SimpleNamespace(pid=41, stdin=SimpleNamespace(close=lambda: None),
                                    stdout=SimpleNamespace(close=lambda: None))
    owner.supervisor = SimpleNamespace(grace=0.01)
    owner.exit_code = 0
    yield owner, agent, rows
    runtime.close()
    agent.close()


def _feed(agent, data):
    """Send without blocking the reader: a socketpair buffers far less than a frame."""
    def run():
        try:
            agent.sendall(data)
        except OSError:
            pass  # The test finished (and closed the pair) before the refused tail drained.

    threading.Thread(target=run, daemon=True).start()


def _soon():
    return time.monotonic() + 2


def _nothing_sent(agent):
    agent.setblocking(False)
    with pytest.raises(BlockingIOError):
        agent.recv(1)


def test_cap_is_judged_per_frame_not_over_coalesced_frames(wire):
    owner, agent, _ = wire
    first, second = _frame_of(40000), _frame_of(40000, fill="y")
    assert len(first) + len(second) + 2 > LIMIT
    _feed(agent, first + b"\n" + second + b"\n")
    assert owner.receive(_soon()) == json.loads(first)
    # Exactly one frame was consumed; the second waits in the buffer, whole.
    assert (second + b"\n").startswith(bytes(owner.pending))
    assert owner.receive(_soon()) == json.loads(second)
    assert not owner.pending


def test_a_near_cap_frame_behind_a_small_one_is_not_refused_for_its_neighbour(wire):
    # The leftover head of the large frame shifts every 4096-byte read, so a
    # buffered total over the cap is reached while the frame itself is within it.
    owner, agent, _ = wire
    small, large = _frame_of(100), _frame_of(LIMIT - 36, fill="y")
    _feed(agent, small + b"\n" + large + b"\n" + small + b"\n")
    assert owner.receive(_soon()) == json.loads(small)
    assert owner.receive(_soon()) == json.loads(large)
    assert owner.receive(_soon()) == json.loads(small)


def test_fragmented_frame_is_reassembled_without_overreading(wire):
    owner, agent, _ = wire
    frame = _frame_of(10000)
    following = json.dumps(["next"]).encode()

    def trickle():
        for start in range(0, len(frame), 3000):
            agent.sendall(frame[start:start + 3000])
            time.sleep(0.01)
        agent.sendall(b"\n" + following)

    sender = threading.Thread(target=trickle)
    sender.start()
    assert owner.receive(_soon()) == json.loads(frame)
    sender.join(5)
    # The next frame's start is kept for the next call, not dropped or merged.
    assert bytes(owner.pending) in (b"", following) or following.startswith(bytes(owner.pending))
    agent.sendall(b"\n")
    assert owner.receive(_soon()) == ["next"]


def test_frame_exactly_at_the_cap_is_accepted_and_one_over_is_refused(wire):
    owner, agent, _ = wire
    at_cap, over = _frame_of(LIMIT), _frame_of(LIMIT + 1)
    _feed(agent, at_cap + b"\n" + over + b"\n")
    assert owner.receive(_soon()) == json.loads(at_cap)
    with pytest.raises(services._DarwinRefusal) as caught:
        owner.receive(_soon())
    assert caught.value.code == "oversize"


def test_unterminated_oversized_frame_is_refused_before_a_newline_arrives(wire):
    owner, agent, _ = wire
    _feed(agent, b"[" + b"1," * LIMIT)
    with pytest.raises(services._DarwinRefusal) as caught:
        owner.receive(_soon())
    assert caught.value.code == "oversize"
    _nothing_sent(agent)


@pytest.mark.parametrize("tail,code", [(b"", "eof"), (b'["bind","', "partial_eof")])
def test_clean_and_partial_eof_are_distinguished(wire, tail, code):
    owner, agent, _ = wire
    agent.sendall(tail)
    agent.shutdown(socket.SHUT_WR)
    with pytest.raises(services._DarwinRefusal) as caught:
        owner.receive(_soon())
    assert caught.value.code == code
    _nothing_sent(agent)


def test_malformed_json_consumes_only_its_own_frame(wire):
    owner, agent, _ = wire
    agent.sendall(b"{nope\n" + json.dumps(["ok"]).encode() + b"\n")
    with pytest.raises(services._DarwinRefusal) as caught:
        owner.receive(_soon())
    assert caught.value.code == "malformed_json"
    assert owner.receive(_soon()) == ["ok"]


def test_exchange_deadline_is_bounded_and_keeps_the_partial_frame(wire):
    owner, agent, _ = wire
    agent.sendall(b'["a",')
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        owner.receive(started + 0.1)
    assert time.monotonic() - started < 2
    assert owner.pending == b'["a",'
    agent.sendall(b"1]\n")
    assert owner.receive(_soon()) == ["a", 1]
    with pytest.raises(TimeoutError):
        owner.receive(time.monotonic() - 1)


def test_refused_admission_sends_no_ack_and_is_reported_without_peer_text(wire):
    owner, agent, rows = wire
    with pytest.raises(RuntimeError) as caught:
        owner.event(["admit_scope", owner.attempt, [42, 40, 17, 2]])
    _nothing_sent(agent)
    line = owner.diagnose(caught.value)
    assert line.startswith("Darwin custody refused: reason=admission phase=running buffered=0")
    assert owner.log.lines == [line + "\n"]


@pytest.mark.parametrize("message,reason", [
    (["wait", "a" * 32, [42, 41, 17, 2, 0]], "wait_refused"),
    (["exit", "a" * 32, "n"], "out_of_order"),
    (["bind", "b" * 32, "d"], "attempt_changed"),
])
def test_refusals_are_classified_and_never_ack(wire, message, reason):
    owner, agent, _ = wire
    message = [message[0], owner.attempt if message[1] == "a" * 32 else message[1], *message[2:]]
    with pytest.raises(services._DarwinRefusal) as caught:
        owner.event(message)
    assert caught.value.code == reason
    _nothing_sent(agent)


def test_census_refusal_keeps_its_fixed_message_and_sends_no_ack(wire):
    owner, agent, rows = wire
    owner.event(["admit_scope", owner.attempt, [42, 41, 17, 2]])
    assert agent.recv(4096) == b'["ack","' + owner.attempt.encode() + b'","admit_scope"]\n'
    rows.append(dict(rows[1], pid=43, parent_pid=1, pgid=42))
    with pytest.raises(services._DarwinRefusal, match="member survives") as caught:
        owner.event(["wait", owner.attempt, [42, 41, 17, 2, 0]])
    assert caught.value.code == "census"
    _nothing_sent(agent)


def test_diagnostics_never_echo_untrusted_text(wire):
    owner, _, _ = wire
    owner.pending.extend(b"x" * 7)
    hostile = RuntimeError("token=abc /Users/p/secret.json \n forged line")
    line = owner.diagnose(hostile)
    assert line == "Darwin custody refused: reason=refused phase=running buffered=7"
    assert "\n" not in line and "secret" not in line
    assert "reason=timeout" in owner.diagnose(TimeoutError("anything /private/x"))
    assert "reason=io_error" in owner.diagnose(ConnectionResetError("/private/x"))
    fixed = owner.diagnose(RuntimeError("Darwin foreground host survived withdrawal"))
    assert fixed.endswith('detail="Darwin foreground host survived withdrawal"')


def test_reject_reports_the_cause_before_withdrawing(wire):
    owner, _, _ = wire
    seen = []
    owner.log.write = lambda text: seen.append((owner.phase, text))
    owner.reject(services._DarwinRefusal("oversize", "Darwin foreground frame is oversized"))
    assert seen[0][0] == "running" and "reason=oversize" in seen[0][1]
    assert owner.phase == "failed"


@pytest.mark.parametrize("cause", [services._DarwinRefusal("partial_eof", "Darwin foreground exchange closed mid-frame"),
                                   RuntimeError("anything")])
def test_supervisor_reports_a_failed_drain_then_rejects_without_replacing(wire, cause):
    owner, _, _ = wire
    calls = []
    owner.drain = lambda grace: (_ for _ in ()).throw(cause)
    owner.reject = lambda *a: calls.append(("reject", len(owner.log.lines)))
    item = SimpleNamespace(darwin_host=owner, spec=SimpleNamespace(name="pack-host"))
    supervisor = SimpleNamespace(grace=0.01, _cover_darwin_descendants=lambda o: calls.append("cover"),
                                 _remove_ready=lambda spec: calls.append("ready"),
                                 _update=lambda *a, **k: calls.append("update"))
    with pytest.raises(type(cause)):
        services.ServiceSupervisor._drain_darwin(supervisor, item)
    # Reported first; the item stays owned (no _update), never replaced.
    assert calls == ["cover", ("reject", 1), "ready"]
    assert "reason=" in owner.log.lines[0]


def test_supervisor_timeout_is_reported_and_stays_resumable(wire):
    owner, _, _ = wire
    owner.drain = lambda grace: (_ for _ in ()).throw(TimeoutError("late"))
    item = SimpleNamespace(darwin_host=owner)
    supervisor = SimpleNamespace(grace=0.01)
    with pytest.raises(TimeoutError):
        services.ServiceSupervisor._drain_darwin(supervisor, item)
    assert owner.phase == "running" and "reason=timeout" in owner.log.lines[0]


@pytest.mark.parametrize("junk", [b"null", b"0", b'"text"', b"{}", b"true"])
def test_a_complete_non_message_frame_is_refused_and_never_skipped(wire, junk):
    owner, agent, _ = wire
    valid = json.dumps(["ack", owner.attempt, "bind"]).encode()
    # `null` is a complete frame, not "no frame yet": the valid one behind it is never reached.
    _feed(agent, junk + b"\n" + valid + b"\n")
    with pytest.raises(services._DarwinRefusal) as caught:
        owner.receive(_soon())
    assert caught.value.code == "invalid_frame"
    assert owner.receive(_soon()) == json.loads(valid)  # still its own frame, for a caller that kept going
    _nothing_sent(agent)


def test_drain_rejects_a_null_frame_before_a_valid_seal_and_acks_nothing(wire, monkeypatch):
    owner, agent, _ = wire
    monkeypatch.setattr(services.uuid, "uuid4", lambda: SimpleNamespace(hex="n" * 32))
    owner.exit_code = None
    owner.registration = (1, 2, "d" * 64)
    owner.check_registration = lambda **kwargs: None
    sealed = ["sealed", owner.attempt, "n" * 32, "ack"]
    agent.sendall(b"null\n" + json.dumps(sealed).encode() + b"\n")
    with pytest.raises(services._DarwinRefusal) as caught:
        owner.drain(2)
    assert caught.value.code == "invalid_frame"
    # Only the freeze went out: no ack of the seal, no exit, and the host never advanced.
    assert agent.recv(4096) == (json.dumps(["freeze", owner.attempt, "n" * 32, "d" * 64],
                                           separators=(",", ":")).encode() + b"\n")
    _nothing_sent(agent)
    assert owner.phase == "freezing"


class _BrokenLog:
    def __init__(self, error):
        self.error = error

    def write(self, text):
        raise self.error


@pytest.mark.parametrize("error", [ValueError("write to closed log"), OSError(28, "No space left"),
                                   RuntimeError("sink exploded")])
def test_a_failing_log_sink_cannot_prevent_rejection_or_cleanup(wire, error):
    owner, _, _ = wire
    owner.log = _BrokenLog(error)
    owner.reject(services._DarwinRefusal("oversize", "Darwin foreground frame is oversized"))
    assert owner.phase == "failed"

    owner, _, _ = wire
    cause = services._DarwinRefusal("eof", "Darwin foreground exchange closed")
    owner.phase, owner.log = "running", _BrokenLog(error)
    owner.drain = lambda grace: (_ for _ in ()).throw(cause)
    calls = []
    owner.reject = lambda *a: calls.append("reject")
    item = SimpleNamespace(darwin_host=owner, spec=SimpleNamespace(name="pack-host"))
    supervisor = SimpleNamespace(grace=0.01, _cover_darwin_descendants=lambda o: calls.append("cover"),
                                 _remove_ready=lambda spec: calls.append("ready"),
                                 _update=lambda *a, **k: calls.append("update"))
    with pytest.raises(services._DarwinRefusal) as caught:
        services.ServiceSupervisor._drain_darwin(supervisor, item)
    # The original refusal propagates, the sweep and rejection ran, and the host was never replaced.
    assert caught.value is cause
    assert calls == ["cover", "reject", "ready"]
