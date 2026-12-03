"""Linux process-binding provider: exact identity, refusal before signal, real process."""
from __future__ import annotations

import errno
import os
import subprocess
import sys
import threading
import time

import pytest

from runtime_protocol import linux_process_binding as lpb
from runtime_protocol import platform

from tests.lanes import requires_linux_tree_custody
pytestmark = [requires_linux_tree_custody, pytest.mark.needs_real_pidfd]


def _sleeper():
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])


def test_token_round_trips_for_a_live_child_and_refuses_forged_fields():
    child = _sleeper()
    try:
        token = lpb.token(child.pid)
        words = token["words"]
        assert lpb.details(words)["pid"] == child.pid
        assert lpb.details(words)["sha256"] == token["sha256"]
        # Forged start ticks for the same pid: refused as reused.
        forged_ticks = list(words); forged_ticks[4] ^= 1
        with pytest.raises(lpb.LinuxBindingError):
            lpb._matches(forged_ticks)
        # Forged uid for the same pid: refused.
        forged_uid = list(words); forged_uid[2] ^= 1
        with pytest.raises(lpb.LinuxBindingError):
            lpb._matches(forged_uid)
        # Forged pid: names a different process, whose identity cannot match these ticks.
        time.sleep(0.05)  # start ticks are ~10 ms; separate them so the test is deterministic
        other = _sleeper()
        try:
            forged_pid = list(words); forged_pid[1] = other.pid
            with pytest.raises(lpb.LinuxBindingError):
                lpb._matches(forged_pid)
        finally:
            other.kill(); other.wait()
    finally:
        child.kill(); child.wait()


def test_signal_reaches_the_same_process_and_refusal_signals_nothing():
    child = _sleeper()
    try:
        with lpb.retain_child(child, reap_guard=threading.RLock()) as authority:
            words = lpb.token(child.pid)["words"]
            forged = list(words); forged[4] ^= 1
            with pytest.raises(lpb.LinuxBindingError):
                lpb.signal(forged, platform.TERM, authority=authority)
            assert child.poll() is None  # refusal delivered no signal
            lpb.signal(words, platform.TERM, authority=authority)
            assert child.wait(timeout=10) == -platform.TERM
    finally:
        if child.poll() is None:
            child.kill(); child.wait()


def test_exited_child_is_refused_without_signal():
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()
    with pytest.raises(lpb.LinuxBindingError):
        lpb.token(child.pid)


def test_transaction_bound_root_opens_before_auth_and_signals_retained_incarnation():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                             start_new_session=True)
    root = None
    try:
        identity = platform.process_identity(child.pid)
        root = lpb.TransactionBoundRoot.open_before_authentication(
            child.pid, birth_id=identity["birth_id"], uid=identity["uid"],
            process_group=child.pid, session_id=child.pid,
            expected_clock=lpb.observation_clock(),
        )
        assert root.verify(process_group=child.pid, session_id=child.pid)["pid"] == child.pid
        assert not root.exited()
        root.signal(platform.TERM)
        assert child.wait(timeout=10) == -platform.TERM
        assert root.exited()
    finally:
        if root is not None:
            root.close()
        if child.poll() is None:
            child.kill(); child.wait()


def test_transaction_root_exit_requires_same_proc_directory_zombie_witness():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                             start_new_session=True)
    root = None
    try:
        identity = platform.process_identity(child.pid)
        root = lpb.TransactionBoundRoot.open_before_authentication(
            child.pid, birth_id=identity["birth_id"], uid=identity["uid"],
            process_group=child.pid, session_id=child.pid,
            expected_clock=lpb.observation_clock(),
        )
        root.signal(platform.TERM)
        deadline = time.monotonic() + 5
        while not root.exited() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert root.exited()
        native = lpb.census(include_topology=True, capture_kthreads=True)
        assert root.verify_zombie(native)
        native.exited[child.pid] = "proc-start-ticks:1;boot:wrong;pidns:1"
        assert not root.verify_zombie(native)
    finally:
        if root is not None:
            root.close()
        if child.poll() is None:
            child.wait(timeout=10)


def test_namespace_zero_or_missing_is_refused():
    with pytest.raises(lpb.LinuxBindingError):
        lpb._parse_birth("proc-start-ticks:123")
    with pytest.raises(lpb.LinuxBindingError):
        lpb.details([lpb.TOKEN_TAG, os.getpid(), 0, 0, 1, 0, 0, 0])


def test_exited_unreaped_child_is_refused_before_binding_and_never_signalled():
    """Spawn-to-seal window: the child exits but is not reaped; binding must refuse it."""
    import threading
    from astrid_runtime import custody_broker

    child = subprocess.Popen([sys.executable, "-c", "pass"])
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and platform.process_identity(child.pid) is not None:
        time.sleep(0.01)  # zombie is reported as absent; wait until it has exited
    with pytest.raises(custody_broker.CustodyError):
        custody_broker.AuthenticatedCleanupActor.retained_child(child, reap_guard=threading.RLock())
    assert child.returncode is None  # never reaped by the refusal path
    child.wait()  # now reap it ourselves; nothing was signalled by the broker


def test_real_host_broker_constructs_on_linux_and_custody_branches_stay_in_one_module(tmp_path):
    from astrid_runtime import custody_broker
    from runtime_protocol import platform as rp

    scope = tmp_path / "scope"
    scope.mkdir()
    platform.owner_only(scope)
    broker = custody_broker.RoleBoundCustodyBroker(
        role="host", identity_provider=rp.process_identity,
        ledger_root=scope / "host-admission", authority_scope_root=scope,
        authority_journal=scope / "admissions.jsonl", owner_epoch="epoch", timeout=5,
    )
    assert broker.role == "host"
    # The four provider dispatchers no longer select Linux/Windows themselves.
    from pathlib import Path
    source = Path(custody_broker.__file__).read_text(encoding="utf-8")
    assert source.count("sys.platform") <= 22
    broker.abort_before_spawn()
    broker.close()


def test_missing_or_denied_boot_id_fails_closed_for_token_and_signal(monkeypatch):
    child = _sleeper()
    authority = None
    try:
        authority = lpb.retain_child(child, reap_guard=threading.RLock())
        words = lpb.token(child.pid)["words"]
        real_identity = platform.process_identity

        def without_boot(pid, **kwargs):
            identity = real_identity(pid, **kwargs)
            if identity is not None:
                identity = dict(identity)
                identity["birth_id"] = identity["birth_id"].split(";boot:")[0] + ";pidns:" + identity["birth_id"].split(";pidns:")[1]
            return identity

        monkeypatch.setattr(platform, "process_identity", without_boot)
        with pytest.raises(lpb.LinuxBindingError, match="boot_id"):
            lpb.token(child.pid)
        with pytest.raises(lpb.LinuxBindingError, match="boot_id"):
            lpb.signal(words, platform.TERM, authority=authority)
        assert child.poll() is None  # refusal delivered no signal
    finally:
        if authority is not None:
            authority.close()
        child.kill(); child.wait()


def test_hidepid_without_pid_namespace_fails_closed(monkeypatch):
    child = _sleeper()
    try:
        real_identity = platform.process_identity

        def without_namespace(pid, **kwargs):
            identity = real_identity(pid, **kwargs)
            if identity is not None:
                identity = dict(identity)
                identity["birth_id"] = identity["birth_id"].split(";pidns:")[0]
            return identity

        monkeypatch.setattr(platform, "process_identity", without_namespace)
        with pytest.raises(lpb.LinuxBindingError):
            lpb.token(child.pid)
    finally:
        child.kill(); child.wait()


def test_pidfd_probe_failure_refuses_admission_and_never_uses_bare_pid_fallback(monkeypatch):
    from runtime_protocol import process_binding

    def enosys(*_args, **_kwargs):
        raise OSError(errno.ENOSYS, "pidfd unsupported")

    monkeypatch.setattr(platform, "pidfd_open", enosys)
    monkeypatch.setattr(platform, "_signal_checked_pid", lambda *a, **k: pytest.fail("bare-pid fallback reached"), raising=False)
    assert lpb.pidfd_available() is False
    assert process_binding.supported() is False
    child = _sleeper()
    try:
        words = None
        # Build a token before the probe failure: the signal path must still refuse.
        monkeypatch.undo()
        words = lpb.token(child.pid)["words"]
        monkeypatch.setattr(platform, "pidfd_open", enosys)
        monkeypatch.setattr(platform, "_signal_checked_pid", lambda *a, **k: pytest.fail("bare-pid fallback reached"), raising=False)
        with pytest.raises(lpb.LinuxBindingError, match="retained native authority"):
            lpb.signal(words, platform.TERM)
        assert child.poll() is None
    finally:
        child.kill(); child.wait()


def test_pidfd_probe_succeeds_on_this_kernel():
    from runtime_protocol import process_binding
    assert lpb.pidfd_available() is True
    assert process_binding.supported() is True


def test_real_linux_broker_admits_wrapper_seals_binds_and_signals_child(tmp_path):
    """N2: real broker, real wrapper exec, nothing mocked: seal, bind, TERM ends the child."""
    import json
    import os
    import signal as _signal
    import threading
    from astrid_runtime import custody_broker as custody

    scope = tmp_path / "scope"
    platform.private_directory(scope)
    broker = custody.RoleBoundCustodyBroker(role="host", identity_provider=custody.default_process_identity,
        ledger_root=scope / "admission", authority_scope_root=scope,
        authority_journal=scope / "admissions.jsonl", owner_epoch="owner", timeout=15)
    target = [sys.executable, "-I", "-c", "import time; time.sleep(60)"]
    environment = {**os.environ, **broker.child_environment(target, start_new_session=True)}
    process = None
    try:
        # Production wrapper argv, exactly; the test interpreter is a task-local venv with this lane installed,
        # so the -I wrapper resolves this checkout.
        wrapper = custody.custody_wrapper_argv(sys.executable)
        process = platform.spawn_tree(wrapper, env=environment, start_new_session=False, close_fds=True)
        broker.wait_until_sealed()
        with custody.AuthenticatedCleanupActor.retained_child(process, reap_guard=threading.RLock()) as actor:
            assert actor.verify()["pid"] == process.pid
            assert broker.role_authority.reference()["target"] == actor.verify()
        broker.signal(int(_signal.SIGTERM), expected_pid=process.pid)
        assert process.wait(timeout=15) in (-int(_signal.SIGTERM), 128 + int(_signal.SIGTERM))
    finally:
        if process is not None and process.poll() is None:
            process.kill(); process.wait()
        else:
            if process is None:
                broker.abort_before_spawn()
        broker.close()


def test_real_broker_term_is_reaped_by_retained_process(tmp_path):
    import signal
    from astrid_runtime import custody_broker as custody
    from runtime_protocol.local_execution_supervisor import RetainedProcess

    scope = tmp_path / "scope"
    platform.private_directory(scope)
    broker = custody.RoleBoundCustodyBroker(role="host", identity_provider=custody.default_process_identity,
        ledger_root=scope / "admission", authority_scope_root=scope,
        authority_journal=scope / "admissions.jsonl", owner_epoch="owner", timeout=15)
    target = [sys.executable, "-I", "-c", "import time; time.sleep(60)"]
    environment = {**os.environ, **broker.child_environment(target, start_new_session=True)}
    retained = None
    actor = None
    try:
        process = platform.spawn_tree(custody.custody_wrapper_argv(sys.executable),
                                      env=environment, start_new_session=False, close_fds=True)
        retained = RetainedProcess(process)
        broker.wait_until_sealed()
        actor = retained.bind_actor()
        assert broker.role_authority.reference()["target"] == actor.verify()
        broker.signal(int(signal.SIGTERM), expected_pid=process.pid)
        assert retained.wait(timeout=3) == -int(signal.SIGTERM)
        assert process.returncode == -int(signal.SIGTERM)
        assert retained.poll() == -int(signal.SIGTERM)
    finally:
        if retained is None:
            broker.abort_before_spawn()
        elif retained.child.returncode is None:
            try:
                os.kill(retained.child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            retained.wait(timeout=3)
        if actor is not None:
            actor.close()
        broker.close()


def test_non_child_same_user_connection_does_not_starve_the_real_child():
    """(c) non-child / N-tier: a silent same-user stray connection is dropped; the real child seals in time.

    Before the accept loop, a stray that connected first held the single accept slot and starved the real
    child until timeout. Now the broker closes the stray after a short read and keeps accepting.
    """
    import os
    import socket
    import threading
    from astrid_runtime import custody_broker as custody

    import tempfile
    import shutil
    from pathlib import Path
    scope_root = Path(tempfile.mkdtemp(prefix="nc-", dir="/tmp"))
    scope = scope_root / "scope"
    platform.private_directory(scope)
    broker = custody.RoleBoundCustodyBroker(role="host", identity_provider=custody.default_process_identity,
        ledger_root=scope / "admission", authority_scope_root=scope,
        authority_journal=scope / "admissions.jsonl", owner_epoch="owner", timeout=20)
    target = [sys.executable, "-I", "-c", "import time; time.sleep(60)"]
    environment = {**os.environ, **broker.child_environment(target, start_new_session=True)}
    process = rogue = None
    try:
        rogue = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rogue.settimeout(10)
        rogue.connect(str(broker.socket_path))  # a silent, unrelated same-user connection first
        process = platform.spawn_tree(custody.custody_wrapper_argv(sys.executable), env=environment,
                                      start_new_session=False, close_fds=True)
        broker.wait_until_sealed()
        with custody.AuthenticatedCleanupActor.retained_child(process, reap_guard=threading.RLock()) as actor:
            assert actor.verify()["pid"] == process.pid  # bound to the real child, never the stray
    finally:
        if rogue is not None:
            rogue.close()
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.wait()
        else:
            broker.abort_before_spawn()
        broker.close()
        shutil.rmtree(scope_root, ignore_errors=True)

def test_registration_frame_pid_must_match_the_kernel_peer_pid(tmp_path):
    """(c) frame pid vs peer: a registration frame that names another pid is refused by kernel identity."""
    import os
    import socket
    import threading
    from astrid_runtime import custody_broker as custody

    scope = tmp_path / "scope"
    platform.private_directory(scope)
    broker = custody.RoleBoundCustodyBroker(role="host", identity_provider=custody.default_process_identity,
        ledger_root=scope / "admission", authority_scope_root=scope,
        authority_journal=scope / "admissions.jsonl", owner_epoch="owner", timeout=10)
    try:
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        peer.settimeout(10)
        peer.connect(str(broker.socket_path))  # the kernel peer pid is this test process
        frame = {"version": custody.PROTOCOL_VERSION, "command": "register_pre_exec", "run_id": broker.run_id,
                 "role": broker.role, "pid": os.getpid() + 1, "ppid": os.getpid(), "argv_digest": "sha256:" + "0" * 64}
        custody._send_frame(peer, frame)
        peer.settimeout(10)
        assert peer.recv(1) == b""  # the broker closed the refused connection (kernel peer pid differs)
        with pytest.raises(custody.CustodyError):
            broker.wait_until_sealed()  # no valid registration arrives, so the deadline expires
        assert broker.registration is None
        peer.close()
    finally:
        broker.abort_before_spawn()
        broker.close()


def test_exited_peer_is_rejected_per_connection_and_the_real_child_still_seals(monkeypatch):
    """G1 (probe EXITED_PEER + recovery): a peer that connects, hands its FD over and exits is rejected alone.

    Expected: the accepted connection is closed and the broker keeps accepting (no error, thread alive). Then a
    real wrapper child registers through the same broker, seals, is bound, and a broker TERM ends it with -15.
    The socket directory is short and task-local to stay under the AF_UNIX path limit.
    """
    import array
    import os
    import shutil
    import socket
    import subprocess
    import tempfile
    import threading
    from pathlib import Path
    from astrid_runtime import custody_broker as cb
    from runtime_protocol.local_execution_supervisor import RetainedProcess

    short_root = Path(tempfile.mkdtemp(prefix="ep-", dir="/tmp"))
    b = None
    try:
        scope = short_root / "s"
        platform.private_directory(scope)
        monkeypatch.setattr(platform, "handoff_socket_parent", lambda: short_root)
        b = cb.RoleBoundCustodyBroker(role="host", identity_provider=cb.default_process_identity,
            ledger_root=scope / "admission", authority_scope_root=scope, authority_journal=scope / "journal", timeout=20)
        a, z = socket.socketpair()
        code = """import array, os, socket, sys
c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); c.connect(sys.argv[1])
s=socket.socket(fileno=int(sys.argv[2])); s.sendmsg([b"x"],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[c.fileno()]))])
"""
        p = subprocess.Popen([sys.executable, "-I", "-c", code, str(b.socket_path), str(z.fileno())], pass_fds=(z.fileno(),))
        z.close()
        _msg, anc, _flags, _addr = a.recvmsg(1, socket.CMSG_SPACE(array.array("i").itemsize))
        fds = array.array("i"); fds.frombytes(anc[0][2]); s = socket.socket(fileno=fds[0]); a.close(); p.wait(timeout=5)
        cb._send_frame(s, {"version": cb.PROTOCOL_VERSION, "command": "register_pre_exec", "run_id": b.run_id,
                           "role": b.role, "pid": p.pid, "ppid": os.getpid(), "argv_digest": "sha256:" + "0" * 64})
        s.settimeout(2)
        assert s.recv(1) == b""  # the broker closed the exited peer's connection (no leak, no timeout)
        s.close()
        assert b._thread.is_alive() and b.error is None  # still accepting; the stray did not end admission

        # Recovery: a real wrapper child registers through the same broker, seals, binds and is signalled.
        target = [sys.executable, "-I", "-c", "import time; time.sleep(20)"]
        child = subprocess.Popen(cb.custody_wrapper_argv(sys.executable),
                                 env={**os.environ, **b.child_environment(target, start_new_session=True)})
        retained = RetainedProcess(child)
        try:
            b.wait_until_sealed()
            retained.bind_actor()
            assert b.registration["pid"] == child.pid
            b.signal(platform.TERM, expected_pid=child.pid)
            assert retained.wait(10) == -platform.TERM
        finally:
            if child.poll() is None:
                child.kill(); child.wait()
    finally:
        if b is not None:
            b.close()
        shutil.rmtree(short_root, ignore_errors=True)


@pytest.mark.parametrize("error", [errno.ENOSYS, errno.ESRCH, errno.EMFILE])
def test_transaction_root_only_falls_back_for_unsupported_pidfd(monkeypatch, error):
    def unavailable(pid):
        raise OSError(error, "unavailable")
    monkeypatch.setattr(platform, "pidfd_open", unavailable)
    with pytest.raises(lpb.LinuxBindingError) as caught:
        lpb.TransactionBoundRoot.open_before_authentication(
            42, birth_id="test", uid=100, process_group=42, session_id=42, expected_clock={})
    assert isinstance(caught.value, lpb.LinuxPidfdUnavailable) is (error == errno.ENOSYS)


def test_bound_reaped_root_requires_kernel_absence_and_unrelated_topology(monkeypatch):
    import copy

    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                             start_new_session=True)
    root = None
    try:
        pid = child.pid
        identity = platform.process_identity(pid)
        clock = lpb.observation_clock()
        root = lpb.TransactionBoundRoot.open_before_authentication(
            pid, birth_id=identity["birth_id"], uid=identity["uid"], process_group=pid, session_id=pid,
            expected_clock=clock)
        native = lpb.LinuxCensus()
        native.status, native.topology_clock = "partial", clock
        assert not root.verify_reaped(native)
        root.signal(platform.TERM)
        child.wait(timeout=8)
        assert root.verify_reaped(native)
        proc = lpb._proc_root()
        for listed in ({pid, os.getpid()}, set()):
            with monkeypatch.context() as mp:
                mp.setattr(lpb, "_census_pids", lambda path: listed)
                assert not root.verify_reaped(native)
        real_stat = os.stat
        for fault in ("positive-pid", "denied-pid", "observer-mismatch", "missing-observer"):
            with monkeypatch.context() as mp:
                def read_stat(path, *args, **kwargs):
                    if path == proc / str(pid):
                        if fault == "positive-pid":
                            return real_stat(proc / "self")
                        if fault == "denied-pid":
                            raise PermissionError(errno.EACCES, "unavailable")
                    if path == proc / str(os.getpid()):
                        if fault == "observer-mismatch":
                            return real_stat(proc)
                        if fault == "missing-observer":
                            raise FileNotFoundError(errno.ENOENT, "unavailable")
                    return real_stat(path, *args, **kwargs)
                mp.setattr(lpb.os, "stat", read_stat)
                assert not root.verify_reaped(native)
        for field in ("parent_pid", "process_group", "session_id"):
            sample = copy.deepcopy(native)
            sample.topology[1] = {"pid": 1, "parent_pid": 0, "process_group": 1, "session_id": 1, field: pid}
            assert not root.verify_reaped(sample)
        for collection in ("live", "exited", "topology", "unknown", "_kthread_witnesses"):
            sample = copy.deepcopy(native)
            getattr(sample, collection)[pid] = {}
            assert not root.verify_reaped(sample)
        sample = copy.deepcopy(native)
        sample.unknown[1] = "missing topology"
        assert not root.verify_reaped(sample)
        sample = copy.deepcopy(native)
        sample.unverified_parents = (pid,)
        assert not root.verify_reaped(sample)
        for name in ("process_group", "session_id"):
            query = getattr(platform, name)
            with monkeypatch.context() as mp:
                mp.setattr(platform, name, lambda p: 1 if p == pid else query(p))
                assert not root.verify_reaped(native)
            with monkeypatch.context() as mp:
                def denied(p):
                    if p == pid:
                        raise PermissionError(errno.EPERM, "denied")
                    return query(p)
                mp.setattr(platform, name, denied)
                assert not root.verify_reaped(native)
            with monkeypatch.context() as mp:
                mp.setattr(platform, name, lambda p: 0 if p == os.getpid() else query(p))
                assert not root.verify_reaped(native)
        with monkeypatch.context() as mp:
            mp.setattr(lpb, "observation_clock", lambda: None)
            assert not root.verify_reaped(native)
    finally:
        if root is not None:
            root.close()
        if child.poll() is None:
            child.kill()
            child.wait()


def test_real_reaped_bound_root_reaches_checked_batch_with_original_birth(monkeypatch, tmp_path):
    # The root, its transaction fd, epoch, TERM, kernel absence and provider
    # exit checks are real. A synthetic proc row is used for the denied batch
    # since this test user cannot create a kernel thread.
    from runtime_protocol import process_binding
    from tests.test_namespace_denied_kthreads import stat_line

    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
    root = None
    writers = []
    try:
        pid = child.pid
        clock = lpb.observation_clock()
        identity = platform.process_identity(pid)
        root = lpb.TransactionBoundRoot.open_before_authentication(
            pid, birth_id=identity["birth_id"], uid=identity["uid"], process_group=pid, session_id=pid,
            expected_clock=clock)
        root.signal(platform.TERM)
        child.wait(timeout=8)
        native = lpb.LinuxCensus()
        native.status = "partial"
        native.topology_clock = clock
        native.topology_scope = {k: clock[k] for k in ("boot_id", "pidns_inode")}
        candidate = pid + 1
        ticks = int(root._proc_witness[2][0][0]) + 1
        row = tmp_path / str(candidate)
        row.mkdir()
        (row / "stat").write_text(stat_line(candidate, ticks=ticks))
        (row / "status").write_text("Uid:\t0 0 0 0\n")
        real_stat = os.stat
        def deny(path, *args, **kw):
            if path == "ns/pid" and kw.get("dir_fd") is not None:
                raise PermissionError()
            return real_stat(path, *args, **kw)
        monkeypatch.setattr(lpb.os, "stat", deny)
        with pytest.raises(lpb._CensusIdentityUnavailable) as captured:
            lpb._read_census_record(tmp_path, candidate, clock["boot_id"], capture_kthreads=True)
        native.unknown[candidate] = str(captured.value)
        native._kthread_witnesses[candidate] = captured.value.kthread_witness
        native.topology[candidate] = dict(pid=candidate, parent_pid=2, process_group=0, session_id=0,
                                          start_ticks=str(ticks), kind="live")
        proc = lpb._proc_root()
        # Clock reads continue to use the real mount.
        def clock_now():
            return {**lpb._census_topology_scope(proc, lpb._census_boot(proc)), **lpb._read_age_eligible_clock(proc)}
        monkeypatch.setattr(lpb, "observation_clock", clock_now)
        monkeypatch.setattr(lpb, "_proc_root", lambda: tmp_path)
        verify_reaped = root.verify_reaped
        def verify_against_real_proc(snapshot):
            with monkeypatch.context() as mp:
                mp.setattr(lpb, "_proc_root", lambda: proc)
                return verify_reaped(snapshot)
        monkeypatch.setattr(root, "verify_reaped", verify_against_real_proc)
        def batch_fd(other):
            assert other == candidate
            reader, writer = os.pipe()
            writers.append(writer)
            return reader
        monkeypatch.setattr(platform, "pidfd_open", batch_fd)
        assert process_binding.prove_namespace_denied_kthreads(
            native, denied_pids=(candidate,), custody_root_pid=pid, custody_root_birth_id=identity["birth_id"],
            custody_process_group=pid, custody_session_id=pid, custody_observation_clock=clock,
            bound_root=root)
    finally:
        for writer in writers:
            os.close(writer)
        if root is not None:
            root.close()
        if child.poll() is None:
            child.kill()
            child.wait()


@pytest.mark.parametrize("failure", ["exited", "wrong-uid", "wrong-birth", "clock-changed", "identity-permission"])
def test_natural_exit_is_distinguished_from_live_binding_failures(monkeypatch, failure):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
    root = None
    try:
        identity = platform.process_identity(child.pid)
        root = lpb.TransactionBoundRoot.open_before_authentication(
            child.pid, birth_id=identity["birth_id"], uid=identity["uid"],
            process_group=child.pid, session_id=child.pid, expected_clock=lpb.observation_clock())
        if failure == "exited":
            child.terminate()
            child.wait(timeout=5)
            with pytest.raises(lpb.LinuxTransactionRootExited):
                root.verify(process_group=child.pid, session_id=child.pid)
            assert root.exited() and not root.term_sent
        else:
            if failure == "wrong-uid":
                monkeypatch.setattr(platform, "process_identity", lambda pid: dict(identity, uid=identity["uid"] + 1))
            elif failure == "wrong-birth":
                monkeypatch.setattr(platform, "process_identity", lambda pid: dict(identity, birth_id="another"))
            elif failure == "clock-changed":
                monkeypatch.setattr(lpb, "observation_clock", lambda: {})
            elif failure == "identity-permission":
                def unavailable(pid):
                    raise PermissionError(errno.EPERM, "identity unavailable")
                monkeypatch.setattr(platform, "process_identity", unavailable)
            with pytest.raises((lpb.LinuxBindingError, PermissionError)) as caught:
                root.verify(process_group=child.pid, session_id=child.pid)
            assert not isinstance(caught.value, lpb.LinuxTransactionRootExited)
            assert not root.term_sent
    finally:
        if root is not None:
            root.close()
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)


@pytest.mark.parametrize("outcome,proven", [
    ("reaped-before-fdinfo", True), ("reaped-before-signal-zero", True),
    ("negative-pid-while-live", False), ("esrch-while-live", False),
    ("other-pid-after-reap", False), ("denied-after-reap", False), ("unreadable-fdinfo", False),
])
def test_root_exit_after_opening_poll_keeps_unrelated_errors(monkeypatch, outcome, proven):
    from pathlib import Path

    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
    root = None
    try:
        identity = platform.process_identity(child.pid)
        root = lpb.TransactionBoundRoot.open_before_authentication(
            child.pid, birth_id=identity["birth_id"], uid=identity["uid"],
            process_group=child.pid, session_id=child.pid, expected_clock=lpb.observation_clock())
        reads = []
        probes = []
        def reap():
            child.terminate()
            child.wait(timeout=5)
            assert root.exited() and not root.term_sent
        original_read = Path.read_text
        def read_info(path, *args, **kw):
            if path == Path(f"/proc/self/fdinfo/{root._fd}"):
                reads.append(True)
                if outcome == "reaped-before-fdinfo":
                    reap()
                    value = original_read(path, *args, **kw)
                    assert any(line.split() == ["Pid:", "-1"] for line in value.splitlines())
                    return value
                if outcome == "negative-pid-while-live":
                    return "Pid: -1\n"
                if outcome == "other-pid-after-reap":
                    reap()
                    return f"Pid: {child.pid + 1}\n"
                if outcome == "unreadable-fdinfo":
                    reap()
                    raise PermissionError(errno.EACCES, "unreadable fdinfo")
            return original_read(path, *args, **kw)
        original_send = platform.pidfd_send_signal
        def signal_zero(fd, sig):
            assert fd == root._fd and sig == 0
            probes.append(True)
            if outcome == "reaped-before-signal-zero":
                reap()
            elif outcome == "esrch-while-live":
                raise ProcessLookupError(errno.ESRCH, "no process")
            elif outcome == "denied-after-reap":
                reap()
                raise PermissionError(errno.EPERM, "denied")
            return original_send(fd, sig)
        monkeypatch.setattr(Path, "read_text", read_info)
        monkeypatch.setattr(platform, "pidfd_send_signal", signal_zero)
        with pytest.raises(lpb.LinuxBindingError) as caught:
            root.verify(process_group=child.pid, session_id=child.pid)
        assert isinstance(caught.value, lpb.LinuxTransactionRootExited) is proven
        assert reads and bool(probes) == (outcome in ("reaped-before-signal-zero", "esrch-while-live", "denied-after-reap"))
    finally:
        if root is not None:
            root.close()
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
