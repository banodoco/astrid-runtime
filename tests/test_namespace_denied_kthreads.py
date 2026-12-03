"""Kernel-thread classification uses real stat parsing and a batch liveness check."""
import os
from types import SimpleNamespace

import pytest

from runtime_protocol import linux_process_binding as linux
from runtime_protocol import platform, process_binding

pytestmark = pytest.mark.skipif(not hasattr(os, "O_DIRECTORY") or not hasattr(linux.select, "poll"),
                                reason="requires Linux-style directory reads and poll")
BOOT = "b38142f7-84c5-487d-95a4-8180cbff3972"
FLAGS = 0x4208060
SCOPE = {"boot_id": BOOT, "pidns_inode": 77}
CLOCK = {**SCOPE, "time_ns_inode": 14, "boottime_offset_ns": 0}


def stat_line(pid, *, ticks=50, parent=2, group=0, session=0, flags=FLAGS):
    fields = ["I", str(parent), str(group), str(session)] + ["0"] * 16
    fields[6] = str(flags)
    fields[19] = str(ticks)
    return f"{pid} (test worker) {' '.join(fields)}\n"


@pytest.fixture
def sample(tmp_path, monkeypatch):
    monkeypatch.setattr(linux, "_proc_root", lambda: tmp_path)
    monkeypatch.setattr(linux, "observation_clock", lambda: dict(CLOCK))
    monkeypatch.setattr(process_binding, "sys", SimpleNamespace(platform="linux"))
    birth = platform.linux_birth_id("40", **SCOPE)
    native = linux.LinuxCensus()
    native.status = "partial"
    native.topology_scope, native.topology_clock = SCOPE, CLOCK
    native.live[90] = dict(pid=90, parent_pid=1, process_group=90, session_id=90, birth_id=birth, uid=100)
    native.topology[90] = dict(pid=90, parent_pid=1, process_group=90, session_id=90,
                               start_ticks="40", kind="live")
    original_stat = os.stat
    def deny(path, *args, **kwargs):
        if path == "ns/pid" and kwargs.get("dir_fd") is not None:
            raise PermissionError()
        return original_stat(path, *args, **kwargs)
    monkeypatch.setattr(linux.os, "stat", deny)
    writers = {}
    def pidfd(pid):
        fd, writers[pid] = os.pipe()
        return fd
    monkeypatch.setattr(platform, "pidfd_open", pidfd)

    def put(pid, **kw):
        path = tmp_path / str(pid)
        path.mkdir(exist_ok=True)
        (path / "stat").write_text(stat_line(pid, **kw))
        (path / "status").write_text("Uid:\t0 0 0 0\n")
        with pytest.raises(linux._CensusIdentityUnavailable) as denial:
            linux._read_census_record(tmp_path, pid, BOOT, capture_kthreads=True)
        witness = getattr(denial.value, "kthread_witness", None)
        if witness is not None:
            native._kthread_witnesses[pid] = witness
        ticks, parent, group, session, kind = denial.value.stat_observations[0]
        native.topology[pid] = dict(pid=pid, parent_pid=parent, process_group=group,
                                    session_id=session, start_ticks=ticks, kind=kind)
        native.unknown[pid] = str(denial.value)
        return path / "stat"

    def prove(*pids):
        return process_binding.prove_namespace_denied_kthreads(
            native, denied_pids=frozenset(pids), custody_root_pid=90, custody_root_birth_id=birth,
            custody_process_group=90, custody_session_id=90, custody_observation_clock=CLOCK)
    yield SimpleNamespace(put=put, prove=prove, native=native, writers=writers)
    for fd in writers.values():
        os.close(fd)


@pytest.mark.parametrize("pid,parent,flags,accepted", [
    (81, 2, FLAGS, True), (2, 0, FLAGS, True), (81, 2, 0x60, False),
    (81, 1, FLAGS, False), (2, 0, 0, False),
])
def test_requires_both_kernel_bit_and_parent(sample, pid, parent, flags, accepted):
    sample.put(pid, parent=parent, flags=flags)
    assert sample.prove(pid) is accepted


def test_detached_userspace_session_leader_observation_refused(sample):
    # Observable state from the independent native review after reparenting.
    sample.put(81, parent=1, group=81, session=81, flags=0x400000)
    assert not sample.prove(81)


@pytest.mark.parametrize("change", ["flags", "ticks", "pid", "reuse", "bad", "no-stat", "denied",
                                    "wrong-clock", "related-child", "root-birth", "no-witness"])
def test_close_refuses_inconsistent_observation(sample, monkeypatch, change):
    path = sample.put(81)
    if change == "flags":
        path.write_text(stat_line(81, flags=FLAGS ^ 0x40))
    elif change == "ticks":
        path.write_text(stat_line(81, ticks=51))
    elif change == "pid":
        path.write_text(stat_line(82))
    elif change == "reuse":
        path.parent.rename(path.parent.with_name("old"))
        path.parent.mkdir()
        path.write_text(stat_line(81, flags=0, ticks=50))
    elif change == "bad":
        path.write_text("malformed")
    elif change == "no-stat":
        path.unlink()
    elif change == "denied":
        monkeypatch.setattr(linux, "_read_census_stat", lambda *a, **kw: (_ for _ in ()).throw(PermissionError()))
    elif change == "wrong-clock":
        monkeypatch.setattr(linux, "observation_clock", lambda: None)
    elif change == "related-child":
        sample.native.topology[91] = dict(sample.native.topology[90], parent_pid=81)
    elif change == "root-birth":
        sample.native.live[90]["birth_id"] = "wrong"
    else:
        sample.native._kthread_witnesses.clear()
    assert not sample.prove(81)


@pytest.mark.parametrize("mutation", ["none", "flag", "start", "userspace", "earlier-exit"])
def test_batch_rechecks_after_open_and_after_scope_close(sample, monkeypatch, mutation):
    first = sample.put(81)
    sample.put(82)
    original_clock = linux.observation_clock
    calls = 0
    def clock():
        nonlocal calls
        calls += 1
        if calls == 2:
            if mutation == "flag":
                first.write_text(stat_line(81, flags=FLAGS ^ 0x40))
            elif mutation == "start":
                first.write_text(stat_line(81, ticks=52))
            elif mutation == "userspace":
                first.write_text(stat_line(81, flags=0, parent=90, ticks=52))
        return original_clock()
    monkeypatch.setattr(linux, "observation_clock", clock)
    read = linux._read_census_stat
    def observe(fd, pid, **kw):
        if calls == 2 and pid == 82 and mutation == "earlier-exit":
            os.close(sample.writers.pop(81))
        return read(fd, pid, **kw)
    monkeypatch.setattr(linux, "_read_census_stat", observe)
    assert sample.prove(81, 82) is (mutation == "none")
    assert calls == 2


def test_flag_change_during_denial_capture_yields_no_witness(sample, monkeypatch):
    read = linux._read_census_stat
    calls = 0
    def changing(fd, pid, **kwargs):
        nonlocal calls
        calls += 1
        stat, flags = read(fd, pid, **kwargs)
        return stat, flags if calls == 1 else flags ^ 0x40
    monkeypatch.setattr(linux, "_read_census_stat", changing)
    sample.put(81)
    assert calls == 2 and 81 not in sample.native._kthread_witnesses
    assert not sample.prove(81)


def test_missing_namespace_is_not_a_permission_witness(sample, monkeypatch):
    real_stat = os.stat
    def missing(path, *args, **kwargs):
        if path == "ns/pid" and "dir_fd" in kwargs:
            raise FileNotFoundError()
        return real_stat(path, *args, **kwargs)
    monkeypatch.setattr(os, "stat", missing)
    sample.put(81)
    assert not sample.prove(81)


@pytest.mark.parametrize("closing_valid", [False, True])
def test_bound_root_is_revalidated_at_batch_close(sample, monkeypatch, closing_valid):
    sample.put(81)
    native = sample.native
    birth = native.live.pop(90)["birth_id"]
    native.exited[90] = birth
    native.topology[90]["kind"] = "exited"
    root = object.__new__(linux.TransactionBoundRoot)
    root.pid, root.birth_id, root.clock = 90, birth, CLOCK
    checks = iter([True, closing_valid])
    monkeypatch.setattr(root, "verify_zombie", lambda snapshot: snapshot is native and next(checks))
    assert process_binding.prove_namespace_denied_kthreads(
        native, denied_pids=(81,), custody_root_pid=90, custody_root_birth_id=birth,
        custody_process_group=90, custody_session_id=90, custody_observation_clock=CLOCK,
        bound_root=root) is closing_valid
    assert list(checks) == []


def test_bound_root_closing_observation_precedes_final_liveness_poll(sample, monkeypatch):
    sample.put(81)
    native = sample.native
    root = object.__new__(linux.TransactionBoundRoot)
    root.pid, root.birth_id, root.clock = 90, native.live.pop(90)["birth_id"], CLOCK
    native.exited[90] = root.birth_id
    native.topology[90]["kind"] = "exited"
    def verify(snapshot):
        assert snapshot is native
        if 81 in sample.writers:
            os.close(sample.writers.pop(81))
        return True
    monkeypatch.setattr(root, "verify_zombie", verify)
    assert not process_binding.prove_namespace_denied_kthreads(
        native, denied_pids=(81,), custody_root_pid=90, custody_root_birth_id=root.birth_id,
        custody_process_group=90, custody_session_id=90, custody_observation_clock=CLOCK, bound_root=root)


@pytest.mark.parametrize("fault", ["none", "same-tick", "userspace", "conflicting-root",
                                   "closing-absence", "denied-exit-during-close"])
def test_bound_absent_root_batch_keeps_each_obligation(sample, monkeypatch, fault):
    native = sample.native
    birth = native.live.pop(90)["birth_id"]
    del native.topology[90]
    sample.put(81, ticks=40 if fault == "same-tick" else 50, parent=2 if fault != "userspace" else 1)
    root = object.__new__(linux.TransactionBoundRoot)
    root.pid, root.birth_id, root.clock = 90, birth, CLOCK
    root._proc_witness = (1, 1, (("40", 1, 90, 90, "live"), 0))
    if fault == "conflicting-root":
        native.topology[90] = dict(native.topology[81], pid=90)
    calls = []
    def check(snapshot):
        assert snapshot is native
        calls.append(True)
        if len(calls) == 2 and fault == "denied-exit-during-close":
            os.close(sample.writers.pop(81))
        return len(calls) < 2 or fault != "closing-absence"
    monkeypatch.setattr(root, "verify_reaped", check)
    assert process_binding.prove_namespace_denied_kthreads(
        native, denied_pids=(81,), custody_root_pid=90, custody_root_birth_id=birth,
        custody_process_group=90, custody_session_id=90, custody_observation_clock=CLOCK,
        bound_root=root) is (fault == "none")
    if fault == "none":
        assert len(calls) == 2
