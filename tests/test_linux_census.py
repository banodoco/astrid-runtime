"""38-04: Linux observation parity, exit witnesses and census races."""
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from runtime_protocol import linux_process_binding as linux
from runtime_protocol import platform, process_binding
from tests.lanes import requires_linux_procfs_census


BOOT = "b38142f7-84c5-487d-95a4-8180cbff3972"


@requires_linux_procfs_census
def test_native_live_and_unreaped_child_birth_parity():
    child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                             stdin=subprocess.PIPE)
    try:
        own = platform.process_identity(os.getpid())
        expected = platform.process_identity(child.pid)
        assert own and expected
        assert platform.process_birth_matches(expected["birth_id"], expected["birth_id"]) is True
        ticks = process_binding.birth_ticks(child.pid)
        assert ticks and ticks.isascii() and ticks.isdigit()
        assert expected["birth_id"].startswith("proc-start-ticks:" + ticks + ";")
        assert process_binding.zombie_birth(child.pid) is None
        live = process_binding.census()
        assert live.status in ("complete", "partial"), live.failure
        assert live.live[os.getpid()] == own
        assert live.live[child.pid] == expected
        assert child.pid not in live.exited
        assert child.pid not in live.unverified_parents

        child.stdin.close()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG):
                break
            time.sleep(0.01)
        else:
            pytest.fail("child did not exit before deadline")
        # waitid(WNOWAIT) preserves the original PID until our sole waiter reaps.
        assert platform.process_identity(child.pid) is None
        assert process_binding.birth_ticks(child.pid) is None
        assert process_binding.zombie_birth(child.pid) == expected["birth_id"]
        exited = process_binding.census()
        assert child.pid not in exited.live
        assert exited.exited[child.pid] == expected["birth_id"]
        assert child.wait(timeout=5) == 0
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        if child.stdin is not None:
            child.stdin.close()


def _record(pid, ppid, ticks, kind="live"):
    return ({"pid": pid, "uid": 501, "parent_pid": ppid,
             "process_group": 20, "session_id": 20,
             "birth_id": platform.linux_birth_id(str(ticks), boot_id=BOOT, pidns_inode=7)},
            kind, str(ticks))


def _census_fixture(monkeypatch, observations, final_pids=None):
    # Only dispatch selection is simulated: pure census logic runs on every OS.
    monkeypatch.setattr(process_binding, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(linux, "_census_boot", lambda root: BOOT)
    first = set(observations)
    scans = iter((first, first if final_pids is None else final_pids))
    monkeypatch.setattr(linux, "_census_pids", lambda root: next(scans))
    rows = {pid: iter(values) for pid, values in observations.items()}

    def read(root, pid, boot):
        assert boot == BOOT
        if pid not in rows:
            return None  # A newly enumerated PID can vanish before its read.
        value = next(rows[pid])
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(linux, "_read_census_record", read)


def test_census_separates_live_zombie_and_dying(monkeypatch):
    parent = _record(20, 0, 100)
    live = _record(21, 20, 101)
    zombie = _record(22, 20, 102, "exited")
    dying = _record(23, 20, 103, "dying")
    _census_fixture(monkeypatch, {20: [parent, parent], 21: [live, live],
                                 22: [zombie, zombie], 23: [dying]})
    result = process_binding.census()
    assert result.status == "partial"
    assert result.failure
    assert result.live == {20: parent[0], 21: live[0]}
    assert result.exited == {22: zombie[0]["birth_id"]}
    assert 23 in result.unknown
    assert result.unverified_parents == ()


def test_complete_census_reports_no_unknown_rows(monkeypatch):
    parent = _record(20, 0, 100)
    child = _record(21, 20, 101)
    _census_fixture(monkeypatch, {20: [parent, parent], 21: [child, child]})
    result = process_binding.census()
    assert result.status == "complete"
    assert result.failure is None
    assert result.unknown == {}
    assert result.unverified_parents == ()


def test_recycled_parent_and_reparented_child_cannot_supply_continuity(monkeypatch):
    parent = _record(20, 0, 100)
    replacement = _record(20, 0, 200)
    child = _record(21, 20, 101)
    reparented = _record(22, 20, 102)
    fresh = _record(22, 1, 102)
    _census_fixture(monkeypatch, {20: [parent, replacement], 21: [child, child],
                                 22: [reparented, fresh]})
    result = process_binding.census()
    assert result.status == "partial"
    assert set(result.unknown) == {20, 22}
    assert result.live == {21: child[0]}
    assert result.unverified_parents == (21,)
    assert result.exited == {}


def test_parent_newer_than_child_cannot_supply_continuity(monkeypatch):
    parent = _record(20, 0, 200)
    child = _record(21, 20, 101)
    _census_fixture(monkeypatch, {20: [parent, parent], 21: [child, child]})
    result = process_binding.census()
    assert result.status == "partial"
    assert result.unverified_parents == (21,)


def test_denied_vanished_and_new_rows_are_explicit(monkeypatch):
    live = _record(20, 0, 100)
    _census_fixture(monkeypatch, {20: [live, live], 21: [PermissionError("denied")],
                                 22: [None]}, final_pids={20, 21, 23})
    result = process_binding.census()
    assert result.status == "partial"
    assert result.live == {20: live[0]}
    assert set(result.unknown) == {21, 22, 23}
    assert result.exited == {}


def test_unavailable_census_is_not_an_empty_success(monkeypatch):
    monkeypatch.setattr(process_binding, "sys", SimpleNamespace(platform="linux"))
    def denied(root):
        raise PermissionError("boot denied")

    monkeypatch.setattr(linux, "_census_boot", denied)
    result = process_binding.census()
    assert result.status == "unavailable"
    assert "boot denied" in result.failure
    assert not result.live and not result.exited
    with pytest.raises(OSError, match="boot denied"):
        process_binding.zombie_birth(20)


@requires_linux_procfs_census
def test_proc_record_does_not_splice_reparented_topology(monkeypatch, tmp_path):
    proc = tmp_path / "20"
    proc.mkdir()
    (proc / "status").write_bytes(b"Uid:\t501\t501\t501\t501\n")
    snapshots = iter([("42", 10, 20, 20, "live"), ("42", 1, 20, 20, "live")])
    monkeypatch.setattr(linux, "_read_census_stat", lambda directory, pid: next(snapshots))
    with pytest.raises(OSError, match="topology changed"):
        linux._read_census_record(tmp_path, 20, None)


def test_birth_builder_preserves_partial_scope_without_promoting_it():
    scoped = platform.linux_birth_id("42", boot_id=BOOT, pidns_inode=7)
    assert scoped == f"proc-start-ticks:42;boot:{BOOT};pidns:7"
    for partial in (platform.linux_birth_id("42"),
                    platform.linux_birth_id("42", boot_id=BOOT),
                    platform.linux_birth_id("42", pidns_inode=7)):
        assert platform.process_birth_matches(partial, scoped) is None
    with pytest.raises(ValueError, match="start tick"):
        platform.linux_birth_id("bad")


def test_status_uid_is_effective_not_real_saved_or_filesystem():
    assert linux._parse_census_uid([b"Name: worker\n", b"Uid:\t1001\t1002\t1003\t1004\n"]) == 1002


@pytest.mark.parametrize("lines", [
    [],
    [b"Uid: 1 2 3"],
    [b"Uid: 1 -2 3 4"],
    [b"Uid: 1 root 3 4"],
    [b"Uid: 1 4294967295 3 4"],
    [b"Uid: 1 2 3 4", b"Uid: 5 6 7 8"],
], ids=["absent", "short", "negative", "nonnumeric", "out-of-range", "duplicate"])
def test_malformed_status_uid_is_not_an_observation(lines):
    with pytest.raises(OSError, match="status uid"):
        linux._parse_census_uid(lines)


@requires_linux_procfs_census
def test_proc_record_uses_status_uid_not_directory_owner(monkeypatch, tmp_path):
    proc = tmp_path / "20"
    proc.mkdir()
    actual_owner = proc.stat().st_uid
    effective_uid = 1002 if actual_owner != 1002 else 1003
    (proc / "status").write_text(f"Uid: 1001 {effective_uid} 1004 1005\n")
    monkeypatch.setattr(linux, "_read_census_stat", lambda directory, pid: ("42", 10, 20, 20, "live"))
    row, kind, ticks = linux._read_census_record(tmp_path, 20, None)
    assert row["uid"] == effective_uid != actual_owner
    assert kind == "live" and ticks == "42"


@requires_linux_procfs_census
def test_proc_record_rejects_uid_change_and_missing_status(monkeypatch, tmp_path):
    proc = tmp_path / "20"
    proc.mkdir()
    monkeypatch.setattr(linux, "_read_census_stat", lambda directory, pid: ("42", 10, 20, 20, "live"))
    with pytest.raises(OSError, match="effective UID observation unavailable"):
        linux._read_census_record(tmp_path, 20, None)
    observations = iter((1002, 1003))
    monkeypatch.setattr(linux, "_read_census_uid", lambda directory: next(observations))
    with pytest.raises(OSError, match="effective UID or topology changed"):
        linux._read_census_record(tmp_path, 20, None)


def _native_nondumpable_self_observation():
    # Do not change the pytest process's dumpability. The disposable child
    # observes its own namespace; a different observer may be denied access.
    script = """
import ctypes
import json
import os
import sys
from pathlib import Path
from runtime_protocol import linux_process_binding as linux
from runtime_protocol import platform
if not __debug__ or sys.platform != 'linux':
    raise RuntimeError('native census observation requires Linux with assertions enabled')
libc = ctypes.CDLL(None, use_errno=True)
assert libc.prctl(4, 0, 0, 0, 0) == 0, ctypes.get_errno()  # PR_SET_DUMPABLE
dumpable = libc.prctl(3, 0, 0, 0, 0)  # PR_GET_DUMPABLE
assert dumpable == 0
pid = os.getpid()
root = Path('/proc')
row, kind, _ = linux._read_census_record(root, pid, linux._census_boot(root))
assert kind == 'live'
assert row['uid'] == os.geteuid()
assert row['birth_id'] == platform.process_identity(pid)['birth_id']
proc = root / str(pid)
status_uid = [line.split() for line in (proc / 'status').read_text().splitlines()
              if line.startswith('Uid:')]
assert len(status_uid) == 1 and len(status_uid[0]) == 5
status_euid = int(status_uid[0][2])
assert status_euid == os.geteuid()
print(json.dumps({'effective_uid': os.geteuid(), 'proc_owner': proc.stat().st_uid,
                  'observed_uid': row['uid'], 'status_euid': status_euid,
                  'dumpable': dumpable, 'birth_id': row['birth_id'],
                  'kernel': os.uname().release, 'uid_map': (proc / 'uid_map').read_text(),
                  'pidns': os.readlink(proc / 'ns/pid'),
                  'userns': os.readlink(proc / 'ns/user')}))
"""
    import json
    completed = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=10)
    assert completed.returncode == 0, (completed.stdout, completed.stderr)
    result = json.loads(completed.stdout)
    assert result["observed_uid"] == result["effective_uid"] == result["status_euid"]
    assert result["dumpable"] == 0
    return result


@requires_linux_procfs_census
def test_native_nondumpable_self_observes_effective_uid():
    # Ordinary CI proves real nondumpable EUID/birth semantics, not venue
    # capability. Equal owner/EUID here is neither a skip nor strict proof.
    _native_nondumpable_self_observation()


def _require_strict_native_unequal_owner_witness():
    """Mandatory separate native qualification; never satisfied by ordinary CI."""
    if not __debug__ or sys.platform != "linux":
        raise RuntimeError("strict native witness requires Linux with assertions enabled")
    result = _native_nondumpable_self_observation()
    import json
    print(json.dumps(result, sort_keys=True), flush=True)
    assert result["effective_uid"] != 0, "strict witness requires unprivileged EUID"
    assert result["proc_owner"] != result["effective_uid"], "venue did not produce unequal proc owner/EUID"


def test_census_dispatch_refuses_unsupported_os(monkeypatch):
    monkeypatch.setattr(process_binding, "sys", SimpleNamespace(platform="darwin"))
    for call in (process_binding.census, lambda: process_binding.zombie_birth(1),
                 lambda: process_binding.birth_ticks(1)):
        with pytest.raises(NotImplementedError):
            call()


def _topology_fixture(monkeypatch, observations, scopes=None):
    scopes = iter(scopes if scopes is not None else [
        {"boot_id": BOOT, "pidns_inode": 7}, {"boot_id": BOOT, "pidns_inode": 7}])
    monkeypatch.setattr(linux, "_census_topology_scope", lambda root, boot: next(scopes))
    rows = {pid: iter(values) for pid, values in observations.items()}

    def read(root, pid):
        if pid not in rows:
            raise FileNotFoundError(pid)
        value = next(rows[pid])
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(linux, "_read_census_topology", read)


def test_scoped_topology_keeps_denied_identity_unknown(monkeypatch):
    full = _record(20, 0, 100)
    parent = ("100", 0, 20, 20, "live")
    older = ("90", 1, 1, 1, "live")
    child = ("101", 20, 20, 20, "live")
    _census_fixture(monkeypatch, {20: [full, full],
                                 21: [linux._CensusIdentityUnavailable("namespace denied", stat_observations=(older,))],
                                 22: [linux._CensusIdentityUnavailable("uid denied", stat_observations=(child,))]})
    _topology_fixture(monkeypatch, {20: [parent, parent], 21: [older, older], 22: [child, child]})
    result = process_binding.census(include_topology=True)
    assert result.status == "partial" and result.failure
    assert set(result.unknown) == {21, 22}
    assert result.live == {20: full[0]} and not result.exited
    assert result.topology_scope == {"boot_id": BOOT, "pidns_inode": 7}
    assert result.topology[21] == {"pid": 21, "parent_pid": 1, "process_group": 1,
                                   "session_id": 1, "start_ticks": "90", "kind": "live"}
    assert result.topology[22]["parent_pid"] == 20
    assert set(result.topology[22]) == set(result.topology[21])
    assert "uid" not in result.topology[22] and "birth_id" not in result.topology[22]


def test_scoped_topology_rejects_churn_denied_stat_and_disagreement(monkeypatch):
    full = _record(20, 0, 100)
    changed = _record(24, 20, 110)
    replaced = _record(24, 20, 111)
    first = ("100", 1, 20, 20, "live")  # disagrees with full row
    child = ("101", 20, 20, 20, "live")
    moved = ("101", 1, 20, 20, "live")
    _census_fixture(monkeypatch, {20: [full, full],
                                 21: [linux._CensusIdentityUnavailable("namespace denied", stat_observations=(child,))],
                                 22: [linux._CensusIdentityUnavailable("uid denied", stat_observations=(child,))], 23: [None],
                                 24: [changed, replaced], 26: [None],
                                 27: [OSError("topology changed")]},
                    final_pids={20, 21, 22, 24, 25, 26, 27})
    _topology_fixture(monkeypatch, {20: [first, first], 21: [child, moved],
                                  22: [PermissionError("stat denied")],
                                  23: [child, child], 24: [child, child],
                                  26: [child, child], 27: [child, child]})
    result = process_binding.census(include_topology=True)
    assert result.status == "partial"
    assert set(result.unknown) == {21, 22, 23, 24, 25, 26, 27}
    assert result.topology == {}
    assert result.live == {20: full[0]}


def test_scoped_topology_discards_rows_when_mount_scope_changes(monkeypatch):
    sample = ("100", 1, 20, 20, "live")
    _census_fixture(monkeypatch, {20: [linux._CensusIdentityUnavailable("namespace denied", stat_observations=(sample,))]})
    _topology_fixture(monkeypatch, {20: [sample, sample]}, [
        {"boot_id": BOOT, "pidns_inode": 7}, {"boot_id": BOOT, "pidns_inode": 8}])
    result = process_binding.census(include_topology=True)
    assert result.status == "partial" and 20 in result.unknown
    assert result.topology_scope is None and not result.topology


@requires_linux_procfs_census
def test_native_scoped_topology_matches_owned_self_coordinates():
    result = process_binding.census(include_topology=True)
    pid = os.getpid()
    own = platform.process_identity(pid)
    assert own is not None
    assert result.topology_scope is not None
    row = result.topology[pid]
    assert row["pid"] == pid
    assert row["parent_pid"] == own["parent_pid"]
    assert row["process_group"] == own["process_group"]
    assert row["session_id"] == own["session_id"]
    assert own["birth_id"].startswith("proc-start-ticks:" + row["start_ticks"] + ";")
    assert "uid" not in row and "birth_id" not in row



@requires_linux_procfs_census
@pytest.mark.parametrize("failure", ["uid", "namespace"])
@pytest.mark.parametrize("contradiction", [False, True])
def test_scoped_topology_checks_intervening_stat_on_identity_failure(
        monkeypatch, tmp_path, failure, contradiction):
    proc = tmp_path / "21"
    proc.mkdir()
    if failure == "namespace":
        (proc / "status").write_bytes(b"Uid: 501 501 501 501\n")
    # A/A/B/A/A is the exact reviewer counterexample. Use real record and
    # topology readers; only kernel stat samples and sweep scope are modeled.
    outer = ("90", 1, 1, 1, "live")
    inner = ("90", 1, 20, 1, "live") if contradiction else outer
    snapshots = iter((outer, outer, inner, outer, outer))
    monkeypatch.setattr(linux, "_proc_root", lambda: tmp_path)
    monkeypatch.setattr(linux, "_census_boot", lambda root: BOOT)
    monkeypatch.setattr(linux, "_census_pids", lambda root: {21})
    monkeypatch.setattr(linux, "_census_topology_scope",
                        lambda root, boot: {"boot_id": BOOT, "pidns_inode": 7})
    monkeypatch.setattr(linux, "_read_census_stat", lambda directory, pid: next(snapshots))
    result = process_binding.census(include_topology=True)
    assert result.status == "partial" and 21 in result.unknown
    assert not result.live and not result.exited
    assert (21 in result.topology) is not contradiction
    if not contradiction:
        assert result.topology[21]["process_group"] == 1
        assert "uid" not in result.topology[21] and "birth_id" not in result.topology[21]
    with pytest.raises(StopIteration):
        next(snapshots)


def _clock(offset=0):
    return {"time_ns_inode": 42, "boottime_offset_ns": offset,
            "clock_ticks_per_second": 100}


@pytest.mark.parametrize("sweep_offset", [0, -2_000_000_000])
def test_scoped_topology_clock_requires_original_comparable_birth_clock(monkeypatch, sweep_offset):
    monkeypatch.setattr(process_binding, "sys", SimpleNamespace(platform="linux"))
    scope = {"boot_id": BOOT, "pidns_inode": 7}
    monkeypatch.setattr(linux, "_census_boot", lambda root: BOOT)
    monkeypatch.setattr(linux, "_census_topology_scope", lambda root, boot: scope)
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock())
    bound_before = process_binding.observation_clock()
    # Simulated original bound birth read at 4000; the clock is retained
    # contemporaneously, never inferred later from the birth string.
    bound = platform.linux_birth_id("4000", boot_id=BOOT, pidns_inode=7)
    assert process_binding.observation_clock() == bound_before
    assert bound_before == {**scope, **_clock()}
    assert bound.startswith("proc-start-ticks:4000;")
    sample = ("3900", 1, 1, 1, "live")
    _census_fixture(monkeypatch, {21: [linux._CensusIdentityUnavailable(
        "namespace denied", stat_observations=(sample,))]})
    _topology_fixture(monkeypatch, {21: [sample, sample]})
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock(sweep_offset))
    result = process_binding.census(include_topology=True)
    assert result.status == "partial" and 21 in result.unknown
    assert result.topology[21]["start_ticks"] == "3900"
    if sweep_offset == 0:
        assert result.topology_clock == {**scope, **_clock(sweep_offset)}
    else:
        assert result.topology_clock is None
    # Only common eligible provenance permits a consumer to compare ages.
    # Equal boot/PID coordinates alone cannot settle the shifted-clock case.
    assert (result.topology_clock == bound_before) is (sweep_offset == 0)


@pytest.mark.parametrize("mode", ["missing-first", "missing-last", "changed"])
def test_scoped_topology_missing_or_changed_clock_is_not_age_eligible(monkeypatch, mode):
    sample = ("90", 1, 1, 1, "live")
    _census_fixture(monkeypatch, {21: [linux._CensusIdentityUnavailable(
        "namespace denied", stat_observations=(sample,))]})
    _topology_fixture(monkeypatch, {21: [sample, sample]})
    values = iter({
        "missing-first": [OSError("clock unavailable")],
        "missing-last": [_clock(), OSError("clock unavailable")],
        "changed": [_clock(), _clock(-200)],
    }[mode])

    def read(root):
        value = next(values)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(linux, "_read_observation_clock", read)
    result = process_binding.census(include_topology=True)
    assert result.status == "partial" and 21 in result.unknown
    assert 21 in result.topology  # descriptive only
    assert result.topology_clock is None


def test_observation_clock_refuses_missing_or_changed_binding_clock(monkeypatch):
    monkeypatch.setattr(process_binding, "sys", SimpleNamespace(platform="linux"))
    scope = {"boot_id": BOOT, "pidns_inode": 7}
    monkeypatch.setattr(linux, "_census_boot", lambda root: BOOT)
    monkeypatch.setattr(linux, "_census_topology_scope", lambda root, boot: scope)
    samples = iter((_clock(), _clock(-200)))
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: next(samples))
    assert process_binding.observation_clock() is None

    def denied(root):
        raise OSError("reader clock unavailable")

    monkeypatch.setattr(linux, "_read_observation_clock", denied)
    assert process_binding.observation_clock() is None


def test_reader_clock_requires_explicit_namespace_and_boottime_offset(monkeypatch, tmp_path):
    thread = tmp_path / "thread-self"
    process = tmp_path / "self"
    (thread / "ns").mkdir(parents=True)
    (process / "ns").mkdir(parents=True)
    offsets = process / "timens_offsets"
    offsets.write_bytes(b"monotonic 0 0\nboottime -2 500000000\n")
    monkeypatch.setattr(os, "sysconf", lambda name: 100, raising=False)
    with pytest.raises(OSError):
        linux._read_observation_clock(tmp_path)
    active = thread / "ns/time"
    active.touch()
    children = thread / "ns/time_for_children"
    for path in (process / "ns/time", process / "ns/time_for_children", children):
        os.link(active, path)
    clock = linux._read_observation_clock(tmp_path)
    assert clock == {"time_ns_inode": active.stat().st_ino,
                     "boottime_offset_ns": -1500000000, "clock_ticks_per_second": 100}
    # The kernel's timens_offsets can describe a different child namespace.
    children.unlink()
    children.touch()
    with pytest.raises(OSError, match="namespaces differ"):
        linux._read_observation_clock(tmp_path)
    children.unlink()
    os.link(active, children)
    (process / "ns/time_for_children").unlink()
    (process / "ns/time_for_children").touch()
    with pytest.raises(OSError, match="namespaces differ"):
        linux._read_observation_clock(tmp_path)
    (process / "ns/time_for_children").unlink()
    os.link(active, process / "ns/time_for_children")
    for bad in (b"monotonic 0 0\n", b"boottime 0 0\nboottime 0 0\n",
                b"boottime -2 1000000000\n", b"boottime unknown 0\n"):
        offsets.write_bytes(bad)
        with pytest.raises(OSError):
            linux._read_observation_clock(tmp_path)
    offsets.unlink()
    with pytest.raises(OSError):
        linux._read_observation_clock(tmp_path)


@requires_linux_procfs_census
def test_native_observation_clock_is_explicit_or_unavailable():
    before = process_binding.observation_clock()
    observed = process_binding.census(include_topology=True)
    after = process_binding.observation_clock()
    try:
        namespaces = [os.stat("/proc/" + path) for path in
                      ("thread-self/ns/time", "thread-self/ns/time_for_children",
                       "self/ns/time", "self/ns/time_for_children")]
        with open("/proc/self/timens_offsets", "rb") as stream:
            rows = [line.split() for line in stream if line.split()[:1] == [b"boottime"]]
    except OSError:
        assert before is None and after is None and observed.topology_clock is None
        return
    if len({(ns.st_dev, ns.st_ino) for ns in namespaces}) != 1:
        assert before is None and after is None and observed.topology_clock is None
        return
    assert len(rows) == 1 and len(rows[0]) == 3
    if int(rows[0][1]) * 1_000_000_000 + int(rows[0][2]) != 0:
        assert before is None and after is None and observed.topology_clock is None
        return
    assert before is not None and after == before
    assert observed.topology_clock == before
    assert observed.topology_clock["boot_id"] == observed.topology_scope["boot_id"]
    assert observed.topology_clock["pidns_inode"] == observed.topology_scope["pidns_inode"]
    assert observed.topology_clock["time_ns_inode"] == namespaces[0].st_ino
    assert observed.topology_clock["boottime_offset_ns"] == int(rows[0][1]) * 1_000_000_000 + int(rows[0][2])
    assert observed.topology_clock["clock_ticks_per_second"] == os.sysconf("SC_CLK_TCK")



@pytest.mark.parametrize("binding_offset,sweep_offset,root_ticks,row_ticks", [
    (0, 0, 4000, 3900),
    (-40_500_000_000, -40_500_000_000, 1844674407320, 50),
    (2_000_000_000, 2_000_000_000, 4200, 4100),
    (0, 2_000_000_000, 4000, 3900),
    (-40_500_000_000, 0, 1844674407320, 4100),
], ids=["comparable-zero", "equal-negative-wrap", "equal-positive",
        "nonzero-observation", "nonzero-binding"])
def test_age_eligibility_requires_verified_zero_at_both_endpoints(
        monkeypatch, binding_offset, sweep_offset, root_ticks, row_ticks):
    monkeypatch.setattr(process_binding, "sys", SimpleNamespace(platform="linux"))
    scope = {"boot_id": BOOT, "pidns_inode": 7}
    monkeypatch.setattr(linux, "_census_boot", lambda root: BOOT)
    monkeypatch.setattr(linux, "_census_topology_scope", lambda root, boot: scope)
    # The equal-negative-wrap case uses the reviewer's exact kernel-exported
    # tick values: a later detached descendant at 41s appears older than its
    # root born at 40s when the reader's offset is -40.5s.
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock(binding_offset))
    bound_before = process_binding.observation_clock()
    bound_birth = platform.linux_birth_id(str(root_ticks), boot_id=BOOT, pidns_inode=7)
    bound_after = process_binding.observation_clock()
    assert bound_birth.startswith(f"proc-start-ticks:{root_ticks};")
    assert bound_before == bound_after
    assert (bound_before is not None) is (binding_offset == 0)
    sample = (str(row_ticks), 1, 1, 1, "live")
    _census_fixture(monkeypatch, {21: [linux._CensusIdentityUnavailable(
        "namespace denied", stat_observations=(sample,))]})
    _topology_fixture(monkeypatch, {21: [sample, sample]})
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock(sweep_offset))
    observed = process_binding.census(include_topology=True)
    # The sweep consumed its two scripted scope samples. The independent
    # subsequent observation has its own stable reader scope.
    monkeypatch.setattr(linux, "_census_topology_scope", lambda root, boot: scope)
    subsequent_clock = process_binding.observation_clock()
    assert observed.status == "partial" and 21 in observed.unknown
    assert not observed.live and not observed.exited
    assert observed.topology[21]["start_ticks"] == str(row_ticks)
    assert "uid" not in observed.topology[21] and "birth_id" not in observed.topology[21]
    assert observed.topology_clock == subsequent_clock
    assert (subsequent_clock is not None) is (sweep_offset == 0)
    # The same public eligibility gate serves both age exclusion and
    # age-based terminal inference. None never qualifies, even if equal.
    comparable = bound_before is not None and bound_before == subsequent_clock
    assert comparable is (binding_offset == sweep_offset == 0)
    if binding_offset == sweep_offset == -40_500_000_000:
        assert row_ticks < root_ticks  # raw age comparison would be unsafe
        assert not comparable


@pytest.mark.parametrize("offset", [None, False, "0", 0.0], ids=[
    "missing", "boolean", "text", "float"])
def test_age_eligibility_does_not_coerce_an_unverified_offset(monkeypatch, offset):
    monkeypatch.setattr(process_binding, "sys", SimpleNamespace(platform="linux"))
    scope = {"boot_id": BOOT, "pidns_inode": 7}
    monkeypatch.setattr(linux, "_census_boot", lambda root: BOOT)
    monkeypatch.setattr(linux, "_census_topology_scope", lambda root, boot: scope)
    sample = _clock(offset)
    if offset is None:
        del sample["boottime_offset_ns"]
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: sample)
    assert process_binding.observation_clock() is None
    row = ("90", 1, 1, 1, "live")
    _census_fixture(monkeypatch, {21: [linux._CensusIdentityUnavailable(
        "namespace denied", stat_observations=(row,))]})
    _topology_fixture(monkeypatch, {21: [row, row]})
    observed = process_binding.census(include_topology=True)
    assert observed.topology_clock is None
    assert 21 in observed.topology and 21 in observed.unknown
    assert observed.status == "partial"


if __name__ == "__main__":
    if sys.argv[1:] != ["--strict-native-witness"]:
        raise SystemExit("usage: python -m tests.test_linux_census --strict-native-witness")
    _require_strict_native_unequal_owner_witness()


@pytest.mark.parametrize("kind", ["live", "exited"])
@pytest.mark.parametrize("during_read", [False, True])
def test_disappeared_row_retains_only_qualified_historical_topology(monkeypatch, kind, during_read):
    parent = _record(20, 0, 100)
    child = _record(21, 20, 101, kind)
    sample = ("101", 20, 20, 20, kind)
    _census_fixture(monkeypatch, {20: [parent, parent],
                                 21: [child, None if during_read else child]}, final_pids={20})
    _topology_fixture(monkeypatch, {20: [("100", 0, 20, 20, "live")] * 2,
                                  21: [sample, FileNotFoundError() if during_read else sample]})
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock())
    observed = process_binding.census(include_topology=True)
    assert observed.status == "partial"
    assert observed.unknown == {21: "process disappeared during census"}
    assert 21 not in observed.live
    assert observed.exited == ({21: child[0]["birth_id"]} if kind == "exited" and not during_read else {})
    assert observed.topology[21] == {
        "pid": 21, "parent_pid": 20, "process_group": 20, "session_id": 20,
        "start_ticks": "101", "kind": kind, "observation": "before-disappearance",
    }
    assert observed.topology_clock == {"boot_id": BOOT, "pidns_inode": 7, **_clock()}
    assert "uid" not in observed.topology[21] and "birth_id" not in observed.topology[21]


@pytest.mark.parametrize("fault", ["missing-first", "birth", "uid", "topology", "read-error", "denied-stat", "scope"])
def test_disappearance_never_restores_contradictory_or_unobserved_evidence(monkeypatch, fault):
    parent = _record(20, 0, 100)
    child = _record(21, 20, 101)
    sample = ("101", 20, 20, 20, "live")
    second = child
    if fault == "birth":
        second = _record(21, 20, 102)
    elif fault == "uid":
        second = ({**child[0], "uid": 502}, child[1], child[2])
    elif fault == "read-error":
        second = OSError("intervening observation unavailable")
    observations = [None] if fault == "missing-first" else [child, second]
    topology = [sample, ("101", 1, 20, 20, "live") if fault == "topology" else
                PermissionError("stat denied") if fault == "denied-stat" else sample]
    _census_fixture(monkeypatch, {20: [parent, parent], 21: observations}, final_pids={20})
    scopes = [{"boot_id": BOOT, "pidns_inode": 7},
              {"boot_id": BOOT, "pidns_inode": 8 if fault == "scope" else 7}]
    _topology_fixture(monkeypatch, {20: [("100", 0, 20, 20, "live")] * 2, 21: topology}, scopes)
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock())
    observed = process_binding.census(include_topology=True)
    assert observed.status == "partial"
    assert observed.unknown[21] == "process disappeared during census"
    assert 21 not in observed.topology and 21 not in observed.live and 21 not in observed.exited
    if fault == "scope":
        assert observed.topology_scope is None and observed.topology_clock is None


@pytest.mark.parametrize("fault", ["missing", "changed", "nonzero"])
def test_historical_topology_cannot_supply_missing_clock_provenance(monkeypatch, fault):
    parent = _record(20, 0, 100)
    child = _record(21, 20, 101)
    _census_fixture(monkeypatch, {20: [parent, parent], 21: [child, child]}, final_pids={20})
    _topology_fixture(monkeypatch, {20: [("100", 0, 20, 20, "live")] * 2,
                                  21: [("101", 20, 20, 20, "live")] * 2})
    samples = iter([OSError("no clock")] if fault == "missing" else
                   [_clock(), {**_clock(), "time_ns_inode": 43}] if fault == "changed" else [_clock(-1)])
    def read(root):
        sample = next(samples)
        if isinstance(sample, Exception):
            raise sample
        return sample
    monkeypatch.setattr(linux, "_read_observation_clock", read)
    observed = process_binding.census(include_topology=True)
    assert observed.status == "partial" and 21 in observed.unknown
    assert observed.topology[21]["observation"] == "before-disappearance"
    assert observed.topology_clock is None
    assert 21 not in observed.live and 21 not in observed.exited


def _appeared_fixture(monkeypatch, *, kind="live", fault=None):
    parent = _record(20, 0, 100)
    child = _record(21, 20, 101, kind)
    sample = ("101", 20, 20, 20, kind)
    parent_reads = [parent] * 4
    child_reads = [child, child]
    child_topology = [sample]
    scans = [{20}, {20, 21}, {20, 21}]
    if fault == "parent-reused":
        parent_reads[-1] = _record(20, 0, 200)
    elif fault == "parent-absent":
        parent_reads[2:] = [None]
    elif fault == "child-reused":
        child_reads[-1] = _record(21, 20, 200)
    elif fault == "child-reparented":
        child_reads[-1] = _record(21, 1, 101)
    elif fault == "intervening-topology":
        child_topology = [("101", 1, 20, 20, kind)]
    elif fault == "opaque":
        child_reads = [None]
        child_topology = [FileNotFoundError()]
    elif fault == "identity-denied":
        child_reads = [linux._CensusIdentityUnavailable(
            "Linux PID namespace observation unavailable", stat_observations=(sample,))]
        child_topology *= 2
    elif fault == "further-arrival":
        scans[-1] = {20, 21, 22}
    elif fault == "disappeared":
        scans[-1] = {20}
    _census_fixture(monkeypatch, {20: parent_reads, 21: child_reads})
    scans = iter(scans)
    monkeypatch.setattr(linux, "_census_pids", lambda root: next(scans))
    _topology_fixture(monkeypatch, {20: [("100", 0, 20, 20, "live")] * 2, 21: child_topology})
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock())
    def no_authority(*args, **kwargs):
        pytest.fail("census attempted native authority")
    monkeypatch.setattr(platform, "pidfd_open", no_authority)
    monkeypatch.setattr(platform, "pidfd_send_signal", no_authority)
    monkeypatch.setattr(os, "kill", no_authority)
    return parent, child


@pytest.mark.parametrize("kind", ["live", "exited"])
def test_appeared_row_is_observed_with_fresh_parent_and_clock(monkeypatch, kind):
    parent, child = _appeared_fixture(monkeypatch, kind=kind)
    observed = process_binding.census(include_topology=True)
    assert observed.status == "complete" and observed.failure is None
    assert observed.unknown == {} and observed.unverified_parents == ()
    assert observed.live == ({20: parent[0], 21: child[0]} if kind == "live" else {20: parent[0]})
    assert observed.exited == ({21: child[0]["birth_id"]} if kind == "exited" else {})
    assert observed.topology[21]["observation"] == "appeared"
    assert observed.topology_clock == {"boot_id": BOOT, "pidns_inode": 7, **_clock()}
    assert "uid" not in observed.topology[21] and "birth_id" not in observed.topology[21]


@pytest.mark.parametrize("fault", ["parent-reused", "parent-absent"])
def test_appeared_child_cannot_claim_an_unverified_parent(monkeypatch, fault):
    _, child = _appeared_fixture(monkeypatch, fault=fault)
    observed = process_binding.census(include_topology=True)
    assert observed.live[21] == child[0]
    assert observed.unverified_parents == (21,)
    assert observed.status == "partial" and observed.failure


@pytest.mark.parametrize("fault", ["child-reused", "child-reparented", "intervening-topology", "opaque"])
def test_appeared_row_refuses_missing_or_contradictory_evidence(monkeypatch, fault):
    _appeared_fixture(monkeypatch, fault=fault)
    observed = process_binding.census(include_topology=True)
    assert observed.unknown == {21: "process appeared during census"}
    assert 21 not in observed.live and 21 not in observed.exited and 21 not in observed.topology
    assert observed.status == "partial"


def test_appeared_row_with_denied_identity_remains_negative_only(monkeypatch):
    _appeared_fixture(monkeypatch, fault="identity-denied")
    observed = process_binding.census(include_topology=True)
    assert observed.unknown == {21: "Linux PID namespace observation unavailable"}
    assert observed.topology[21]["observation"] == "appeared"
    assert 21 not in observed.live and 21 not in observed.exited
    assert observed.status == "partial"


def test_appeared_pass_is_bounded_and_further_arrivals_stay_opaque(monkeypatch):
    _appeared_fixture(monkeypatch, fault="further-arrival")
    observed = process_binding.census(include_topology=True)
    assert 21 in observed.live
    assert observed.unknown == {22: "process appeared during census"}
    assert 22 not in observed.live and 22 not in observed.exited and 22 not in observed.topology
    assert observed.status == "partial"


def test_appeared_then_disappeared_row_is_never_reported_live(monkeypatch):
    _appeared_fixture(monkeypatch, fault="disappeared")
    observed = process_binding.census(include_topology=True)
    assert observed.unknown == {21: "process disappeared during census"}
    assert observed.topology[21]["observation"] == "before-disappearance"
    assert 21 not in observed.live and 21 not in observed.exited
    assert observed.status == "partial"


@pytest.mark.parametrize("during_identity", [False, True])
def test_natural_exit_preserves_historical_topology_without_creating_a_witness(monkeypatch, during_identity):
    parent = _record(20, 0, 100)
    child = _record(21, 20, 101)
    zombie = _record(21, 20, 101, "exited")
    _census_fixture(monkeypatch, {20: [parent, parent],
                                 21: [child, zombie if during_identity else child]}, final_pids={20})
    _topology_fixture(monkeypatch, {20: [("100", 0, 20, 20, "live")] * 2,
                                  21: [("101", 20, 20, 20, "live"), ("101", 20, 20, 20, "exited")]})
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock())
    observed = process_binding.census(include_topology=True)
    assert observed.unknown == {21: "process disappeared during census"}
    assert observed.topology[21]["observation"] == "before-disappearance"
    assert observed.topology[21]["kind"] == "live"
    assert 21 not in observed.live and 21 not in observed.exited
    assert observed.status == "partial"


def test_a_zombie_becoming_live_is_not_a_natural_exit(monkeypatch):
    parent = _record(20, 0, 100)
    child = _record(21, 20, 101)
    zombie = _record(21, 20, 101, "exited")
    _census_fixture(monkeypatch, {20: [parent, parent], 21: [zombie, child]}, final_pids={20})
    _topology_fixture(monkeypatch, {20: [("100", 0, 20, 20, "live")] * 2,
                                  21: [("101", 20, 20, 20, "exited"), ("101", 20, 20, 20, "live")]})
    observed = process_binding.census(include_topology=True)
    assert observed.unknown == {21: "process disappeared during census"}
    assert 21 not in observed.topology and 21 not in observed.live and 21 not in observed.exited


@requires_linux_procfs_census
@pytest.mark.parametrize("change", ["appeared", "disappeared", "exited-during-read"])
def test_native_churn_keeps_observation_provenance(monkeypatch, change):
    child = None
    seen = []
    original_pids = linux._census_pids
    original_record = linux._read_census_record
    first_child_read = True
    def spawn():
        return subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
    def scan(root):
        nonlocal child
        seen.append(True)
        if len(seen) == 2:
            if change == "appeared":
                child = spawn()
            else:
                if child.stdin is not None and not child.stdin.closed:
                    child.stdin.close()
                child.wait(timeout=5)
        return original_pids(root)
    def read(root, pid, boot):
        nonlocal first_child_read
        record = original_record(root, pid, boot)
        if change == "exited-during-read" and child is not None and pid == child.pid and first_child_read:
            first_child_read = False
            child.stdin.close()
            os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)
        return record
    try:
        if change != "appeared":
            child = spawn()
        monkeypatch.setattr(linux, "_census_pids", scan)
        monkeypatch.setattr(linux, "_read_census_record", read)
        observed = process_binding.census(include_topology=True)
        assert child is not None
        if change == "appeared":
            assert observed.live[child.pid] == platform.process_identity(child.pid)
            assert observed.topology[child.pid]["observation"] == "appeared"
            assert child.pid not in observed.unverified_parents
            assert len(seen) == 3
        else:
            assert observed.unknown[child.pid] == "process disappeared during census"
            assert observed.topology[child.pid]["observation"] == "before-disappearance"
            assert child.pid not in observed.live and child.pid not in observed.exited
        assert observed.topology_scope is not None
        assert observed.topology_clock == process_binding.observation_clock()
    finally:
        if child is not None:
            if child.stdin is not None and not child.stdin.closed:
                child.stdin.close()
            child.wait(timeout=5)


def test_live_to_zombie_transition_keeps_negative_evidence_while_still_visible(monkeypatch):
    parent = _record(20, 0, 100)
    child = _record(21, 20, 101)
    zombie = _record(21, 20, 101, "exited")
    _census_fixture(monkeypatch, {20: [parent, parent], 21: [child, zombie]})
    _topology_fixture(monkeypatch, {20: [("100", 0, 20, 20, "live")] * 2,
                                  21: [("101", 20, 20, 20, "live"), ("101", 20, 20, 20, "exited")]})
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock())
    observed = process_binding.census(include_topology=True)
    assert observed.status == "partial" and 21 in observed.unknown
    assert observed.topology[21] == {
        "pid": 21, "parent_pid": 20, "process_group": 20, "session_id": 20,
        "start_ticks": "101", "kind": "live", "observation": "before-exit",
    }
    assert 21 not in observed.live and 21 not in observed.exited
    assert observed.topology_clock == {"boot_id": BOOT, "pidns_inode": 7, **_clock()}


@pytest.mark.parametrize("fault", ["boot", "pidns", "clock"])
def test_appeared_pass_validates_provenance_after_its_last_read(monkeypatch, fault):
    _appeared_fixture(monkeypatch)
    if fault == "boot":
        samples = iter([BOOT, "changed-boot"])
        monkeypatch.setattr(linux, "_census_boot", lambda root: next(samples))
    elif fault == "pidns":
        samples = iter([{"boot_id": BOOT, "pidns_inode": 7}, {"boot_id": BOOT, "pidns_inode": 8}])
        monkeypatch.setattr(linux, "_census_topology_scope", lambda root, boot: next(samples))
    else:
        samples = iter([_clock(), {**_clock(), "time_ns_inode": 43}])
        monkeypatch.setattr(linux, "_read_observation_clock", lambda root: next(samples))
    observed = process_binding.census(include_topology=True)
    assert observed.topology_clock is None
    if fault == "boot":
        assert observed.status == "unavailable" and observed.failure
        assert not observed.live and not observed.exited and not observed.topology
    elif fault == "pidns":
        assert observed.topology_scope is None and not observed.topology
    else:
        assert observed.topology[21]["observation"] == "appeared"


@pytest.mark.parametrize("gone", [False, True])
@pytest.mark.parametrize("second_read", [False, True])
def test_exit_before_first_identity_read_retains_only_the_observed_z_evidence(monkeypatch, gone, second_read):
    parent = _record(20, 0, 100)
    zombie = _record(21, 20, 101, "exited")
    _census_fixture(monkeypatch, {20: [parent, parent], 21: [zombie, zombie if second_read else None]},
                    final_pids={20} if gone else {20, 21})
    _topology_fixture(monkeypatch, {20: [("100", 0, 20, 20, "live")] * 2,
                                  21: [("101", 20, 20, 20, "live"), ("101", 20, 20, 20, "exited")]})
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock())
    observed = process_binding.census(include_topology=True)
    assert observed.topology[21]["kind"] == "exited"
    assert observed.topology[21]["observation"] == ("before-disappearance" if gone else "after-exit")
    assert 21 not in observed.live
    assert observed.exited == ({21: zombie[0]["birth_id"]} if second_read else {})
    assert (21 in observed.unknown) is (gone or not second_read)
    assert "uid" not in observed.topology[21] and "birth_id" not in observed.topology[21]


@pytest.mark.parametrize('gone',[False,True],ids=['still-visible','disappeared'])
@pytest.mark.parametrize('appeared',[False,True],ids=['initial-row','appeared-row'])
def test_topology_contradiction_stays_unresolved_after_later_matching_reads(monkeypatch,tmp_path,appeared,gone):
    # Real topology and record readers; only proc stat contents and sweep inventory are modeled.
    directory=tmp_path/'21';directory.mkdir();(directory/'ns').mkdir()
    (directory/'ns/pid').touch();(directory/'status').write_bytes(b'Uid: 501 501 501 501\n')
    a=('101',20,20,20,'live')
    b=('101',20,150,20,'live') # A transient private-group observation must not be forgotten.
    samples=iter([a,b,a,a,a,a])
    native_topology=linux._read_census_topology; native_record=linux._read_census_record
    parent=_record(20,0,100)
    _census_fixture(monkeypatch,{20:[parent,parent]})
    _topology_fixture(monkeypatch,{20:[('100',0,20,20,'live')]*2})
    parent_topology=linux._read_census_topology
    scans=iter([{20} if appeared else {20,21}, {20,21} if appeared or not gone else {20}, {20} if gone else {20,21}])
    monkeypatch.setattr(linux,'_proc_root',lambda:tmp_path)
    monkeypatch.setattr(linux,'_census_pids',lambda root:next(scans))
    monkeypatch.setattr(linux,'_read_census_stat',lambda directory,pid:next(samples))
    monkeypatch.setattr(linux,'_read_census_record',lambda root,pid,boot:parent if pid==20 else native_record(root,pid,boot))
    monkeypatch.setattr(linux,'_read_census_topology',lambda root,pid:parent_topology(root,pid) if pid==20 else native_topology(root,pid))
    monkeypatch.setattr(linux,'_read_observation_clock',lambda root:_clock())
    result=process_binding.census(include_topology=True)
    with pytest.raises(StopIteration):next(samples)
    assert 21 not in result.topology, 'observed A/B topology contradiction was discarded'
    assert 21 in result.unknown and result.status == 'partial'
    assert 21 not in result.live and 21 not in result.exited


# Requires the Plan 38 Agent consumer; run explicitly with its checkout on
# pythonpath until that cross-repository version is pinned by its owner.
@pytest.mark.integration
def test_contradictory_arrival_cannot_exclude_private_group_observation(monkeypatch,tmp_path):
    from astrid.core.execution import process_group as groups, custody_broker
    CLOCK = {'boot_id': BOOT, 'pidns_inode': 7, **_clock()}
    directory=tmp_path/'21';directory.mkdir();(directory/'ns').mkdir();(directory/'ns/pid').touch()
    (directory/'status').write_bytes(b'Uid: 501 501 501 501\n')
    a=('101',20,20,20,'live');b=('101',20,150,20,'live')
    samples=iter([a,b,a,a,a,a])
    native_topology=linux._read_census_topology;native_record=linux._read_census_record
    birth=lambda ticks:platform.linux_birth_id(str(ticks),boot_id=BOOT,pidns_inode=7)
    parent=({'pid':20,'uid':501,'parent_pid':0,'process_group':20,'session_id':20,'birth_id':birth(100)},'live','100')
    scans=iter([{20},{20,21},{20}])
    monkeypatch.setattr(linux,'_proc_root',lambda:tmp_path)
    monkeypatch.setattr(linux,'_census_boot',lambda root:BOOT)
    monkeypatch.setattr(linux,'_census_pids',lambda root:next(scans))
    monkeypatch.setattr(linux,'_census_topology_scope',lambda root,boot:{'boot_id':BOOT,'pidns_inode':7})
    monkeypatch.setattr(linux,'_read_observation_clock',lambda root:{k:v for k,v in CLOCK.items() if k not in ('boot_id','pidns_inode')})
    monkeypatch.setattr(linux,'_read_census_stat',lambda directory,pid:next(samples))
    monkeypatch.setattr(linux,'_read_census_record',lambda root,pid,boot:parent if pid==20 else native_record(root,pid,boot))
    monkeypatch.setattr(linux,'_read_census_topology',lambda root,pid:('100',0,20,20,'live') if pid==20 else native_topology(root,pid))
    result=process_binding.census(include_topology=True)
    with pytest.raises(StopIteration):next(samples)
    def snapshot():
        value=groups._Census({pid:groups._ProcessInfo(pid,row['parent_pid'],row['process_group'],row['birth_id'],uid=row['uid'],session=row['session_id']) for pid,row in result.live.items()})
        value.unknown=dict(result.unknown);value.topology={pid:dict(row) for pid,row in result.topology.items()}
        value.topology_scope=dict(result.topology_scope);value.topology_clock=dict(result.topology_clock)
        value.exited=dict(result.exited);value.unverified_parents=frozenset(result.unverified_parents)
        value.status=result.status;value.failure=result.failure
        return value
    owner=custody_broker.ProcessCustody(scope_root=tmp_path/'owner')
    process=SimpleNamespace(pid=150,returncode=0,poll=lambda:0,_astrid_process_birth=birth(150),_astrid_process_group_id=150,_astrid_tree_members={150:birth(150)},_astrid_custody=owner)
    owner.process=process;owner._handles[150]=(birth(150),object())
    owner._linux_birth_clocks={(150,birth(150)):dict(CLOCK)}
    monkeypatch.setattr(groups,'_process_snapshot',snapshot)
    monkeypatch.setattr(owner,'signal',lambda *a,**k:pytest.fail('unexpected signal'))
    value=snapshot()
    excludable=groups._scoped_linux_rows_excludable(value,{(150,birth(150))},owner._linux_birth_clocks,{21},groups={150},sessions={150})
    # A separate hypothetical private-group row is a negative control; do not
    # insert it into the producer result used by the public absence check.
    value.topology.setdefault(21, {'pid':21, 'start_ticks':'101', 'parent_pid':20,
                                  'process_group':20, 'session_id':20, 'kind':'live'})['process_group']=150
    assert not groups._scoped_linux_rows_excludable(value,{(150,birth(150))},owner._linux_birth_clocks,{21},groups={150},sessions={150})
    assert not excludable
    assert 21 in result.unknown and 21 not in result.topology
    with pytest.raises(groups.CleanupUncertainError):
        groups.verify_tree_absent(process)


_PARENT_RECHECK_CLOCK={'boot_id':BOOT,'pidns_inode':7,'time_ns_inode':42,'boottime_offset_ns':0,'clock_ticks_per_second':100}

def _parent_recheck_fixture(monkeypatch,tmp_path,appeared,gone,mode='error-before'):
    for pid in [21,22]:
        path=tmp_path/str(pid);path.mkdir();(path/'ns').mkdir();(path/'ns/pid').touch()
        (path/'status').write_bytes(b'Uid: 501 501 501 501\n')
    a=('101',20,20,20,'live');b=('101',20,150,20,'live')
    tail={'stable-old':[a,a,a,a],'error-before':[a,b],'error-after':[a,a,a,b],'changed-between':[b,b,a,a],'stable-new':[b,b,b,b]}[mode]
    parent_samples=iter([a]*(6 if appeared else 8)+tail)
    native_topology=linux._read_census_topology;native_record=linux._read_census_record
    sentinel=({'pid':20,'uid':501,'parent_pid':0,'process_group':20,'session_id':20,'birth_id':platform.linux_birth_id('100',boot_id=BOOT,pidns_inode=7)},'live','100')
    scans=iter([{20} if appeared else {20,21},{20,21,22},{20,22} if gone else {20,21,22}])
    observed=[]
    def stat(directory,pid):
        value=next(parent_samples) if pid==21 else ('102',21,20,20,'live')
        observed.append((pid,value));return value
    monkeypatch.setattr(linux,'_proc_root',lambda:tmp_path)
    monkeypatch.setattr(linux,'_census_boot',lambda root:BOOT)
    monkeypatch.setattr(linux,'_census_pids',lambda root:next(scans))
    monkeypatch.setattr(linux,'_census_topology_scope',lambda root,boot:{'boot_id':BOOT,'pidns_inode':7})
    monkeypatch.setattr(linux,'_read_observation_clock',lambda root:{k:v for k,v in _PARENT_RECHECK_CLOCK.items() if k not in ('boot_id','pidns_inode')})
    monkeypatch.setattr(linux,'_read_census_stat',stat)
    monkeypatch.setattr(linux,'_read_census_record',lambda root,pid,boot:sentinel if pid==20 else native_record(root,pid,boot))
    monkeypatch.setattr(linux,'_read_census_topology',lambda root,pid:('100',0,20,20,'live') if pid==20 else native_topology(root,pid))
    result=process_binding.census(include_topology=True)
    with pytest.raises(StopIteration):next(parent_samples)
    print('PARENT_CONTRADICTION',{'appeared':appeared,'gone':gone,'mode':mode,'unknown':result.unknown,'live':result.live,'topology':result.topology,'unverified':result.unverified_parents,'samples':observed},flush=True)
    return result

@pytest.mark.parametrize('mode',['error-before','error-after','changed-between','stable-new'])
@pytest.mark.parametrize('appeared',[False,True],ids=['initial-parent','appeared-parent'])
@pytest.mark.parametrize('gone',[False,True],ids=['visible','disappeared'])
def test_parent_bracket_contradiction_stays_opaque(monkeypatch,tmp_path,appeared,gone,mode):
    result=_parent_recheck_fixture(monkeypatch,tmp_path,appeared,gone,mode)
    assert 21 in result.unknown
    assert 21 not in result.topology and 21 not in result.live and 21 not in result.exited

@pytest.mark.parametrize('mode',['error-before','error-after','changed-between','stable-new'])
@pytest.mark.parametrize('appeared',[False,True],ids=['initial-parent','appeared-parent'])
@pytest.mark.integration
def test_disappeared_parent_contradiction_cannot_prove_absence(monkeypatch,tmp_path,appeared,mode):
    from astrid.core.execution import process_group as groups,custody_broker
    result=_parent_recheck_fixture(monkeypatch,tmp_path,appeared,True,mode)
    def snapshot():
        value=groups._Census({pid:groups._ProcessInfo(pid,row['parent_pid'],row['process_group'],row['birth_id'],uid=row['uid'],session=row['session_id']) for pid,row in result.live.items()})
        for key in ['unknown','topology','exited']:setattr(value,key,dict(getattr(result,key)))
        value.topology_scope=dict(result.topology_scope);value.topology_clock=dict(result.topology_clock)
        value.unverified_parents=frozenset(result.unverified_parents);value.status=result.status;value.failure=result.failure
        return value
    birth=platform.linux_birth_id('150',boot_id=BOOT,pidns_inode=7)
    owner=custody_broker.ProcessCustody(scope_root=tmp_path/'owner')
    process=SimpleNamespace(pid=150,returncode=0,poll=lambda:0,_astrid_process_birth=birth,_astrid_process_group_id=150,_astrid_tree_members={150:birth},_astrid_custody=owner)
    owner.process=process;owner._handles[150]=(birth,object());owner._linux_birth_clocks={(150,birth):dict(_PARENT_RECHECK_CLOCK)}
    monkeypatch.setattr(groups,'_process_snapshot',snapshot)
    monkeypatch.setattr(owner,'signal',lambda *a,**k:pytest.fail('unexpected signal'))
    with pytest.raises(groups.CleanupUncertainError):groups.verify_tree_absent(process)

@pytest.mark.parametrize('appeared',[False,True])
@pytest.mark.parametrize('gone',[False,True])
def test_consistent_parent_controls(monkeypatch,tmp_path,appeared,gone):
    result=_parent_recheck_fixture(monkeypatch,tmp_path,appeared,gone,'stable-old')
    assert 21 in result.topology
    assert (21 in result.live) is not gone
    assert (21 in result.unknown) is gone
    if gone:assert result.topology[21]['observation']=='before-disappearance'


@pytest.mark.parametrize("gone", [False, True])
@pytest.mark.parametrize("consistent", [False, True])
def test_parent_rechecks_are_compared_with_a_later_appeared_parent(monkeypatch, gone, consistent):
    sentinel = _record(20, 0, 100)
    parent = _record(24, 20, 101)
    fresh = ({**parent[0], "process_group": 20 if consistent else 150}, *parent[1:])
    child = _record(21, 24, 102)
    # The child's fresh parent bracket is read before the higher-PID parent
    # receives its own census observation. Later A/A cannot erase earlier B/B.
    _census_fixture(monkeypatch, {20: [sentinel] * 4, 21: [child] * 2,
                                 24: [fresh, fresh, parent, parent]})
    scans = iter([{20}, {20, 21, 24}, {20, 21} if gone else {20, 21, 24}])
    monkeypatch.setattr(linux, "_census_pids", lambda root: next(scans))
    _topology_fixture(monkeypatch, {20: [("100", 0, 20, 20, "live")] * 2,
                                  21: [("102", 24, 20, 20, "live")],
                                  24: [("101", 20, 20, 20, "live")]})
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock())
    result = process_binding.census(include_topology=True)
    assert (24 in result.topology) is consistent
    assert (24 in result.live) is (consistent and not gone)
    assert (24 in result.unknown) is (not consistent or gone)
    assert 24 not in result.exited
    if not consistent:
        assert 21 in result.unverified_parents


@pytest.mark.parametrize("gone", [False, True])
@pytest.mark.parametrize("consistent", [False, True])
def test_parent_rechecks_preserve_or_refuse_identity_unavailable_evidence(monkeypatch, gone, consistent):
    sentinel = _record(20, 0, 100)
    parent = _record(21, 20, 101)
    fresh = ({**parent[0], "process_group": 20 if consistent else 150}, *parent[1:])
    sample = ("101", 20, 20, 20, "live")
    child = _record(22, 21, 102)
    _census_fixture(monkeypatch, {20: [sentinel] * 2,
                                 21: [linux._CensusIdentityUnavailable(
                                     "namespace denied", stat_observations=(sample,)), fresh, fresh],
                                 22: [child] * 2})
    scans = iter([{20, 21}, {20, 21, 22}, {20, 22} if gone else {20, 21, 22}])
    monkeypatch.setattr(linux, "_census_pids", lambda root: next(scans))
    _topology_fixture(monkeypatch, {20: [("100", 0, 20, 20, "live")] * 2,
                                  21: [sample] * 2, 22: [("102", 21, 20, 20, "live")]})
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: _clock())
    result = process_binding.census(include_topology=True)
    assert 21 in result.unknown and result.status == "partial"
    assert (21 in result.topology) is consistent
    assert 21 not in result.live and 21 not in result.exited
    assert 22 in result.unverified_parents
