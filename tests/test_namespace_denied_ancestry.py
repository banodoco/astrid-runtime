"""Checked retirement consumes only a namespace-bound negative classification."""
import errno
import os

import pytest

from runtime_protocol import linux_process_binding as linux, process_binding
from tests.lanes import requires_linux_procfs_census

pytestmark = requires_linux_procfs_census
ROOT, DENIED, CHILD = 20, 30, 32
BOOT = "b38142f7-84c5-487d-95a4-8180cbff3972"


def write_row(proc, pid, parent, group, session, tick):
    path = proc / str(pid)
    path.mkdir(exist_ok=True)
    fields = ["S", str(parent), str(group), str(session), *(["0"] * 15), str(tick)]
    (path / "stat").write_text(f"{pid} (fixture) {' '.join(fields)}\n")
    (path / "status").write_text(f"Uid: 1000 1000 1000 1000\nNSpid: {pid}\n")
    (path / "ns").mkdir(exist_ok=True)
    (path / "ns/pid").symlink_to(proc / "observer-ns")


@pytest.fixture
def proc(tmp_path, monkeypatch):
    (tmp_path / "observer-ns").touch()
    (tmp_path / "self").symlink_to(str(os.getpid()))
    write_row(tmp_path, os.getpid(), 1, 1, 1, 4)
    write_row(tmp_path, 1, 0, 1, 1, 1)
    write_row(tmp_path, 2, 0, 0, 0, 2)
    write_row(tmp_path, ROOT, 1, ROOT, ROOT, 123)
    write_row(tmp_path, DENIED, 2, 0, 0, 124)
    write_row(tmp_path, 31, DENIED, 0, 0, 125)
    write_row(tmp_path, CHILD, 31, 0, 0, 126)
    monkeypatch.setattr(linux, "_proc_root", lambda: tmp_path)
    monkeypatch.setattr(linux, "_census_boot", lambda root: BOOT)
    monkeypatch.setattr(linux, "_read_observation_clock", lambda root: {
        "boottime_offset_ns": 0, "time_ns_inode": 3, "clock_ticks_per_second": 100})
    return tmp_path


def sample(proc, monkeypatch, *, error=errno.EACCES, capture=True):
    directories = {(proc / str(pid)).stat().st_ino for pid in (2, DENIED)}
    native = os.stat

    def stat(path, *args, dir_fd=None, **kwargs):
        if path == "ns/pid" and dir_fd is not None and os.fstat(dir_fd).st_ino in directories:
            raise OSError(error, "namespace query failed")
        return native(path, *args, dir_fd=dir_fd, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    return process_binding.census(include_topology=True, capture_denials=capture)


def prove(census, **overrides):
    options = dict(denied_pid=DENIED, custody_root_pid=ROOT, custody_process_group=ROOT,
                   custody_session_id=ROOT, custody_root_birth_id=census.live[ROOT]["birth_id"],
                   custody_observation_clock=census.topology_clock)
    options.update(overrides)
    return process_binding.prove_namespace_denied_disjoint(census, **options)


def test_disjoint_kernel_branch_with_denied_parent_and_grandchild(proc, monkeypatch):
    census = sample(proc, monkeypatch)
    assert 31 in census.unverified_parents
    assert prove(census) is True
    assert set(census.unknown) == {2, DENIED}
    assert DENIED not in census.live and DENIED not in census.exited


@pytest.mark.parametrize("change", ["ancestor", "grandchild-group", "grandchild-session", "unresolved-parent",
                                    "missing-row", "nested", "unknown-nspid", "missing-stat", "denied-status",
                                    "stale-birth", "stale-clock", "namespace-io", "mount-changed",
                                    "changed-ticks", "same-tick-turnover"])
def test_incomplete_or_contradictory_evidence_keeps_refusal(proc, monkeypatch, change):
    if change in ("ancestor", "grandchild-group", "grandchild-session", "unresolved-parent"):
        pid = DENIED if change == "ancestor" else CHILD
        fields = (proc / str(pid) / "stat").read_text().split()
        field, value = {"ancestor": (3, ROOT), "grandchild-group": (4, ROOT),
                        "grandchild-session": (5, ROOT), "unresolved-parent": (3, 99999)}[change]
        fields[field] = str(value)
        (proc / str(pid) / "stat").write_text(" ".join(fields))
    if change == "missing-row":
        (proc / str(CHILD) / "stat").unlink()
    census = sample(proc, monkeypatch, error=errno.EIO if change == "namespace-io" else errno.EACCES)
    path = proc / str(DENIED)
    options = {}
    if change == "stale-birth":
        options["custody_root_birth_id"] = census.live[1]["birth_id"]
    if change == "stale-clock":
        options["custody_observation_clock"] = None
    if change == "mount-changed":
        (proc / "self").unlink()
        (proc / "self").symlink_to(str(ROOT))
    if change == "missing-stat":
        (path / "stat").unlink()
    if change in ("nested", "unknown-nspid"):
        (path / "status").write_text("NSpid: 30 1\n" if change == "nested" else "")
    if change in ("changed-ticks", "same-tick-turnover", "denied-status"):
        native = os.open
        def open_file(name, flags, *args, dir_fd=None, **kwargs):
            if name == "status" and dir_fd is not None and os.fstat(dir_fd).st_ino == census.namespace_denials[DENIED][1]:
                if change == "denied-status":
                    raise PermissionError(errno.EACCES, "denied")
                if change == "changed-ticks":
                    (path / "stat").write_text((path / "stat").read_text().replace("124\n", "127\n"))
                else:
                    path.rename(proc / "departed")
                    write_row(proc, DENIED, 2, 0, 0, 124)
            return native(name, flags, *args, dir_fd=dir_fd, **kwargs)
        monkeypatch.setattr(os, "open", open_file)
    assert prove(census, **options) is False


def test_ordinary_census_retains_refusal_without_collecting_exclusion_evidence(proc, monkeypatch):
    census = sample(proc, monkeypatch, capture=False)
    assert DENIED in census.unknown
    assert not census.namespace_denials
    assert not prove(census)
