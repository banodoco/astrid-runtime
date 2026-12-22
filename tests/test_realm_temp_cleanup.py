"""Temp realm copies made by preflight/observation must never accumulate.

Each inspection copies realm.sqlite3 into a system-temp directory. A process
killed mid-inspection cannot run TemporaryDirectory cleanup, so the next
preflight/observation must sweep stale leftovers of these two prefixes while
keeping fresh ones (possibly in use by a live inspection).
"""
from __future__ import annotations

import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from runtime_protocol import platform, upgrade, v33_manifest
from runtime_protocol.errors import ValidationError
from runtime_protocol.store import RealmStore, _realm_snapshot_directory

PREFIXES = ("astrid-runtime-realm-preflight-", "astrid-upgrade-observation-")
STALE_AGE_SECONDS = 7200


@pytest.fixture
def systmp(tmp_path, monkeypatch):
    directory = tmp_path / "systmp"
    directory.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(directory))
    monkeypatch.setenv("TMPDIR", str(directory))
    return directory


@pytest.fixture
def realm_root(tmp_path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    return root


def _leftovers(systmp):
    return sorted(p.name for prefix in PREFIXES for p in systmp.glob(prefix + "*"))


def _seed_dir(systmp, name, age_seconds):
    directory = systmp / name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "realm.sqlite3").write_bytes(b"stale-copy-bytes")
    when = time.time() - age_seconds
    os.utime(directory, (when, when))
    return directory


def test_inspect_realm_success_leaves_no_temp_copy(systmp, realm_root):
    report = RealmStore.inspect_realm(realm_root)
    assert report["ok"]
    assert _leftovers(systmp) == []


def test_inspect_realm_failure_leaves_no_temp_copy(systmp, realm_root, monkeypatch):
    def broken(self, **kwargs):
        raise sqlite3.DatabaseError("forced inspection failure")

    monkeypatch.setattr(RealmStore, "integrity_report", broken)
    report = RealmStore.inspect_realm(realm_root)
    assert not report["ok"]
    assert _leftovers(systmp) == []


def test_inspect_realm_schema_success_leaves_no_temp_copy(systmp, realm_root):
    result = upgrade.inspect_realm_schema(realm_root)
    assert result["version"] == 33
    assert _leftovers(systmp) == []


def test_inspect_realm_schema_failure_leaves_no_temp_copy(systmp, realm_root, monkeypatch):
    def broken(connection, *, expected_realm_id=None):
        raise ValidationError("forced observation failure")

    monkeypatch.setattr(v33_manifest, "canonical_manifest", broken)
    with pytest.raises(ValidationError):
        upgrade.inspect_realm_schema(realm_root)
    assert _leftovers(systmp) == []


def _seed_mixed_leftovers(systmp):
    stale = [_seed_dir(systmp, f"{prefix}stale", STALE_AGE_SECONDS) for prefix in PREFIXES]
    fresh = [_seed_dir(systmp, f"{prefix}fresh", 0) for prefix in PREFIXES]
    unrelated = _seed_dir(systmp, "someone-else-old", STALE_AGE_SECONDS)
    stale_file = systmp / "astrid-runtime-realm-preflight-oldfile"
    stale_file.write_bytes(b"not a directory")
    when = time.time() - STALE_AGE_SECONDS
    os.utime(stale_file, (when, when))
    return stale, fresh, unrelated, stale_file


def _assert_sweep_result(systmp, realm_root, stale, fresh, unrelated, stale_file):
    for directory in stale:
        assert not directory.exists()
    for directory in fresh:
        assert directory.exists()
    assert unrelated.exists()
    assert stale_file.exists()
    assert (realm_root / "realm.sqlite3").is_file()


def test_inspect_realm_sweeps_stale_leftovers_and_keeps_fresh(systmp, realm_root):
    seeded = _seed_mixed_leftovers(systmp)
    report = RealmStore.inspect_realm(realm_root)
    assert report["ok"]
    _assert_sweep_result(systmp, realm_root, *seeded)
    assert _leftovers(systmp) == sorted(
        [d.name for d in seeded[1]] + [seeded[3].name]
    )


def test_inspect_realm_schema_sweeps_stale_leftovers_and_keeps_fresh(systmp, realm_root):
    seeded = _seed_mixed_leftovers(systmp)
    result = upgrade.inspect_realm_schema(realm_root)
    assert result["version"] == 33
    _assert_sweep_result(systmp, realm_root, *seeded)
    assert _leftovers(systmp) == sorted(
        [d.name for d in seeded[1]] + [seeded[3].name]
    )


def _age(directory, age_seconds=STALE_AGE_SECONDS):
    when = time.time() - age_seconds
    os.utime(directory, (when, when))


def _seed_dir_with_lock(systmp, name, *, held):
    directory = systmp / name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "realm.sqlite3").write_bytes(b"stale-copy-bytes")
    lock_path = directory / ".in-use"
    lock_path.write_bytes(b"")
    descriptor = os.open(lock_path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    if held:
        platform.lock_file(descriptor, blocking=False)
    _age(directory)
    return directory, descriptor


def _release(descriptor):
    try:
        platform.unlock_file(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def test_sweep_keeps_stale_dir_whose_lock_is_held(systmp, realm_root):
    directory, descriptor = _seed_dir_with_lock(
        systmp, f"{PREFIXES[0]}held", held=True)
    try:
        report = RealmStore.inspect_realm(realm_root)
        assert report["ok"]
        assert directory.exists()
    finally:
        _release(descriptor)


def test_sweep_keeps_stale_observation_dir_whose_lock_is_held(systmp, realm_root):
    directory, descriptor = _seed_dir_with_lock(
        systmp, f"{PREFIXES[1]}held", held=True)
    try:
        result = upgrade.inspect_realm_schema(realm_root)
        assert result["version"] == 33
        assert directory.exists()
    finally:
        _release(descriptor)


def test_sweep_removes_stale_unlocked_dir_with_lock_file(systmp, realm_root):
    directory, descriptor = _seed_dir_with_lock(
        systmp, f"{PREFIXES[0]}unlocked", held=False)
    try:
        report = RealmStore.inspect_realm(realm_root)
        assert report["ok"]
        assert not directory.exists()
    finally:
        os.close(descriptor)


def test_sweep_skips_symlink_entry(systmp, realm_root):
    target = systmp / "real-target"
    target.mkdir()
    (target / "keep.txt").write_bytes(b"keep")
    link = systmp / f"{PREFIXES[0]}link"
    link.symlink_to(target, target_is_directory=True)
    when = time.time() - STALE_AGE_SECONDS
    os.utime(link, (when, when), follow_symlinks=False)
    report = RealmStore.inspect_realm(realm_root)
    assert report["ok"]
    assert link.is_symlink()
    assert (target / "keep.txt").is_file()


def test_sweep_skips_dir_whose_lock_file_is_a_symlink(systmp, realm_root):
    target = systmp / "lock-target"
    target.write_bytes(b"keep")
    directory = systmp / f"{PREFIXES[0]}locklink"
    directory.mkdir()
    (directory / "realm.sqlite3").write_bytes(b"stale-copy-bytes")
    (directory / ".in-use").symlink_to(target)
    _age(directory)
    report = RealmStore.inspect_realm(realm_root)
    assert report["ok"]
    assert directory.exists()
    assert target.is_file()


_HOLDER_SCRIPT = (
    "import os, sys, time\n"
    "from runtime_protocol import platform\n"
    "descriptor = os.open(sys.argv[1], os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0))\n"
    "platform.lock_file(descriptor)\n"
    "print('ready', flush=True)\n"
    "while True:\n"
    "    time.sleep(3600)\n"
)


def test_sweep_skips_subprocess_locked_dir_until_holder_is_killed(systmp, realm_root):
    directory = systmp / f"{PREFIXES[0]}subprocess-held"
    directory.mkdir(parents=True)
    (directory / "realm.sqlite3").write_bytes(b"stale-copy-bytes")
    lock_path = directory / ".in-use"
    lock_path.write_bytes(b"")
    _age(directory)
    repo_root = Path(__file__).resolve().parents[1]
    env = {
        **os.environ,
        "PYTHONPATH": str(repo_root) + os.pathsep + os.environ.get("PYTHONPATH", ""),
    }
    holder = subprocess.Popen(
        [sys.executable, "-c", _HOLDER_SCRIPT, str(lock_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(repo_root),
        env=env,
    )
    try:
        ready = holder.stdout.readline()
        if ready.strip() != "ready":
            detail = holder.stderr.read() if holder.poll() is not None else ""
            raise AssertionError(
                f"lock holder did not signal ready: rc={holder.poll()} stderr={detail!r}"
            )
        assert holder.poll() is None
        report = RealmStore.inspect_realm(realm_root)
        assert report["ok"]
        assert directory.exists()
        assert lock_path.is_file()
        holder.kill()
        holder.wait(timeout=30)
        if hasattr(signal, "SIGKILL"):
            assert holder.returncode == -signal.SIGKILL
        else:
            assert holder.returncode != 0
        report = RealmStore.inspect_realm(realm_root)
        assert report["ok"]
        assert not directory.exists()
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait(timeout=30)


def test_live_snapshot_dir_survives_sweep_when_aged(systmp, realm_root):
    with _realm_snapshot_directory(f"{PREFIXES[0]}live-") as live:
        (live / "realm.sqlite3").write_bytes(b"live-copy-bytes")
        _age(live)
        report = RealmStore.inspect_realm(realm_root)
        assert report["ok"]
        assert live.exists()
    assert not live.exists()
