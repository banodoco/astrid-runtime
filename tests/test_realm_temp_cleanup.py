"""Temp realm copies made by preflight/observation must never accumulate.

Each inspection copies realm.sqlite3 into a system-temp directory. A process
killed mid-inspection cannot run TemporaryDirectory cleanup, so the next
preflight/observation must sweep stale leftovers of these two prefixes while
keeping fresh ones (possibly in use by a live inspection).
"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import time

import pytest

from runtime_protocol import upgrade, v33_manifest
from runtime_protocol.errors import ValidationError
from runtime_protocol.store import RealmStore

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
