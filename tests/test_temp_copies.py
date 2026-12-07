import os
import sqlite3
import tempfile
import time

import pytest

from runtime_protocol.errors import ConflictError
from runtime_protocol import upgrade
from runtime_protocol.temp_copies import sweep_stale_temp_copies, temporary_realm_copy


def _leftover(prefix):
    return [p for p in os.listdir(tempfile.gettempdir()) if p.startswith(prefix)]


def test_copy_removed_on_exception(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    with pytest.raises(RuntimeError):
        with temporary_realm_copy("astrid-upgrade-observation-") as d:
            open(os.path.join(d, "realm.sqlite3"), "w").write("x")
            raise RuntimeError
    assert _leftover("astrid-upgrade-observation-") == []


def test_sweep_removes_only_stale_prefixed_dirs(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    old = tmp_path / "astrid-runtime-realm-preflight-old"
    new = tmp_path / "astrid-runtime-realm-preflight-new"
    other = tmp_path / "unrelated-old"
    for d in (old, new, other):
        d.mkdir()
        (d / "f").write_text("x")
    past = time.time() - 7200
    os.utime(old, (past, past)); os.utime(other, (past, past))
    assert sweep_stale_temp_copies("astrid-runtime-realm-preflight-") == 1
    assert not old.exists() and new.exists() and other.exists()


def test_inspect_conflict_leaves_no_copy(tmp_path, monkeypatch):
    scratch = tmp_path / "scratch"; scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    root = tmp_path / "realm"; root.mkdir()
    db = root / "realm.sqlite3"
    sqlite3.connect(db).close()
    real = upgrade.shutil.copyfile
    def racing(src, dst, *a, **k):
        real(src, dst, *a, **k)
        with open(db, "ab") as f:
            f.write(b"\0")
    monkeypatch.setattr(upgrade.shutil, "copyfile", racing)
    with pytest.raises(ConflictError):
        upgrade.inspect_realm_schema(root)
    assert _leftover("astrid-upgrade-observation-") == []
