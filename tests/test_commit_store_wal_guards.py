"""Focused physical identity and SQLite write guards for TimelineCommitStore."""
from __future__ import annotations

import os
import shutil
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pytest

from runtime_protocol.errors import HeadBusyError, ProtocolError
from runtime_protocol.store import RealmStore
from runtime_protocol.timeline_commit_store import TimelineCommitStore, _same_store_version
from test_timeline_commit_history_reuse import _backfill_keeps_warm_head, _primed_warm_head
from test_timeline_commit_port import service


def _commit_store(root):
    RealmStore.initialize(root).close()
    store = RealmStore(root)
    commits = TimelineCommitStore(store, validate_prepared=lambda _value: None)
    return store, commits


def test_external_committed_sqlite_write_changes_data_version(tmp_path):
    store, commits = _commit_store(tmp_path / "realm")
    try:
        before = commits._store_version()
        writer = sqlite3.connect(store.db_path, timeout=5)
        try:
            writer.execute("CREATE TABLE external_write (value TEXT)")
            writer.execute("INSERT INTO external_write VALUES ('committed')")
            writer.commit()
        finally:
            writer.close()

        after = commits._store_version()
        assert after[2] != before[2]
    finally:
        store.close()


def test_database_shrink_during_checkpoint_allowance_is_refused(tmp_path):
    store, commits = _commit_store(tmp_path / "realm")
    try:
        before = commits._store_version()
        files = list(before[3])
        database = list(files[0])
        database[2] -= 1
        files[0] = tuple(database)
        after = (*before[:3], tuple(files), *before[4:])

        assert files[0][:2] == before[3][0][:2]
        assert not _same_store_version(before, after, allow_checkpoint=True)
    finally:
        store.close()


def test_database_inode_swap_is_reopened_or_refused(tmp_path):
    store, commits = _commit_store(tmp_path / "realm")
    try:
        before = commits._store_version()
        original_connection = commits._connection
        db_path = store.db_path
        replacement = tmp_path / "replacement.sqlite3"
        other = sqlite3.connect(replacement)
        try:
            other.execute("PRAGMA journal_mode=WAL")
            other.execute("CREATE TABLE replacement_marker (value TEXT)")
            other.commit()
        finally:
            other.close()
        for suffix in ("-wal", "-shm"):
            candidate = str(replacement) + suffix
            if os.path.exists(candidate):
                os.unlink(candidate)
        os.replace(replacement, db_path)

        try:
            after = commits._store_version()
        except ProtocolError:
            # A replacement with an incompatible realm schema may be rejected;
            # the important guard is that the old live handle is never accepted.
            assert commits._connection is not original_connection
        else:
            assert commits._connection is not original_connection
            assert after[0] == id(commits._connection)
            assert after[0] != before[0]
    finally:
        store.close()


def test_external_commit_during_established_read_snapshot_is_refused(tmp_path):
    store, commits = _commit_store(tmp_path / "realm")
    try:
        connection = commits._connection
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        with pytest.raises(HeadBusyError):
            with commits.verification_scope(), commits._read_transaction():
                # This SELECT establishes the outer SQLite read snapshot.
                connection.execute("SELECT name FROM sqlite_master ORDER BY name LIMIT 1").fetchone()
                with closing(sqlite3.connect(store.db_path, timeout=5, isolation_level=None)) as writer:
                    writer.execute("CREATE TABLE external_snapshot_write (value TEXT)")
        assert not any(commits._history_state.values())
        assert not connection.in_transaction
    finally:
        store.close()


def test_first_access_sidecar_creation_on_fresh_copy_is_not_a_refusal(tmp_path):
    """A DB-only fresh copy lazily gains WAL/SHM sidecars on first access.

    The baseline sample stats the files before its data_version pragma
    creates them, so the next sample legitimately sees sidecars that were
    absent at the baseline. That movement carries no committed write (the
    counters are unchanged) and must not refuse the first verification;
    a retry passing only because the sidecars now exist is the defect.
    """
    store, commits = _commit_store(tmp_path / "realm")
    try:
        # Reopen through a fresh connection over a DB-only image, the shape
        # a clean-closed or restored realm copy has on its first start:
        # SQLite deleted (or never created) the sidecar files.
        commits._connection.close()
        for suffix in ("-wal", "-shm"):
            candidate = Path(str(store.db_path) + suffix)
            if candidate.exists():
                candidate.unlink()
        fresh = sqlite3.connect(store.db_path, timeout=10, isolation_level=None,
                                check_same_thread=False)
        fresh.row_factory = sqlite3.Row
        store.conn = fresh
        commits._connection = fresh
        commits._wal_identity = None
        commits._replay_store_version = None
        commits.clear_replay_memo()
        try:
            with commits.verification_scope():
                commits._sync_replay_memo()
                # First read access: SQLite creates the WAL/SHM sidecars.
                fresh.execute("SELECT name FROM sqlite_master ORDER BY name LIMIT 1").fetchone()
                assert Path(str(store.db_path) + "-shm").exists()
                commits._check_history_version()
        finally:
            fresh.close()
            store.conn = None
    finally:
        store.close()


@pytest.mark.parametrize("suffix", ["", "-wal"], ids=["database", "wal"])
def test_sqlite_file_replacement_during_snapshot_is_refused(tmp_path, suffix):
    store, commits = _commit_store(tmp_path / "realm")
    try:
        connection = commits._connection
        target = Path(str(store.db_path) + suffix)
        replacement = tmp_path / "replacement"
        # Either the store refuses the swapped file, or (Windows) the platform
        # refuses to replace an open SQLite file; neither lets the read finish.
        with pytest.raises((ProtocolError, PermissionError)) as refused:
            with commits.verification_scope(), commits._read_transaction():
                connection.execute("SELECT name FROM sqlite_master ORDER BY name LIMIT 1").fetchone()
                shutil.copyfile(target, replacement)
                replacement.replace(target)
        if isinstance(refused.value, PermissionError):
            assert os.name == "nt", refused.value
        else:
            assert "identity changed during a transaction" in str(refused.value)
        assert not any(commits._history_state.values())
        assert not connection.in_transaction
    finally:
        store.close()


def _mutated_version(before, *, total_changes=None, data_version=None, file_sizes=None, file_field=None):
    files = [list(entry) if entry is not None else None for entry in before[3]]
    for index, size in (file_sizes or {}).items():
        files[index][2] = size
    if file_field is not None:
        index, offset, value = file_field
        files[index][offset] = value
    counters = list(before[:3])
    if total_changes is not None:
        counters[1] = total_changes
    if data_version is not None:
        counters[2] = data_version
    return (*counters, tuple(tuple(entry) if entry is not None else None for entry in files), *before[4:])


def _sampled_version(commits):
    # First read access creates the WAL/SHM sidecars the sample stats first.
    commits._connection.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
    before = commits._store_version()
    assert before[3][0] is not None and before[3][1] is not None
    return before


def _head(service):
    return service.get_timeline_verified_head(service.test_project, "main", authorize=lambda: None)


def test_checkpoint_movement_with_flat_counters_matches_only_under_allowance(service, monkeypatch):
    commits, cold, calls, _second = _primed_warm_head(service, monkeypatch)
    before = _sampled_version(commits)
    shaped = _mutated_version(before, file_sizes={0: before[3][0][2] + 8192, 1: 0})

    assert _same_store_version(before, shaped, allow_checkpoint=True)
    assert not _same_store_version(before, shaped)

    # A real backfill is checkpoint movement with the WAL left untouched. The
    # isolated verified head keeps its warm proofs through it, which is what
    # the allowance buys; strict comparison would replay.
    before, after = _backfill_keeps_warm_head(service, commits, cold, calls)
    assert _same_store_version(before, after, allow_checkpoint=True)
    assert not _same_store_version(before, after)


def test_wal_growth_is_refused_under_checkpoint_allowance(service, monkeypatch):
    commits, cold, calls, second = _primed_warm_head(service, monkeypatch)
    _backfill_keeps_warm_head(service, commits, cold, calls)
    before = _sampled_version(commits)
    grown = _mutated_version(before, file_sizes={0: before[3][0][2] + 8192,
                                                 1: before[3][1][2] + 8192})

    assert not _same_store_version(before, grown, allow_checkpoint=True)

    # Whole frames appended outside SQLite leave every size well-formed, so
    # only the moved WAL size shows that the store changed. The proofs go.
    page_size = service.store.conn.execute("PRAGMA page_size").fetchone()[0]
    with Path(str(service.store.db_path) + "-wal").open("ab") as stream:
        stream.write(b"\0" * (page_size + 24))
    after = commits._store_version()
    assert after[1] == before[1]
    assert after[2] == before[2]
    assert after[3][1][2] == before[3][1][2] + page_size + 24
    assert _head(service) == cold
    assert calls == [second["receipt"]["receipt_id"]]


@pytest.mark.parametrize("counter", ["total_changes", "data_version"], ids=["total_changes", "data_version"])
def test_checkpoint_shaped_movement_with_moved_counter_is_refused(service, monkeypatch, counter):
    commits, cold, calls, second = _primed_warm_head(service, monkeypatch)
    _backfill_keeps_warm_head(service, commits, cold, calls)
    before = _sampled_version(commits)
    moved = {counter: before[1 if counter == "total_changes" else 2] + 1}
    after = _mutated_version(before, file_sizes={0: before[3][0][2] + 8192, 1: 0}, **moved)

    assert not _same_store_version(before, after, allow_checkpoint=True)

    # A committed external write moves data_version while checkpoint
    # retention is active; the warm proofs must not absorb it.
    with closing(sqlite3.connect(service.store.db_path, isolation_level=None)) as writer:
        writer.execute("CREATE TABLE external_counter_move (value TEXT)")
    assert _head(service) == cold
    assert calls == [second["receipt"]["receipt_id"]]


@pytest.mark.parametrize("file_index,offset", [
    (0, 1),
    (1, 1),
    (0, 5),
    (1, 5),
    (0, 6),
    (1, 6),
], ids=["database_inode", "wal_inode", "database_owner", "wal_owner", "database_mode", "wal_mode"])
def test_checkpoint_allowance_keeps_identity_owner_and_mode_fences(service, monkeypatch, file_index, offset):
    commits, cold, calls, second = _primed_warm_head(service, monkeypatch)
    _backfill_keeps_warm_head(service, commits, cold, calls)
    before = _sampled_version(commits)
    original = before[3][file_index][offset]
    # _same_store_version requires exact owner/mode equality; toggle to move.
    changed = original ^ 0o020 if offset == 6 else original + 1
    after = _mutated_version(before, file_sizes={0: before[3][0][2] + 8192, 1: 0},
                             file_field=(file_index, offset, changed))

    assert not _same_store_version(before, after, allow_checkpoint=True)
    if offset == 6 and sys.platform != "win32":
        # Owner and inode moves need privileges or file replacement; the
        # mode fence is the one a test can trip for real while retention is
        # active. The protection stays owner-only.
        target = Path(str(service.store.db_path) + ("" if file_index == 0 else "-wal"))
        os.chmod(target, original ^ 0o100)
        assert _head(service) == cold
        assert calls == [second["receipt"]["receipt_id"]]


def test_file_size_well_formedness_rejects_raw_appended_bytes(tmp_path):
    store, commits = _commit_store(tmp_path / "realm")
    try:
        before = _sampled_version(commits)
        # Uncheckpointed content still lives in the WAL, so the DB file is
        # legitimately smaller than the header page count; only a completed
        # backfill makes the sizes well-formed for memo retention.
        assert not commits._file_sizes_well_formed(before)
        commits._connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        checkpointed = commits._store_version()
        assert commits._file_sizes_well_formed(checkpointed)
        appended = _mutated_version(checkpointed, file_sizes={0: checkpointed[3][0][2] + 4096})
        assert not commits._file_sizes_well_formed(appended)
        torn_wal = _mutated_version(checkpointed, file_sizes={1: 100})
        assert not commits._file_sizes_well_formed(torn_wal)
    finally:
        store.close()
