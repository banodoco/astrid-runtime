"""The existing SQLite commit is the only wakeup boundary for LS-7 readers."""
from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from runtime_protocol.store import RealmStore


def _name(store):
    return store.conn.execute("SELECT display_name FROM realm").fetchone()[0]


def test_only_successful_outer_commit_notifies(tmp_path, monkeypatch):
    with RealmStore.initialize(tmp_path / "realm") as store:
        notifications = []
        condition = store._committed_changes.condition

        def observe():
            notifications.append((store.conn.in_transaction, _name(store)))

        monkeypatch.setattr(condition, "notify_all", observe)
        with store._mutex, store._transaction():
            with store._transaction():
                store.conn.execute("UPDATE realm SET display_name='kept'")
            with pytest.raises(RuntimeError), store._transaction():
                store.conn.execute("UPDATE realm SET display_name='rolled back'")
                raise RuntimeError("abort savepoint")
            assert notifications == []
        assert notifications == [(False, "kept")]

        with pytest.raises(RuntimeError), store._mutex, store._transaction():
            with store._transaction():
                store.conn.execute("UPDATE realm SET display_name='aborted'")
            raise RuntimeError("abort outer transaction")

        def deny_commit(action, operation, *_):
            if action == sqlite3.SQLITE_TRANSACTION and operation == "COMMIT":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        try:
            with pytest.raises(sqlite3.DatabaseError), store._mutex, store._transaction():
                store.conn.execute("UPDATE realm SET display_name='refused'")
                store.conn.set_authorizer(deny_commit)
        finally:
            store.conn.set_authorizer(None)
        assert _name(store) == "kept"
        assert notifications == [(False, "kept")]


def test_registering_readers_cannot_miss_a_commit(tmp_path):
    with RealmStore.initialize(tmp_path / "realm") as store:
        condition = store._committed_changes.condition
        registering = [threading.Event(), threading.Event()]
        writer_ready = threading.Event()
        statements = []
        store.conn.set_trace_callback(statements.append)

        def read(index):
            # HTTP dispatch already holds the mutex. A wait must release every
            # acquisition and restore them all before reading the new state.
            with store._mutex, condition:
                assert _name(store) != "new"
                registering[index].set()
                if index == 1:
                    assert writer_ready.wait(5)
                assert condition.wait(5), "reader missed the outer commit"
                return _name(store), store.conn.in_transaction

        with ThreadPoolExecutor(max_workers=2) as pool:
            readers = []
            for index, event in enumerate(registering):
                readers.append(pool.submit(read, index))
                assert event.wait(5)
            # Race the final reader between checking its predicate and parking.
            writer_ready.set()
            with store._mutex, store._transaction():
                store.conn.execute("UPDATE realm SET display_name='new'")
            assert [reader.result(5) for reader in readers] == [("new", False)] * 2
        assert statements.count("COMMIT") == 1
        assert store.conn.execute("PRAGMA synchronous").fetchone()[0] == 2


def test_close_releases_readers_and_reopen_starts_fresh(tmp_path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    with RealmStore(root) as store:
        changes = store._committed_changes
        registering = threading.Event()

        def read():
            with changes.condition:
                registering.set()
                assert changes.condition.wait(5), "reader missed shutdown"
                return changes.closed, store.conn is None

        with ThreadPoolExecutor(max_workers=1) as pool:
            reader = pool.submit(read)
            assert registering.wait(5)
            store.close()
            assert reader.result(5) == (True, True)

    with RealmStore(root) as reopened:
        assert not reopened._committed_changes.closed
        assert changes.closed
