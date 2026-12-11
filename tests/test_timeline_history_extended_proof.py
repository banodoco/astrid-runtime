"""Additional evidence for persistent history snapshots and catalog tails."""

import pytest
from runtime_protocol import timeline_commit_store as store_module
from runtime_protocol.errors import RuntimeErrorBase
from test_timeline_commit_cost import Film, film, an_old_object, tamper_in_place


def test_old_cas_corruption_after_append_refuses_warm_page_and_recovers(film):
    subject = Film(film.fixture.duplicate_root, film.fixture)
    try:
        subject.grow(30)
        def read():
            return subject.service.list_timeline_commits_isolated(
                subject.project, subject.timeline, limit=2, authorize=lambda: None)
        old = read()
        _, path = an_old_object(subject.service)
        original = path.read_bytes()
        subject.edit()
        new = read()
        assert new["head"] != old["head"]
        tamper_in_place(path, True)
        with pytest.raises(RuntimeErrorBase):
            read()
        path.write_bytes(original)
        assert read()["head"] == new["head"]
    finally:
        subject.service.close()


def test_real_1025_history_append_and_repeated_pages_count_retained_work(film, monkeypatch):
    subject = Film(film.fixture.duplicate_root, film.fixture)
    try:
        subject.grow(1025)
        def read():
            return subject.service.list_timeline_commits_isolated(
                subject.project, subject.timeline, limit=2, authorize=lambda: None)
        refs = {"map": 0, "event": 0, "objects_checked": 0}
        map_node, leaf, event_node = (store_module._history_map_node,
                                     store_module._history_map_leaf,
                                     store_module._event_vector_node)
        from runtime_protocol.cas import ContentAddressedStore
        identity = ContentAddressedStore.current_identity
        def counted_map(items):
            refs["map"] += len(items)
            return map_node(items)
        def counted_leaf(digest, items):
            refs["map"] += 2 * len(items)
            return leaf(digest, items)
        def counted_event(items):
            refs["event"] += len(items)
            return event_node(items)
        def counted_identity(store, name):
            refs["objects_checked"] += 1
            return identity(store, name)
        monkeypatch.setattr(store_module, "_history_map_node", counted_map)
        monkeypatch.setattr(store_module, "_history_map_leaf", counted_leaf)
        monkeypatch.setattr(store_module, "_event_vector_node", counted_event)
        monkeypatch.setattr(ContentAddressedStore, "current_identity", counted_identity)
        cold = read()
        first = refs.copy()
        refs.update(map=0, event=0, objects_checked=0)
        assert read()["head"] == cold["head"]
        repeated = refs.copy()
        commits, _ = subject.service._timeline_commits()
        retained = {name: len(cache) for name, cache in commits._history_state.items()}
        retained["replay"] = len(commits._replay_memo)
        refs.update(map=0, event=0, objects_checked=0)
        subject.edit()
        after = read()
        assert after["head"] != cold["head"]
        assert read()["head"] == after["head"]
        print("HISTORY_1025_RETAINED", retained, "FIRST_PAGE", first,
              "REPEATED_PAGE", repeated, "APPEND_AND_TWO_READS", refs)
        assert refs["map"] <= 4096
        assert refs["event"] <= 96
        assert refs["objects_checked"] > 0
    finally:
        subject.service.close()


def test_old_event_corruption_after_append_refuses_warm_page(film):
    subject = Film(film.fixture.duplicate_root, film.fixture)
    try:
        subject.grow(3)
        def read():
            return subject.service.list_timeline_commits_isolated(
                subject.project, subject.timeline, limit=2, authorize=lambda: None)
        before = read()
        subject.edit()
        after = read()
        assert after["head"] != before["head"]
        conn = subject.service.store.conn
        row = conn.execute("SELECT id, event_hash FROM timeline_events WHERE timeline_id=? ORDER BY id LIMIT 1",
                           (subject.timeline,)).fetchone()
        conn.execute("UPDATE timeline_events SET event_hash=? WHERE id=?", ("corrupt", row["id"]))
        conn.commit()
        with pytest.raises(RuntimeErrorBase):
            read()
        conn.execute("UPDATE timeline_events SET event_hash=? WHERE id=?", (row["event_hash"], row["id"]))
        conn.commit()
        assert read()["head"] == after["head"]
    finally:
        subject.service.close()
