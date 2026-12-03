"""Persistent retained-proof maps must fork without materializing history."""

import pytest
from test_timeline_commit_cost import Film, film
from runtime_protocol import timeline_commit_store as store_module


class CollisionKey:
    def __init__(self, value):
        self.value = value

    def __hash__(self):
        return 7

    def __eq__(self, other):
        return isinstance(other, CollisionKey) and self.value == other.value


@pytest.mark.parametrize("count", [3, 30, 300])
def test_retained_map_fork_isolated_collisions_and_clear(monkeypatch, count):
    mapping = store_module._PersistentHistoryMap()
    for number in range(count):
        mapping[("history", number)] = number
    for number in range(3):
        mapping[CollisionKey(number)] = number
    nodes = []
    node = store_module._history_map_node

    def counted(items):
        nodes.append(len(items))
        return node(items)

    monkeypatch.setattr(store_module, "_history_map_node", counted)
    live, isolated = store_module._fork_retained_history(mapping)
    assert nodes == [], "fork must share the root instead of rebuilding history"
    live[("new", 0)] = "live"
    isolated[("other", 0)] = "isolated"
    assert ("new", 0) not in isolated and ("other", 0) not in live
    assert mapping.get(("new", 0)) is None
    assert isolated[CollisionKey(1)] == 1
    live[CollisionKey(1)] = 99
    assert len(live) == count + 4
    assert isolated[CollisionKey(1)] == 1
    live.clear()
    assert not live and len(isolated) == count + 4
    assert isolated[("history", count - 1)] == count - 1
    assert len(nodes) <= 64, "one bounded hash path per mutation, not one node per retained key"


@pytest.mark.parametrize("length", [3, 30, 300])
def test_real_isolated_history_forks_do_not_materialize_retained_maps(film, monkeypatch, length):
    subject = Film(film.fixture.duplicate_root, film.fixture)
    try:
        subject.grow(length)
        page = subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=200, authorize=lambda: None)
        while page["next_cursor"]:
            page = subject.service.list_timeline_commits_isolated(
                subject.project, subject.timeline, cursor=page["next_cursor"], limit=200,
                authorize=lambda: None)
        commits, _ = subject.service._timeline_commits()
        for name in ("records", "entries", "closures", "chains", "chain_tails", "events"):
            assert isinstance(commits._history_state[name], store_module._PersistentHistoryMap)
        assert isinstance(commits._replay_memo._layers, store_module._PersistentHistoryMap)
        in_fork, fork_nodes = [], []
        node, fork = store_module._history_map_node, store_module._fork_retained_history

        def counted(items):
            if in_fork:
                fork_nodes.append(len(items))
            return node(items)

        def checked(source):
            in_fork.append(True)
            try:
                return fork(source)
            finally:
                in_fork.pop()

        monkeypatch.setattr(store_module, "_history_map_node", counted)
        monkeypatch.setattr(store_module, "_fork_retained_history", checked)
        before = subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)
        subject.edit()
        after = subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)
        assert before["head"] != after["head"]
        assert fork_nodes == [], "isolated reads must not rebuild retained proof maps"
    finally:
        subject.service.close()


def test_many_forks_and_writes_preserve_snapshots_and_collisions():
    current = store_module._PersistentHistoryMap()
    snapshots = []
    for number in range(140):
        current, snapshot = store_module._fork_retained_history(current)
        snapshots.append(snapshot)
        current[CollisionKey(number)] = number
        current[("key", number)] = number
    for number in (0, 1, 63, 64, 65, 139):
        assert len(snapshots[number]) == number * 2
        assert CollisionKey(number) not in snapshots[number]
        if number:
            assert snapshots[number][CollisionKey(number - 1)] == number - 1
    del current[CollisionKey(64)]
    del current[("key", 64)]
    assert CollisionKey(64) not in current
    assert snapshots[139][CollisionKey(64)] == 64
    assert snapshots[139][("key", 64)] == 64


@pytest.mark.parametrize("length", [3, 30, 300])
def test_real_repeated_append_read_counts_all_persistent_nodes(film, monkeypatch, length):
    subject = Film(film.fixture.duplicate_root, film.fixture)
    try:
        subject.grow(length)
        def read():
            return subject.service.list_timeline_commits_isolated(
                subject.project, subject.timeline, limit=2, authorize=lambda: None)
        before = read()
        counts = []
        map_node, leaf_node, event_node = (store_module._history_map_node,
                                           store_module._history_map_leaf,
                                           store_module._event_vector_node)
        def counted_map(items):
            counts.append(("map", len(items)))
            return map_node(items)
        def counted_leaf(digest, items):
            counts.append(("map", 2 * len(items)))
            return leaf_node(digest, items)
        def counted_event(items):
            counts.append(("event", len(items)))
            return event_node(items)
        monkeypatch.setattr(store_module, "_history_map_node", counted_map)
        monkeypatch.setattr(store_module, "_history_map_leaf", counted_leaf)
        monkeypatch.setattr(store_module, "_event_vector_node", counted_event)
        samples = []
        for _ in range(3):
            counts.clear()
            subject.edit()
            after = read()
            assert before["head"] != after["head"]
            assert read()["head"] == after["head"]
            samples.append((sum(n for kind, n in counts if kind == "map"),
                            sum(n for kind, n in counts if kind == "event")))
            before = after
        print("PERSISTENT_APPEND_NODE_REFS", length, samples)
        assert all(map_refs <= 2048 and event_refs <= 64
                   for map_refs, event_refs in samples)
    finally:
        subject.service.close()
