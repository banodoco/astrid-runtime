"""Operation-count proof for isolated fixed-size history pagination."""
from collections import Counter

import pytest
from test_timeline_commit_cost import Film, film
from runtime_protocol.timeline_commit_store import TimelineCommitStore


@pytest.mark.parametrize("length", [3, 30, 300])
def test_isolated_history_page_snapshot_counts(film, monkeypatch, length):
    subject = Film(film.fixture.duplicate_root, film.fixture)
    try:
        subject.grow(length)
        commit_store, _ = subject.service._timeline_commits()
        methods = ("_store_version", "_verify_accepted_replay", "_history_entry_view")
        counts = Counter()
        for name in methods:
            original = getattr(TimelineCommitStore, name)
            def counted(self, *args, _name=name, _original=original, **kwargs):
                counts[_name] += 1
                return _original(self, *args, **kwargs)
            monkeypatch.setattr(TimelineCommitStore, name, counted)

        def read(cursor=None):
            counts.clear()
            page = subject.service.list_timeline_commits_isolated(
                subject.project, subject.timeline, cursor=cursor, limit=2, authorize=lambda: None)
            return page, counts.copy()

        commit_store.clear_replay_memo()
        cold, cold_counts = read()
        # Populate retained proofs for all entries, not only the first page.
        # The next fixed-size read must not copy those unrelated entries.
        full = subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=200, authorize=lambda: None)
        while full["next_cursor"]:
            full = subject.service.list_timeline_commits_isolated(
                subject.project, subject.timeline, cursor=full["next_cursor"], limit=200,
                authorize=lambda: None)
        assert len(commit_store._replay_memo) >= length
        assert len(commit_store._history_state["records"]) >= length
        warm, warm_counts = read()
        assert warm == cold
        copied = Counter()

        class CountedDict(dict):
            def __init__(self, value, name):
                super().__init__(value)
                self.name = name

            def copy(self):
                copied[self.name] += len(self)
                return super().copy()

        class CountedList(list):
            def copy(self):
                copied["events"] += len(self)
                return super().copy()

            def __iter__(self):
                copied["event-unpacked"] += len(self)
                return super().__iter__()

        # Observe the actual retained proof containers at the snapshot
        # boundary, after every old entry has been verified. Heads and CAS
        # objects are counted separately: they remain eagerly copied and CAS
        # objects retain their separate final confirmation.
        for name in ("records", "entries", "closures", "chains", "chain_tails", "heads", "objects"):
            commit_store._history_state[name] = CountedDict(commit_store._history_state[name], name)
        commit_store._history_state["events"] = CountedDict(
            {key: CountedList(value) for key, value in commit_store._history_state["events"].items()}, "event-map")
        replay = commit_store._replay_memo
        replay._layers = CountedDict({key: None for key in replay}, "replay")
        assert warm["next_cursor"]
        page, page_counts = read(warm["next_cursor"])
        again, again_counts = read(warm["next_cursor"])
        assert again == page
        before_append = copied["event-unpacked"]
        subject.edit()
        # Snapshot sharing avoids warm copies, but the current immutable list
        # extension still materializes the old prefix after an append. Keep
        # this proportional cost visible; it is not a constant-work claim.
        append_values = copied["event-unpacked"] - before_append
        print("EVENT_PREFIX_VALUES_AFTER_APPEND", length, append_values)
        assert append_values <= length + 3
        after, after_counts = read(warm["next_cursor"])
        assert after == page, "a pagination cursor must remain bound to its original head"
        assert all(copied[name] == 0 for name in
                   ("records", "entries", "closures", "chains", "chain_tails", "event-map", "events", "replay")), copied
        assert copied["objects"] > 0, "retained CAS objects must keep their separate confirmation path"
        # A page has two entries irrespective of total history size. These
        # bounds count real store-version samples, not elapsed time: each
        # entry still runs its authenticated reader and the page's final
        # version/CAS checks remain in force.
        assert len(warm["items"]) == len(page["items"]) == 2
        assert cold_counts["_store_version"] <= 26
        assert warm_counts["_store_version"] <= 20
        assert again_counts["_store_version"] <= 28
        assert after_counts["_store_version"] <= 28
        assert warm_counts["_verify_accepted_replay"] == 0
        assert again_counts["_verify_accepted_replay"] == 0
        assert after_counts["_verify_accepted_replay"] == 0
        assert all(result["_history_entry_view"] == 3 for result in
                   (cold_counts, warm_counts, page_counts, again_counts, after_counts))
    finally:
        subject.service.close()


def test_isolated_pages_do_not_share_unconfirmed_history_cache(film, monkeypatch):
    """A refused reader cannot expose provisional chain proofs to another."""
    from concurrent.futures import ThreadPoolExecutor
    import threading

    subject = Film(film.fixture.duplicate_root, film.fixture)
    entered, finish = threading.Event(), threading.Event()
    marker = (subject.project, subject.timeline, "unconfirmed-test-proof")
    original = TimelineCommitStore._history_entry
    try:
        subject.grow(3)
        subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)
        commits, _ = subject.service._timeline_commits()

        def interrupted(reader, *args, **kwargs):
            value = original(reader, *args, **kwargs)
            if threading.current_thread().name.startswith("refused-page") and not entered.is_set():
                for name in ("records", "entries", "closures", "chains", "chain_tails", "events"):
                    reader._history_state[name][marker] = "never-authorized"
                reader._replay_memo.update([marker])
                entered.set()
                assert finish.wait(10)
                raise RuntimeError("discard this page")
            assert all(marker not in reader._history_state[name] for name in
                       ("records", "entries", "closures", "chains", "chain_tails", "events"))
            assert marker not in reader._replay_memo
            return value

        monkeypatch.setattr(TimelineCommitStore, "_history_entry", interrupted)
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="refused-page") as executor:
            rejected = executor.submit(subject.service.list_timeline_commits_isolated,
                                       subject.project, subject.timeline, limit=2, authorize=lambda: None)
            try:
                assert entered.wait(10)
                accepted = subject.service.list_timeline_commits_isolated(
                    subject.project, subject.timeline, limit=2, authorize=lambda: None)
                assert len(accepted["items"]) == 2
                assert marker not in commits._history_state["chains"]
            finally:
                finish.set()
            with pytest.raises(RuntimeError, match="discard this page"):
                rejected.result(timeout=10)
        assert all(marker not in commits._history_state[name] for name in
                   ("records", "entries", "closures", "chains", "chain_tails", "events"))
        assert marker not in commits._replay_memo
    finally:
        finish.set()
        subject.service.close()


def test_warm_isolated_page_never_publishes_stale_head_after_append(film, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import threading

    from runtime_protocol.errors import HeadBusyError

    subject = Film(film.fixture.duplicate_root, film.fixture)
    entered, finish = threading.Event(), threading.Event()
    original = TimelineCommitStore._history_entry
    try:
        subject.grow(3)
        subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)

        def interrupted(reader, *args, **kwargs):
            value = original(reader, *args, **kwargs)
            if threading.current_thread().name.startswith("warm-page") and not entered.is_set():
                entered.set()
                assert finish.wait(10)
            return value

        monkeypatch.setattr(TimelineCommitStore, "_history_entry", interrupted)
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="warm-page") as executor:
            read = executor.submit(subject.service.list_timeline_commits_isolated,
                                   subject.project, subject.timeline, limit=2, authorize=lambda: None)
            try:
                assert entered.wait(10)
                accepted = subject.edit()
            finally:
                finish.set()
            try:
                page = read.result(timeout=10)
            except HeadBusyError:
                pass  # Refusing a moved snapshot is safe.
            else:
                assert page["head"]["publication_id"] == accepted["receipt"]["receipt_id"]
    finally:
        finish.set()
        subject.service.close()


def test_retained_history_forks_keep_writers_separate_and_bound_depth():
    from runtime_protocol.timeline_commit_store import _fork_retained_history

    live = {"old": 0}
    compactions = []
    for number in range(130):
        if hasattr(live, "maps") and len(live.maps) >= 64 and live.maps[0]:
            compactions.append(len(live))
        live, isolated = _fork_retained_history(live)
        live[f"entry-{number}"] = number
        isolated["unconfirmed"] = number
        assert "unconfirmed" not in live
        assert isolated["old"] == 0
        assert len(live.maps) <= 64
    assert all(live[f"entry-{number}"] == number for number in range(130))
    assert "unconfirmed" not in live
    print("RETAINED_KEYS_AT_COMPACTION", compactions)
    assert 1 <= len(compactions) <= 3 and max(compactions) <= 131


def test_retained_clear_is_local_and_cannot_resurrect_old_proofs():
    from runtime_protocol.timeline_commit_store import _RetainedProofSet, _fork_retained_history

    live, reader = _fork_retained_history({"old": 1})
    live["new"] = 2
    live.clear()
    assert not live and "old" not in live and "new" not in live
    assert reader["old"] == 1 and "new" not in reader
    reader.clear()
    assert not reader and not live

    proofs = _RetainedProofSet()
    proofs.update(["old"])
    isolated = proofs.fork()
    proofs.update(["live"])
    isolated.update(["provisional"])
    assert "provisional" not in proofs and "live" not in isolated
    proofs.clear()
    assert not proofs and "old" not in proofs
    assert "old" in isolated and "provisional" in isolated
    isolated.clear()
    assert not isolated and not proofs


def test_isolated_page_returns_detached_cached_entries(film):
    import copy

    subject = Film(film.fixture.duplicate_root, film.fixture)
    try:
        subject.grow(3)
        first = subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)
        expected = copy.deepcopy(first)
        first["items"][0]["receipt"]["project_seq"][0] = -1
        first["items"].clear()
        assert subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None) == expected
        # When the page includes the head, _history_page uses its bound entry
        # directly rather than looking it up through the per-item helper.
        full = subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=200, authorize=lambda: None)
        full_expected = copy.deepcopy(full)
        assert full["items"][-1]["publication_id"] == full["head"]["publication_id"]
        full["items"][-1]["receipt"]["project_seq"][0] = -1
        assert subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=200, authorize=lambda: None) == full_expected
    finally:
        subject.service.close()


@pytest.mark.parametrize("after_item", [1, 2], ids=["between-items", "after-last-item"])
def test_isolated_page_refuses_repeated_external_writes_during_read(film, monkeypatch, after_item):
    import sqlite3
    from contextlib import closing

    from runtime_protocol.errors import HeadBusyError

    subject = Film(film.fixture.duplicate_root, film.fixture)
    original = TimelineCommitStore._history_entry
    seen, changes = {}, []
    try:
        subject.grow(3)
        subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)
        commits, _ = subject.service._timeline_commits()

        def changed(reader, *args, **kwargs):
            value = original(reader, *args, **kwargs)
            if reader._snapshot_version is not None:
                seen[reader] = seen.get(reader, 0) + 1
                if seen[reader] == after_item:
                    with closing(sqlite3.connect(subject.service.store.db_path, isolation_level=None)) as other:
                        other.execute("UPDATE timelines SET name=COALESCE(name, '') || ' changed'")
                    changes.append(reader)
            return value

        monkeypatch.setattr(TimelineCommitStore, "_history_entry", changed)
        with pytest.raises(HeadBusyError):
            subject.service.list_timeline_commits_isolated(
                subject.project, subject.timeline, limit=2, authorize=lambda: None)
        assert len(changes) == 2, "both bounded attempts must reach the injected writer"
        assert not any(commits._history_state.values())
        assert not commits._replay_memo
    finally:
        subject.service.close()


@pytest.mark.parametrize("after_item", [1, 2], ids=["between-items", "after-last-item"])
def test_isolated_page_rejects_same_size_cas_rewrite_with_restored_mtime(film, monkeypatch, after_item):
    from runtime_protocol.errors import ConflictError
    from test_timeline_commit_cost import tamper_in_place

    subject = Film(film.fixture.duplicate_root, film.fixture)
    original = TimelineCommitStore._history_entry
    tampered, seen = [], {}
    try:
        subject.grow(3)
        subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)
        commits, _ = subject.service._timeline_commits()
        object_id = next(iter(commits._history_state["objects"]))
        path = subject.service.store.cas_root / object_id[:2] / object_id[2:]
        original_bytes = path.read_bytes()

        def changed(reader, *args, **kwargs):
            value = original(reader, *args, **kwargs)
            if reader._snapshot_version is not None:
                seen[reader] = seen.get(reader, 0) + 1
                if seen[reader] == after_item and not tampered:
                    tamper_in_place(path, True)
                    tampered.append(True)
            return value

        monkeypatch.setattr(TimelineCommitStore, "_history_entry", changed)
        with pytest.raises(ConflictError, match="CAS object failed hash verification"):
            subject.service.list_timeline_commits_isolated(
                subject.project, subject.timeline, limit=2, authorize=lambda: None)
        assert tampered == [True]
        assert any(count >= after_item for count in seen.values())
        assert not any(commits._history_state.values())
        assert not commits._replay_memo
        # Restoring the original bytes permits a fresh authenticated read; the
        # previous refusal must not seed or poison a retained proof.
        path.write_bytes(original_bytes)
        monkeypatch.setattr(TimelineCommitStore, "_history_entry", original)
        assert len(subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)["items"]) == 2
    finally:
        subject.service.close()


def test_direct_enclosed_history_page_confirms_external_write(film, monkeypatch):
    import sqlite3
    from contextlib import closing

    from runtime_protocol.errors import HeadBusyError

    subject = Film(film.fixture.duplicate_root, film.fixture)
    changed = []
    try:
        subject.grow(3)
        commits, _ = subject.service._timeline_commits()
        original = commits._history_entry

        def write_after_entry(*args, **kwargs):
            value = original(*args, **kwargs)
            if not changed:
                with closing(sqlite3.connect(subject.service.store.db_path, isolation_level=None)) as other:
                    other.execute("UPDATE timelines SET name=COALESCE(name, '') || ' changed'")
                changed.append(True)
            return value

        with pytest.raises(HeadBusyError):
            with commits.verification_scope(), commits._read_transaction():
                through, bound = commits._head_entry(subject.project, subject.timeline)
                monkeypatch.setattr(commits, "_history_entry", write_after_entry)
                commits._history_page(subject.project, subject.timeline, through, bound, limit=2)
        assert changed == [True]
        assert not any(commits._history_state.values())
        assert not commits._replay_memo
    finally:
        subject.service.close()


@pytest.mark.parametrize("clear_live", [False, True], ids=["two-successful-readers", "clear-during-read"])
def test_successful_isolated_pages_finish_out_of_order_without_crossing_proofs(film, monkeypatch, clear_live):
    from concurrent.futures import ThreadPoolExecutor
    import threading

    subject = Film(film.fixture.duplicate_root, film.fixture)
    entered, finish = threading.Event(), threading.Event()
    marker = (subject.project, subject.timeline, "invalidated-test-proof")
    original = TimelineCommitStore._history_entry
    try:
        subject.grow(3)
        expected = subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)
        commits, _ = subject.service._timeline_commits()

        def interrupted(reader, *args, **kwargs):
            value = original(reader, *args, **kwargs)
            if threading.current_thread().name.startswith("slow-page") and not entered.is_set():
                reader._history_state["chains"][marker] = "reader-local-proof"
                reader._replay_memo.update([marker])
                entered.set()
                assert finish.wait(20)
            return value

        monkeypatch.setattr(TimelineCommitStore, "_history_entry", interrupted)
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="slow-page") as executor:
            slow = executor.submit(subject.service.list_timeline_commits_isolated,
                                   subject.project, subject.timeline, limit=2, authorize=lambda: None)
            try:
                assert entered.wait(20)
                if clear_live:
                    commits.clear_replay_memo()
                # This reader finishes first while the earlier snapshot is live.
                fast = subject.service.list_timeline_commits_isolated(
                    subject.project, subject.timeline, limit=2, authorize=lambda: None)
                assert fast == expected
                assert marker not in commits._history_state["chains"]
                assert marker not in commits._replay_memo
            finally:
                finish.set()
            assert slow.result(timeout=20) == expected
        # A successful unchanged snapshot may publish its own proof only after
        # the final fence. An invalidated first attempt must never publish it.
        assert (marker in commits._history_state["chains"]) is not clear_live
        assert (marker in commits._replay_memo) is not clear_live
    finally:
        finish.set()
        subject.service.close()
