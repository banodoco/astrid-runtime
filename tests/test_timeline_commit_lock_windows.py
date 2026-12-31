"""Heavy commit verification runs on pinned snapshots, never under the writer lock.

Each test parks one expensive step behind a ``threading.Event`` and proves that
an ordinary mutex-serialised request (``/v1/realm`` through the dispatcher and
a direct project read) completes while it is parked. ``/v1/health`` is not used:
it bypasses the store mutex and would prove nothing.
"""
from __future__ import annotations

import copy
import json
import logging
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from runtime_protocol import timeline_commit_execution as execution
from runtime_protocol.errors import AuthorizationError, ConflictError, HeadBusyError, ProtocolError
from runtime_protocol.store import TimelineReadSnapshot
from runtime_protocol.timeline_commit import CommitRejected, StaleHead
from runtime_protocol.timeline_commit_store import TimelineCommitStore
from test_timeline_commit_acceptance import accept, context, counts, prepared, realm  # noqa: F401
from test_timeline_commit_port import commit, request, service  # noqa: F401
from test_timeline_commit_port import prepared as provider_prepared
from test_timeline_commit_routes import make_handler

PARKED = 15  # seconds a parked step waits for its release; only a failure guard


def ordinary_reads(runtime, project):
    """Requests that take the store mutex: the serialised dispatcher branch and a service read."""
    handler = make_handler(runtime, b"", path="/v1/realm", command="GET")
    handler._dispatch()
    assert handler.reply[0] == 200, handler.reply
    assert runtime.get_project(project)["id"] == project


class Parked:
    """Park the first call of a store method made on a ``committer`` thread."""

    def __init__(self, monkeypatch, name, *, when=lambda: True):
        self.reached, self.release = threading.Event(), threading.Event()
        original = getattr(TimelineCommitStore, name)
        parked = self

        def wrapper(store, *args, **kwargs):
            if (threading.current_thread().name.startswith("committer") and when()
                    and not parked.reached.is_set()):
                parked.reached.set()
                assert parked.release.wait(PARKED), "parked step was never released"
            return original(store, *args, **kwargs)

        monkeypatch.setattr(TimelineCommitStore, name, wrapper)


def rows_for(runtime, key):
    return runtime.store.conn.execute(
        "SELECT COUNT(*) FROM command_idempotency WHERE command_kind='timeline.commit' AND idempotency_key=?",
        (key,)).fetchone()[0]


def assert_unlocked_while_parked(parked, runtime, project):
    """The parked step is in flight, yet ordinary mutex-serialised requests complete."""
    assert parked.reached.wait(PARKED), "the step never reached its barrier"
    with ThreadPoolExecutor(max_workers=1) as other:
        other.submit(ordinary_reads, runtime, project).result(timeout=5)


# --- Pause the two expensive steps separately -------------------------------------------------


def test_cold_post_commit_proof_runs_outside_the_store_mutex(service, monkeypatch):
    commit(service, request(service), key="first")
    commits, _ = service._timeline_commits()
    accepted = threading.Event()

    def action(context, port):
        outcome = port.accept(provider_prepared(context, port))
        commits.clear_replay_memo()  # the proof of what was just written is cold
        accepted.set()
        return outcome

    service.test_provider.action = action
    parked = Parked(monkeypatch, "_verify_accepted_record", when=accepted.is_set)
    submitted = request(service)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="committer") as committer:
        written = committer.submit(commit, service, submitted, key="second")
        try:
            assert_unlocked_while_parked(parked, service, service.test_project)
        finally:
            parked.release.set()
        result = written.result(timeout=PARKED)

    assert result["data"]["status"] == "accepted"
    assert rows_for(service, "second") == 1
    head = service.get_project_timeline(service.test_project, "main")
    assert head["head_publication_id"] == result["receipt"]["receipt_id"]
    calls = service.test_provider.calls
    assert commit(service, submitted, key="second") == result
    assert service.test_provider.calls == calls and rows_for(service, "second") == 1


def test_expensive_acceptance_validation_runs_outside_the_store_mutex(service, monkeypatch):
    parked = Parked(monkeypatch, "_check_shot_destinations")
    submitted = request(service)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="committer") as committer:
        written = committer.submit(commit, service, submitted, key="validated")
        try:
            assert_unlocked_while_parked(parked, service, service.test_project)
        finally:
            parked.release.set()
        result = written.result(timeout=PARKED)

    assert result["data"]["status"] == "accepted" and rows_for(service, "validated") == 1
    assert commit(service, submitted, key="validated") == result
    assert service.test_provider.calls == 1


def test_provider_failure_after_a_durable_commit_returns_the_winner(service):
    def action(context, port):
        port.accept(provider_prepared(context, port))
        raise RuntimeError("provider failed after the commit")

    service.test_provider.action = action
    submitted = request(service)
    result = commit(service, submitted, key="durable")
    assert result["data"]["status"] == "accepted" and rows_for(service, "durable") == 1
    assert commit(service, submitted, key="durable") == result
    assert service.test_provider.calls == 1


def test_unprovable_isolated_replay_falls_back_to_the_live_replay_not_a_rerun(service, monkeypatch):
    submitted = request(service)
    first = commit(service, submitted, key="fallback")

    def unprovable(*args, **kwargs):
        raise HeadBusyError("accepted commit inputs changed during verification")

    monkeypatch.setattr(TimelineCommitStore, "read_isolated", unprovable)
    assert commit(service, submitted, key="fallback") == first
    assert service.test_provider.calls == 1 and rows_for(service, "fallback") == 1


def test_unreadable_winner_is_an_unknown_outcome_and_never_reruns_the_provider(service):
    submitted = request(service)
    first = commit(service, submitted, key="unreadable")
    commits, _ = service._timeline_commits()
    event_id = first["receipt"]["event_ids"][-1]
    service.store.conn.execute("UPDATE timeline_events SET event_hash=? WHERE id=?", ("0" * 64, event_id))
    commits.clear_replay_memo()
    calls = service.test_provider.calls
    with pytest.raises(execution.CommitOutcomeUnknown):
        commit(service, submitted, key="unreadable")
    assert service.test_provider.calls == calls and rows_for(service, "unreadable") == 1


# --- Unrelated, attributable movement does not repeat the cold proof --------------------------


def watch_head_verification(monkeypatch, publication_id, disturb):
    """Count authenticated verifications of one publication; run ``disturb`` after the first."""
    verify, calls = TimelineCommitStore._verify_accepted_record, []

    def noisy(store, row, edge, **kwargs):
        result = verify(store, row, edge, **kwargs)
        if edge["publication_id"] == publication_id:
            calls.append(True)
            if len(calls) == 1:
                disturb()
        return result

    monkeypatch.setattr(TimelineCommitStore, "_verify_accepted_record", noisy)
    return calls


def cold_verified_head(service, monkeypatch, disturb):
    """Read the verified head cold, running ``disturb`` while its replay is in flight."""
    first = commit(service, request(service), key="first")
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    calls = watch_head_verification(monkeypatch, first["receipt"]["receipt_id"], disturb)
    head = service.get_timeline_verified_head(service.test_project, "main", authorize=lambda: None)
    assert head["head"]["publication_id"] == first["receipt"]["receipt_id"]
    return calls


def test_attributed_app_state_and_media_writes_keep_a_single_verification(service, monkeypatch):
    other = service.create_project({"slug": "other", "name": "Other"})["id"]
    before = service.store.conn.total_changes

    def disturb():
        service.update_app_state("editor-state", {"zoom": 2}, 0, "state-1", identity={"actor": "editor"})
        service.ingest(other, b"unrelated media", media_type="video/mp4", idempotency_key="ingest-1")

    calls = cold_verified_head(service, monkeypatch, disturb)
    assert len(calls) == 1  # no bounded re-read: the movement was proven unrelated
    assert service.store.conn.total_changes > before
    assert len(service.store.attributed_changes()) >= 2


def test_attributed_write_to_history_the_reader_used_is_never_a_stale_success(service, monkeypatch):
    commit(service, request(service), key="seed")

    def disturb():
        with service.store._mutex, service.store._transaction(attributed=True):
            service.store.conn.execute("UPDATE timeline_events SET event_hash=? WHERE timeline_id='main'", ("0" * 64,))

    with pytest.raises((ProtocolError, ConflictError, HeadBusyError, CommitRejected)):
        cold_verified_head(service, monkeypatch, disturb)


def test_unattributed_same_connection_write_forces_a_bounded_reread(service, monkeypatch):
    def disturb():
        with service.store._mutex:
            service.store.conn.execute("INSERT OR IGNORE INTO objects(digest, size, media_type, created_at) "
                                       "VALUES (?, 1, 'video/mp4', '2020-01-01T00:00:00.000Z')", ("a" * 64,))

    assert len(cold_verified_head(service, monkeypatch, disturb)) == 2


def test_external_sql_write_unrelated_to_history_still_forces_a_bounded_reread(service, monkeypatch):
    def disturb():
        with closing(sqlite3.connect(service.store.db_path, isolation_level=None)) as writer:
            writer.execute("INSERT OR IGNORE INTO objects(digest, size, media_type, created_at) "
                           "VALUES (?, 1, 'video/mp4', '2020-01-01T00:00:00.000Z')", ("b" * 64,))

    assert len(cold_verified_head(service, monkeypatch, disturb)) == 2


def test_head_moving_during_a_verified_read_is_not_absorbed_as_attributed(service, monkeypatch):
    """Unrelated writes are narrowed; an accepted commit to this timeline is not."""
    first = commit(service, request(service), key="first")
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    second = {}
    calls = watch_head_verification(
        monkeypatch, first["receipt"]["receipt_id"],
        lambda: second.update(commit(service, request(service), key="second")))
    head = service.get_timeline_verified_head(service.test_project, "main", authorize=lambda: None)
    assert head["head"]["publication_id"] == second["receipt"]["receipt_id"]
    assert len(calls) == 2


# --- Acceptance: prepare off-lock, recheck and write under BEGIN IMMEDIATE ---------------------


def test_competing_writer_during_preparation_refreshes_to_stale_head_and_one_winner(realm, monkeypatch):
    runtime, commits, project, head, _ = realm
    first = context(runtime, project, head, "first")
    competing = context(runtime, project, head, "competing")
    first_value = prepared(commits, first)
    competing_value = prepared(commits, competing, revision="parent-competing", on=3)
    parked = Parked(monkeypatch, "_check_shot_destinations")
    before = counts(runtime)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="committer") as committer:
        blocked = committer.submit(accept, commits, first, first_value)
        try:
            assert_unlocked_while_parked(parked, runtime, project)
            winner = accept(commits, competing, competing_value)
        finally:
            parked.release.set()
        with pytest.raises(StaleHead) as stale:
            blocked.result(timeout=PARKED)

    assert stale.value.current_head["publication_id"] == winner["receipt"]["receipt_id"]
    after = counts(runtime)
    assert after["timeline_commit_history"] == before["timeline_commit_history"] + 1
    assert after["command_idempotency"] == before["command_idempotency"] + 1
    assert runtime.store.integrity_report()["ok"]


def test_same_request_winning_during_preparation_is_returned_as_the_exact_replay(realm, monkeypatch):
    runtime, commits, project, head, _ = realm
    ctx = context(runtime, project, head, "same")
    value = prepared(commits, ctx)
    parked = Parked(monkeypatch, "_check_shot_destinations")
    before = counts(runtime)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="committer") as committer:
        blocked = committer.submit(accept, commits, ctx, value)
        try:
            assert parked.reached.wait(PARKED)
            winner = accept(commits, ctx, prepared(commits, ctx))
        finally:
            parked.release.set()
        replay = blocked.result(timeout=PARKED)

    assert replay == winner
    after = counts(runtime)
    assert after["timeline_commit_history"] == before["timeline_commit_history"] + 1
    assert after["command_idempotency"] == before["command_idempotency"] + 1


def test_authority_revoked_during_preparation_writes_nothing(realm, monkeypatch):
    runtime, commits, project, head, _ = realm
    ctx = context(runtime, project, head)
    value = prepared(commits, ctx)
    revoked = threading.Event()

    def authorize():
        if revoked.is_set():
            raise AuthorizationError("revoked while preparing")

    parked = Parked(monkeypatch, "_check_shot_destinations")
    before = counts(runtime)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="committer") as committer:
        blocked = committer.submit(commits.accept, ctx, value, authorize=authorize)
        try:
            assert parked.reached.wait(PARKED)
            revoked.set()
        finally:
            parked.release.set()
        with pytest.raises(AuthorizationError, match="revoked"):
            blocked.result(timeout=PARKED)
    assert counts(runtime) == before


def test_authority_revoked_during_replay_verification_discloses_nothing(realm, monkeypatch):
    runtime, commits, project, head, _ = realm
    ctx = context(runtime, project, head)
    accept(commits, ctx, prepared(commits, ctx))
    commits.clear_replay_memo()
    revoked = threading.Event()

    def authorize():
        if revoked.is_set():
            raise AuthorizationError("revoked while verifying")

    parked = Parked(monkeypatch, "_verify_accepted_record")
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="committer") as committer:
        blocked = committer.submit(commits.lookup, ctx, authorize=authorize)
        try:
            assert_unlocked_while_parked(parked, runtime, project)
            revoked.set()
        finally:
            parked.release.set()
        with pytest.raises(AuthorizationError, match="revoked"):
            blocked.result(timeout=PARKED)


class Captures:
    """A request-private capture set whose pure and live checks are the port's two entry points."""

    def __init__(self, runtime, *, fail_live=False):
        self.runtime, self.fail_live = runtime, fail_live
        self.history_stores, self.live_calls, self.persisted = [], 0, 0

    def validate_history(self, prepared, store):
        self.history_stores.append(store)
        return {}

    def validate_live(self, prepared):
        assert self.runtime.store._mutex._is_owned() and self.runtime.store.conn.in_transaction
        self.live_calls += 1
        if self.fail_live:
            raise ConflictError("captured input changed")

    def persist(self, *args):
        self.persisted += 1


def test_pure_preparation_never_touches_the_live_connection_and_live_checks_run_under_the_writer(realm):
    runtime, commits, project, head, _ = realm
    ctx = context(runtime, project, head)
    inputs = Captures(runtime)
    result = commits.accept(ctx, prepared(commits, ctx), authorize=lambda: None, inputs=inputs)
    assert result["data"]["status"] == "accepted"
    assert inputs.live_calls == 1 and inputs.persisted == 1
    assert inputs.history_stores and all(isinstance(store.store, TimelineReadSnapshot)
                                         for store in inputs.history_stores)


def test_live_capture_change_found_by_the_writer_rolls_everything_back(realm):
    runtime, commits, project, head, _ = realm
    ctx = context(runtime, project, head)
    value = prepared(commits, ctx)
    before = counts(runtime)
    inputs = Captures(runtime, fail_live=True)
    with pytest.raises(ConflictError, match="captured input changed"):
        commits.accept(ctx, value, authorize=lambda: None, inputs=inputs)
    assert counts(runtime) == before and inputs.persisted == 0


def test_cas_object_replaced_after_the_read_is_refused_not_absorbed(service, monkeypatch):
    commit(service, request(service), key="seed")
    commits, _ = service._timeline_commits()
    stored = service.ingest(service.test_project, b"consumed bytes", media_type="video/mp4",
                            idempotency_key="consumed")["data"]["digest"].removeprefix("sha256:")
    path = service.cas.path_for(stored)
    movement_proof = TimelineCommitStore._movement_proof

    def replaced_before_the_fence(store, pin):
        replacement = path.with_name(path.name + ".replacement")
        replacement.write_bytes(path.read_bytes())  # same bytes, a different file
        replacement.replace(path)
        return movement_proof(store, pin)

    monkeypatch.setattr(TimelineCommitStore, "_movement_proof", replaced_before_the_fence)
    with pytest.raises(HeadBusyError):
        commits.read_isolated(service.test_project, "main", prepare=lambda: None, authorize=lambda: None,
                              read=lambda reader: reader._history_object_value(stored))


# --- Bounded, redacted lock counters -------------------------------------------------------------


def test_lock_counters_are_fixed_named_bounded_and_not_double_counted(service, caplog):
    commits, _ = service._timeline_commits()
    timing, token = execution.start_commit_timing("0123456789abcdef0123456789abcdef")
    try:
        with commits._locked("admission"), commits._locked("acceptance"), commits._locked():
            pass
        assert set(timing.lock_ns) == {"admission"}
        commit(service, request(service), key="counted")
    finally:
        with caplog.at_level(logging.INFO, logger=execution._LOGGER.name):
            execution.finish_commit_timing(timing, token)

    assert set(timing.lock_ns) == {"admission", "acceptance", "reconciliation"}
    line = next(record.getMessage() for record in caplog.records
                if record.getMessage().startswith("runtime.timeline_commit.timing "))
    payload = json.loads(line.split(" ", 1)[1])
    assert set(payload["lock_ms"]) == {"admission", "acceptance", "reconciliation"}
    assert all(len(pair) == 2 and all(type(value) is int and 0 <= value for value in pair)
               for pair in payload["lock_ms"].values())
    assert len((line + "\n").encode()) <= execution._MAX_DIAGNOSTIC_BYTES
    assert sum(payload["exclusive_timings_ms"].values()) == payload["runtime_wall_ms"]


def test_lock_wait_is_measured_separately_from_hold(service):
    commits, _ = service._timeline_commits()
    timing = execution.CommitTiming()
    holding, release = threading.Event(), threading.Event()

    def hold():
        with service.store._mutex:
            holding.set()
            assert release.wait(PARKED)

    def waiter():
        token = execution._COMMIT_TIMING.set(timing)
        try:
            with commits._locked("reconciliation"):
                pass
        finally:
            execution._COMMIT_TIMING.reset(token)

    with ThreadPoolExecutor(max_workers=2) as pool:
        holder = pool.submit(hold)
        assert holding.wait(PARKED)
        waiting = pool.submit(waiter)
        # The waiter cannot finish while the holder owns the mutex.
        with pytest.raises(TimeoutError):
            waiting.result(timeout=0.1)
        release.set()
        waiting.result(timeout=PARKED)
        holder.result(timeout=PARKED)
    wait_ns, hold_ns = timing.lock_ns["reconciliation"]
    assert wait_ns > 0 and hold_ns >= 0


def test_lock_counters_never_cost_the_record_its_place_in_the_log_bound(caplog, monkeypatch):
    def timed():
        timing = execution.CommitTiming(request_id="0123456789abcdef0123456789abcdef")
        timing.begin("total")
        timing.end("total")
        return timing

    def emitted(timing):
        caplog.clear()
        with caplog.at_level(logging.INFO, logger=execution._LOGGER.name):
            timing.emit()
        return [record.getMessage() for record in caplog.records
                if record.getMessage().startswith("runtime.timeline_commit.timing ")]

    saturated = timed()
    for window in (*execution._LOCK_WINDOWS, "not-a-window"):
        saturated.record_lock_window(window, 10**18, 10**18)
    assert set(saturated.lock_ns) == set(execution._LOCK_WINDOWS)
    (line,) = emitted(copy.deepcopy(saturated))
    assert max(value for pair in json.loads(line.split(" ", 1)[1])["lock_ms"].values()
               for value in pair) == execution._MAX_TIMING_MS

    (plain,) = emitted(timed())
    assert "lock_ms" not in plain
    # At exactly the bound the plain record fits and the locked one cannot: the
    # counters are dropped, the record is not.
    monkeypatch.setattr(execution, "_MAX_DIAGNOSTIC_BYTES", len((plain + "\n").encode()))
    (bounded,) = emitted(saturated)
    assert "lock_ms" not in bounded and len((bounded + "\n").encode()) <= execution._MAX_DIAGNOSTIC_BYTES


def test_same_key_waiters_never_own_the_store_mutex(service):
    commits, coordinator = service._timeline_commits()
    owners = []
    entered, release = threading.Event(), threading.Event()
    submitted = request(service)

    def action(ctx, port):
        owners.append(service.store._mutex._is_owned())
        entered.set()
        assert release.wait(PARKED)
        return port.accept(provider_prepared(ctx, port))

    service.test_provider.action = action
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="committer") as pool:
        first = pool.submit(commit, service, submitted, key="shared")
        assert entered.wait(PARKED)
        second = pool.submit(commit, service, submitted, key="shared")
        # The second request waits on the per-key lock; the mutex stays free.
        with pytest.raises(TimeoutError):
            second.result(timeout=0.1)
        assert not service.store._mutex._is_owned()
        ordinary_reads(service, service.test_project)
        release.set()
        assert first.result(timeout=PARKED) == second.result(timeout=PARKED)
    assert owners == [False] and rows_for(service, "shared") == 1
