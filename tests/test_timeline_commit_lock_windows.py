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
from types import SimpleNamespace

import pytest

from runtime_protocol import timeline_commit_execution as execution
from runtime_protocol.errors import AuthorizationError, ConflictError, HeadBusyError, ProtocolError
from runtime_protocol import store as store_module
from runtime_protocol.store import TimelineReadSnapshot
from runtime_protocol.timeline_commit import CommitRejected, StaleHead
from runtime_protocol.timeline_commit_store import _LOOKUP_ROUNDS, TimelineCommitStore
from test_timeline_commit_acceptance import accept, context, counts, prepared, realm  # noqa: F401
from test_timeline_commit_port import commit, request, service  # noqa: F401
from test_timeline_commit_port import prepared as provider_prepared
import test_timeline_commit_authentication as auth
from test_timeline_commit_sequential_verifier import _capture
from runtime_protocol.util import canonical_json
from test_timeline_commit_routes import make_handler

PARKED = 15  # seconds a parked step waits for its release; only a failure guard


def ordinary_reads(runtime, project):
    """Requests that take the store mutex: the serialised dispatcher branch and a service read."""
    handler = make_handler(runtime, b"", path="/v1/realm", command="GET")
    handler._dispatch()
    assert handler.reply[0] == 200, handler.reply
    assert runtime.get_project(project)["id"] == project


class Parked:
    """Park the first call, on each of ``times`` distinct stores, made on a ``committer`` thread.

    One store is one snapshot attempt, so every re-read of a request parks again.
    ``stages[i]`` is the (reached, release) pair of the i-th attempt.
    """

    def __init__(self, monkeypatch, name, *, when=lambda: True, times=1):
        self.stages = [(threading.Event(), threading.Event()) for _ in range(times)]
        self.reached, self.release = self.stages[0]
        self._stores = []
        original = getattr(TimelineCommitStore, name)
        parked = self

        def wrapper(store, *args, **kwargs):
            if (threading.current_thread().name.startswith("committer") and when()
                    and all(store is not seen for seen in parked._stores)
                    and len(parked._stores) < len(parked.stages)):
                parked._stores.append(store)
                reached, release = parked.stages[len(parked._stores) - 1]
                reached.set()
                assert release.wait(PARKED), "parked step was never released"
            return original(store, *args, **kwargs)

        monkeypatch.setattr(TimelineCommitStore, name, wrapper)


class Ownership:
    """Whether the live store mutex was held at each call of the named store methods."""

    def __init__(self, monkeypatch, runtime, *names):
        self.owned = []
        for name in names:
            original = getattr(TimelineCommitStore, name)

            def wrapper(store, *args, _original=original, **kwargs):
                self.owned.append(runtime.store._mutex._is_owned())
                return _original(store, *args, **kwargs)

            monkeypatch.setattr(TimelineCommitStore, name, wrapper)

    def never_held(self):
        return bool(self.owned) and not any(self.owned)


def external_write(runtime, serial=[0]):
    """A committed write from another connection: always an unattributable movement."""
    serial[0] += 1
    with closing(sqlite3.connect(runtime.store.db_path, isolation_level=None)) as writer:
        writer.execute("INSERT INTO objects(digest, size, media_type, created_at) "
                       "VALUES (?, 1, 'video/mp4', '2020-01-01T00:00:00.000Z')", (f"{serial[0]:064x}",))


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


def test_replay_that_cannot_be_proven_is_unknown_and_never_verified_under_the_mutex(service, monkeypatch):
    submitted = request(service)
    first = commit(service, submitted, key="unprovable")
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    ownership = Ownership(monkeypatch, service, "_verify_accepted_record")
    attempts = []

    def moving(store, row, edge, **kwargs):
        result = original(store, row, edge, **kwargs)
        attempts.append(True)
        external_write(service)  # the realm moves under every attempt
        return result

    original = TimelineCommitStore._verify_accepted_record
    monkeypatch.setattr(TimelineCommitStore, "_verify_accepted_record", moving)
    calls = service.test_provider.calls
    with pytest.raises(execution.CommitOutcomeUnknown) as unknown:
        commit(service, submitted, key="unprovable")
    assert isinstance(unknown.value.__cause__, HeadBusyError)
    assert len(attempts) == 2 * _LOOKUP_ROUNDS and ownership.never_held()  # bounded, all off the mutex
    monkeypatch.setattr(TimelineCommitStore, "_verify_accepted_record", original)
    assert service.test_provider.calls == calls and rows_for(service, "unprovable") == 1
    assert commit(service, submitted, key="unprovable") == first


def test_replay_stays_off_the_mutex_across_every_attempt(service, monkeypatch):
    submitted = request(service)
    first = commit(service, submitted, key="every-attempt")
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    ownership = Ownership(monkeypatch, service, "_verify_accepted_record")
    parked = Parked(monkeypatch, "_verify_accepted_record", times=2)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="committer") as committer:
        replayed = committer.submit(commit, service, submitted, key="every-attempt")
        try:
            for attempt, (reached, release) in enumerate(parked.stages):
                assert reached.wait(PARKED), f"attempt {attempt} never reached its barrier"
                with ThreadPoolExecutor(max_workers=1) as other:
                    other.submit(ordinary_reads, service, service.test_project).result(timeout=5)
                if attempt == 0:
                    external_write(service)  # the first attempt cannot be proven
                release.set()
        finally:
            for _, release in parked.stages:
                release.set()
        assert replayed.result(timeout=PARKED) == first
    assert ownership.never_held()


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


def test_acceptance_never_prepares_under_the_mutex_however_often_inputs_move(realm, monkeypatch):
    from runtime_protocol.timeline_commit_store import _ACCEPT_ATTEMPTS

    runtime, commits, project, head, _ = realm
    ctx = context(runtime, project, head)
    value = prepared(commits, ctx)
    ownership = Ownership(monkeypatch, runtime, "_check_shot_destinations", "_validate")
    parked = Parked(monkeypatch, "_check_shot_destinations", times=_ACCEPT_ATTEMPTS)
    before = counts(runtime)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="committer") as committer:
        blocked = committer.submit(accept, commits, ctx, value)
        try:
            for reached, release in parked.stages:
                assert reached.wait(PARKED)
                with ThreadPoolExecutor(max_workers=1) as other:
                    other.submit(ordinary_reads, runtime, project).result(timeout=5)
                external_write(runtime)  # every preparation is invalidated
                release.set()
        finally:
            for _, release in parked.stages:
                release.set()
        with pytest.raises(HeadBusyError):
            blocked.result(timeout=PARKED)
    assert counts(runtime) == before
    assert len(ownership.owned) == 2 * _ACCEPT_ATTEMPTS and ownership.never_held()
    assert accept(commits, ctx, value)["data"]["status"] == "accepted"  # refused as retryable, not wedged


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


def test_over_budget_proof_and_same_project_media_never_verify_under_the_mutex(service, monkeypatch):
    first = commit(service, request(service), key="first")
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    ownership = Ownership(monkeypatch, service, "_verify_accepted_record")
    parked = Parked(monkeypatch, "_verify_accepted_record", times=2)
    # No statement fits this budget: a moved read can never be narrowed.
    monkeypatch.setattr(store_module, "_READ_PROOF_BYTES", 1)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="committer") as committer:
        read = committer.submit(service.get_timeline_verified_head, service.test_project, "main",
                                authorize=lambda: None)
        try:
            for attempt, (reached, release) in enumerate(parked.stages):
                assert reached.wait(PARKED)
                with ThreadPoolExecutor(max_workers=1) as other:
                    other.submit(ordinary_reads, service, service.test_project).result(timeout=5)
                if attempt == 0:  # same-project media: attributed, but nothing can prove it unrelated
                    service.ingest(service.test_project, b"same project media", media_type="video/mp4",
                                   idempotency_key="same-project")
                release.set()
        finally:
            for _, release in parked.stages:
                release.set()
        head = read.result(timeout=PARKED)
    assert head["head"]["publication_id"] == first["receipt"]["receipt_id"]
    assert all(stage[0].is_set() for stage in parked.stages)  # the movement forced a second attempt
    assert ownership.never_held()


def test_statement_proof_charges_its_budget_before_copying_a_row(monkeypatch):
    class Exploding(bytes):
        def __repr__(self):
            raise AssertionError("an over-budget row was copied into a representation")

    class Cursor:
        def __init__(self):
            self.rows = [(Exploding(b"x" * 4096),)]

        def fetchone(self):
            return self.rows.pop() if self.rows else None

        def close(self):
            pass

    def execute(sql, parameters=()):
        if sql.startswith("PRAGMA"):
            return SimpleNamespace(fetchone=lambda: (1,))
        return Cursor()

    monkeypatch.setattr(store_module, "_READ_PROOF_BYTES", 1024)
    assert store_module._statement_proof(execute, {("SELECT 1", ()): None}) is None


def test_replay_on_the_live_database_cannot_outgrow_what_the_snapshot_saw(service):
    with closing(sqlite3.connect(":memory:")) as database:
        database.execute("CREATE TABLE t(v)")
        database.executemany("INSERT INTO t VALUES (?)", [("a",), ("b",)])
        statement = {("SELECT v FROM t ORDER BY v", ()): None}
        proof = store_module._statement_proof(database.execute, statement)
        database.execute("INSERT INTO t VALUES ('c')")
        assert store_module._statement_proof(database.execute, proof[1], expected=proof[1]) is None


# --- The statement proof is a complete, read-only witness ---------------------------------------


@pytest.fixture
def recording(service):
    with service.store._read_snapshot(owner_only=False) as connection:
        connection.record_reads()
        yield connection


def test_plain_selects_are_proven_and_replayable(service, recording):
    recording.execute("SELECT 1 AS one").fetchall()
    recording.execute("SELECT ?", (2,)).fetchall()
    schema, digests = recording.read_proof()
    assert set(digests) == {("SELECT 1 AS one", ()), ("SELECT ?", (2,))}
    assert store_module._statement_proof(service.store.conn.execute, digests, expected=digests) == (schema, digests)


@pytest.mark.parametrize("statement", [
    "PRAGMA user_version", "PRAGMA query_only", "BEGIN", "COMMIT", "SAVEPOINT x",
    "INSERT INTO objects(digest, size, media_type, created_at) VALUES ('d', 1, 'a', 'b')",
    "WITH t(x) AS (SELECT 1) SELECT x FROM t", "EXPLAIN SELECT 1",
])
def test_non_select_statements_poison_the_proof_even_when_refused(recording, statement):
    recording.execute("SELECT 1").fetchall()
    assert recording.read_proof() is not None
    try:
        recording.execute(statement).fetchall()
    except sqlite3.Error:
        pass
    assert recording.read_proof() is None
    recording.execute("SELECT 2").fetchall()
    assert recording.read_proof() is None  # poison is permanent for this snapshot


@pytest.mark.parametrize("change", ["row_factory", "text_factory", "executemany", "executescript",
                                    "foreign_cursor", "function", "authorizer"])
def test_unobservable_changes_poison_the_proof(recording, change):
    recording.execute("SELECT 1").fetchall()
    if change == "row_factory":
        recording.row_factory = None
    elif change == "text_factory":
        recording.text_factory = bytes
    elif change == "executemany":
        with pytest.raises(sqlite3.Error):
            recording.executemany("INSERT INTO objects(digest) VALUES (?)", [("x",)])
    elif change == "executescript":
        with pytest.raises(sqlite3.Error):
            recording.executescript("INSERT INTO objects(digest) VALUES ('x')")
    elif change == "foreign_cursor":
        recording.cursor(sqlite3.Cursor)
    elif change == "function":
        recording.create_function("answer", 0, lambda: 42)
    else:
        recording.set_authorizer(lambda *_: sqlite3.SQLITE_OK)
    assert recording.read_proof() is None


def test_reads_through_a_returned_cursor_are_observed(recording):
    cursor = recording.execute("SELECT 1 AS first")
    cursor.execute("SELECT 2 AS second").fetchall()
    recording.cursor().execute("SELECT 3 AS third").fetchall()
    _, digests = recording.read_proof()
    assert set(digests) == {("SELECT 1 AS first", ()), ("SELECT 2 AS second", ()), ("SELECT 3 AS third", ())}


@pytest.mark.parametrize("through", ["statement", "factory", "many"])
def test_unsupported_access_through_a_returned_cursor_poisons_the_proof(recording, through):
    cursor = recording.execute("SELECT 1")
    if through == "statement":
        cursor.execute("PRAGMA user_version")
    elif through == "factory":
        cursor.row_factory = None
    else:
        with pytest.raises(sqlite3.Error):
            cursor.executemany("INSERT INTO objects(digest) VALUES (?)", [("x",)])
    assert recording.read_proof() is None


def test_a_poisoned_read_keeps_the_strict_fence_for_attributed_movement(service):
    commit(service, request(service), key="seed")
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    calls = []

    def read(reader):
        calls.append(True)
        reader.store.conn.execute("PRAGMA user_version").fetchall()  # unsupported access
        if len(calls) == 1:
            service.update_app_state("editor-state", {"zoom": 3}, 0, "state-poison", identity={"actor": "editor"})
        return "ok"

    assert commits.read_isolated(service.test_project, "main", prepare=lambda: None,
                                 authorize=lambda: None, read=read) == "ok"
    assert len(calls) == 2


def test_unattributed_write_during_a_complete_read_still_forces_a_reread(service):
    commit(service, request(service), key="seed")
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    calls = []

    def read(reader):
        calls.append(True)
        reader.store.conn.execute("SELECT 1").fetchall()
        if len(calls) == 1:
            external_write(service)
        return "ok"

    assert commits.read_isolated(service.test_project, "main", prepare=lambda: None,
                                 authorize=lambda: None, read=read) == "ok"
    assert len(calls) == 2


# --- The retained sequential proof never leaves the Runtime ------------------------------------


def test_the_port_offers_no_way_to_read_or_replace_the_retained_proof(service):
    seen = {}

    def execute(context, port):
        seen["port"] = port
        return port.accept(auth.candidate(context, port))

    service.test_provider.action = execute
    auth.commit(service, auth.body(service), key="no-accessors")
    public = {name for name in dir(seen["port"]) if "sequential" in name and not name.startswith("_")}
    assert public == {"capture_sequential_execution"}  # the validated, detaching, identity-checked entry only
    assert not hasattr(seen["port"], "sequential_capture_checkpoint")
    assert not hasattr(seen["port"], "restore_sequential_capture")


def test_a_forced_reprepare_accepts_once_with_the_originally_captured_bytes(service, monkeypatch):
    seen = {}

    def execute(context, port):
        prepared = auth.candidate(context, port)
        capture = _capture(context, port, prepared)
        seen["capture"], seen["original"] = capture, canonical_json(capture)
        port.capture_sequential_execution(capture)
        capture["prepared_digest"] = "sha256:" + "1" * 64  # mutation after capture changes nothing
        return port.accept(prepared)

    service.test_provider.action = execute
    prepare = TimelineCommitStore._prepare_acceptance
    attempts = []

    def forcing_a_retry(store, context, prepared, inputs):
        attempts.append(True)
        result = prepare(store, context, prepared, inputs)
        if len(attempts) == 1:
            seen["capture"]["landing"]["records"] = {}  # nor does mutation during re-preparation
            external_write(service)  # the first preparation cannot be proven
        return result

    monkeypatch.setattr(TimelineCommitStore, "_prepare_acceptance", forcing_a_retry)
    submitted = auth.body(service)
    result = auth.commit(service, submitted, key="forced-retry")
    assert len(attempts) == 2 and result["data"]["status"] == "accepted"
    assert rows_for(service, "forced-retry") == 1
    stored = json.loads(service.store.conn.execute(
        "SELECT metadata_json FROM timeline_commit_history WHERE publication_id=?",
        (result["receipt"]["receipt_id"],)).fetchone()[0])["_sequential_execution"]["capture"]
    assert stored == json.loads(seen["original"])


def test_the_retained_proof_is_discarded_when_the_accept_ends(service):
    def execute(context, port):
        prepared = auth.candidate(context, port)
        port.capture_sequential_execution(_capture(context, port, prepared))
        outcome = port.accept(prepared)
        source = port.revision_closure(prepared["expected_head"]["revision_id"])
        assert port._validate_sequential_execution(prepared, source, source, {}, None, retain=True) is None
        return outcome

    service.test_provider.action = execute
    assert auth.commit(service, auth.body(service), key="discarded")["data"]["status"] == "accepted"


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
