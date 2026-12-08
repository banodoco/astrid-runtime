"""The timeline change fence is scoped to what verification reads.

Lease heartbeats, claims and other scheduling writes land every few seconds
while a GPU run is active. They must not refuse a timeline read, force a
retry or discard verified work. Writes to what the read depends on must still
refuse it, and verified work must be reused by the next read.
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
from contextlib import closing, contextmanager

import pytest

from runtime_protocol import timeline_commit_store as store_module
from runtime_protocol.cas import ContentAddressedStore
from runtime_protocol.errors import ConflictError, HeadBusyError
from runtime_protocol.service import RuntimeService
from runtime_protocol.timeline_change_fence import OPERATIONAL_TABLES, connection_fence, operational
from runtime_protocol.timeline_commit_store import TimelineCommitStore
from test_timeline_commit_authentication import body, provider
from test_timeline_commit_port import commit, service  # noqa: F401  (fixture)
from test_timeline_verified_reads import handler, next_request


def _digest(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def _running_attempt(service):
    """A claimed attempt whose lease the test can heartbeat, as a worker would."""
    capability = _digest(b"fence-capability")
    service.register_capability({"capability_id": "fence.render", "definition_digest": capability})
    service.register_executor({"executor_id": "fence-worker", "capabilities": ["fence.render"]},
                              idempotency_key="fence-register")
    service.create_task({"capability_id": "fence.render", "capability_digest": capability,
                         "idempotency_key": "fence-task"})
    attempt = service.claim_next(
        {"executor_id": "fence-worker", "capability_ids": ["fence.render"],
         "runtime_epoch": service.health()["runtime_epoch"]},
        idempotency_key="fence-claim",
    )
    assert attempt is not None
    return attempt


def _scheduling_churn(service, attempt, tag):
    """One round of the background writes seen during a live GPU run."""
    lease = {"lease_id": attempt["lease_id"], "fence": attempt["fence"], "runtime_epoch": attempt["runtime_epoch"]}
    service.heartbeat_attempt(attempt["attempt_id"], lease, idempotency_key=f"heartbeat-{tag}")
    assert service.claim_next(
        {"executor_id": "fence-worker", "capability_ids": ["fence.render"],
         "runtime_epoch": service.health()["runtime_epoch"]},
        idempotency_key=f"idle-claim-{tag}",
    ) is None
    with service.store._mutex:
        # Direct lease rows of the running task, as lease renewal writes them.
        connection = service.store.conn
        assert connection.execute("UPDATE attempts SET lease_expires_at=lease_expires_at WHERE id=? AND settled=0",
                                  (attempt["attempt_id"],)).rowcount == 1
        assert connection.execute("UPDATE tasks SET updated_at=updated_at WHERE attempt_id=? AND status='running'",
                                  (attempt["attempt_id"],)).rowcount == 1
        connection.execute("UPDATE runs SET updated_at=updated_at")
        connection.execute("UPDATE executors SET last_seen_at=last_seen_at")


def _count_replays(monkeypatch, during=None):
    replay = TimelineCommitStore._verify_accepted_replay
    replayed = []

    def observe(self, row, edge, *args, **kwargs):
        replayed.append(edge["publication_id"])
        if during is not None:
            during(len(replayed))
        return replay(self, row, edge, *args, **kwargs)

    monkeypatch.setattr(TimelineCommitStore, "_verify_accepted_replay", observe)
    return replayed


def _count_retries(monkeypatch):
    retries = []
    original = store_module.count_reopen_work

    def count(name, *args, **kwargs):
        if name == "isolated_read_retries":
            retries.append(name)
        return original(name, *args, **kwargs)

    monkeypatch.setattr(store_module, "count_reopen_work", count)
    return retries


def _history(service):
    request = handler(service, "commits?limit=10")
    request._dispatch()
    assert request.reply[0] == 200, request.error
    return request.reply[1]


def test_scheduling_writes_during_isolated_read_neither_refuse_nor_slow_it(service, monkeypatch):
    provider(service)
    accepted = commit(service, body(service))
    attempt = _running_attempt(service)
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    rounds = []

    def churn(_count):
        for index in range(5):
            _scheduling_churn(service, attempt, f"{len(rounds)}-{index}")
        rounds.append(True)

    replayed = _count_replays(monkeypatch, during=churn)
    retries = _count_retries(monkeypatch)
    before = service.store.conn.total_changes
    history = _history(service)
    # The read really did race durable writes to the realm database.
    assert service.store.conn.total_changes > before
    assert history["head"]["publication_id"] == accepted["receipt"]["receipt_id"]
    # One attempt, no retry pause, and the proof it built is kept.
    assert replayed == [accepted["receipt"]["receipt_id"]]
    assert retries == []
    generation = commits._replay_generation
    assert commits._replay_memo and any(commits._history_state.values())

    # More scheduling churn between requests keeps every retained proof.
    for index in range(3):
        _scheduling_churn(service, attempt, f"between-{index}")
    assert _history(service) == history
    head = service.get_timeline_verified_head(service.test_project, "main", authorize=lambda: None)
    assert head["head"]["publication_id"] == accepted["receipt"]["receipt_id"]
    assert replayed == [accepted["receipt"]["receipt_id"]]
    assert commits._replay_generation == generation


def test_scheduling_writes_keep_live_verifier_proofs_for_the_next_commit(service, monkeypatch):
    provider(service)
    first = commit(service, body(service))
    attempt = _running_attempt(service)
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    service.list_timeline_commits(service.test_project, "main", authorize=lambda: None)
    generation = commits._replay_generation
    replayed = _count_replays(monkeypatch)
    for index in range(4):
        _scheduling_churn(service, attempt, f"live-{index}")
    second = commit(service, next_request(service), key="second")
    assert second["data"]["status"] == "accepted"
    assert first["receipt"]["receipt_id"] not in replayed
    assert commits._replay_generation == generation


def test_write_to_the_read_timeline_still_refuses_the_read(service, monkeypatch):
    provider(service)
    commit(service, body(service))
    commits, _ = service._timeline_commits()
    calls = []

    def read(reader):
        calls.append(True)
        with service.store._mutex:
            changed = service.store.conn.execute(
                "UPDATE timelines SET name=COALESCE(name, '') || ' moved' WHERE id=? AND project_id=?",
                ("main", service.test_project))
            assert changed.rowcount == 1
        return "stale"

    with pytest.raises(HeadBusyError, match="changed during verification"):
        commits.read_isolated(service.test_project, "main", prepare=lambda: None,
                              authorize=lambda: None, read=read)
    # One bounded re-read, then a typed head_busy refusal; never the stale result.
    assert len(calls) == 2
    assert not any(commits._history_state.values())


def test_commit_to_the_read_timeline_during_every_attempt_refuses(service, monkeypatch):
    provider(service)
    commit(service, body(service))
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    appended = []

    reader = threading.current_thread()

    def append(count):
        if threading.current_thread() is not reader:
            return  # the writer's own verification
        # A real commit from another request thread, which also keeps the
        # commit's validation off this deep verification stack.
        request = next_request(service) if not appended else _followup(service, appended[-1])
        outcome = []
        writer = threading.Thread(target=lambda: outcome.append(commit(service, request, key=f"during-{count}")))
        writer.start()
        writer.join(timeout=60)
        assert not writer.is_alive() and outcome, "the concurrent commit did not complete"
        appended.extend(outcome)

    # Every attempt reads the head entry; a retry that reuses the replay
    # proofs need not replay anything.
    head_entry = TimelineCommitStore._head_entry

    def racing_head_entry(self, *args, **kwargs):
        append(len(appended) + 1)
        return head_entry(self, *args, **kwargs)

    monkeypatch.setattr(TimelineCommitStore, "_head_entry", racing_head_entry)
    request = handler(service, "commits?limit=1")
    request._dispatch()
    assert request.reply[0] == 409, request.reply
    assert request.error["details"]["reason"] == "head_busy"
    assert len(appended) == 2


def _followup(service, previous):
    import copy

    request = next_request(service)
    request["base_revision_id"] = previous["data"]["accepted_revision_id"]
    request["base_publication_id"] = previous["receipt"]["receipt_id"]
    change = request["commands"][0]["args"]["changes"][0]
    change["before"] = {"state": "present", "value": copy.deepcopy(change["value"])}
    change["value"] = {"org.example.timeline": {"note": f"after {previous['receipt']['receipt_id']}"}}
    request["steps"][0]["patch"] = [copy.deepcopy(change)]
    return request


def test_external_writer_still_refuses_the_read(service):
    provider(service)
    commit(service, body(service))
    commits, _ = service._timeline_commits()
    calls = []

    def read(reader):
        calls.append(True)
        # Another connection's write fires none of this connection's triggers;
        # data_version covers it, even to a scheduling table.
        with closing(sqlite3.connect(service.store.db_path, isolation_level=None)) as writer:
            writer.execute("UPDATE tasks SET updated_at=updated_at")
            writer.execute("CREATE TABLE IF NOT EXISTS external_marker (value TEXT)")
            writer.execute("INSERT INTO external_marker VALUES (?)", (str(len(calls)),))
        return "ok"

    with pytest.raises(HeadBusyError):
        commits.read_isolated(service.test_project, "main", prepare=lambda: None,
                              authorize=lambda: None, read=read)
    assert len(calls) == 2


def test_read_that_consults_a_scheduling_table_is_fenced_by_it(service, monkeypatch, caplog):
    provider(service)
    commit(service, body(service))
    attempt = _running_attempt(service)
    commits, _ = service._timeline_commits()
    calls = []

    def read(reader):
        calls.append(True)
        # A verifier that reads a scheduling table depends on it after all.
        reader.conn.execute("SELECT COUNT(*) FROM executors").fetchone()
        _scheduling_churn(service, attempt, f"consulted-{len(calls)}")
        return "ok"

    with pytest.raises(HeadBusyError):
        commits.read_isolated(service.test_project, "main", prepare=lambda: None,
                              authorize=lambda: None, read=read)
    assert len(calls) == 2
    assert any("consulted scheduling tables" in message and "main.executors" in message
               for message in caplog.messages)

    def quiet(reader):
        reader.conn.execute("SELECT COUNT(*) FROM executors").fetchone()
        return "ok"

    # Without movement it succeeds, but keeps no row proofs it cannot fence.
    assert commits.read_isolated(service.test_project, "main", prepare=lambda: None,
                                 authorize=lambda: None, read=quiet) == "ok"
    assert not any(commits._history_state.values())


def test_moved_attempt_hands_its_replay_proofs_to_the_retry(service, monkeypatch):
    provider(service)
    accepted = commit(service, body(service))
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()

    def move_once(count):
        if count == 1:
            with service.store._mutex:
                # A fenced write that leaves this timeline's head and events alone.
                service.store.conn.execute(
                    "UPDATE projects SET name=name WHERE id=?", (service.test_project,))

    replayed = _count_replays(monkeypatch, during=move_once)
    retries = _count_retries(monkeypatch)
    history = _history(service)
    assert history["head"]["publication_id"] == accepted["receipt"]["receipt_id"]
    # The retry re-read every row but did not replay the accepted commit again.
    assert retries == ["isolated_read_retries"]
    assert replayed == [accepted["receipt"]["receipt_id"]]


def test_second_read_reuses_replay_and_repeats_no_hashing(service, monkeypatch):
    provider(service)
    accepted = commit(service, body(service))
    commits, _ = service._timeline_commits()
    commits.clear_replay_memo()
    service.store.verified_cas.clear()
    hashed = []
    original = ContentAddressedStore.read

    def read(self, digest, *, verified=None):
        if verified is None or verified.get(digest) != self.current_identity(digest):
            hashed.append(digest)
        return original(self, digest, verified=verified)

    monkeypatch.setattr(ContentAddressedStore, "read", read)
    replayed = _count_replays(monkeypatch)
    first = service.get_timeline_verified_head(service.test_project, "main", authorize=lambda: None)
    assert replayed == [accepted["receipt"]["receipt_id"]]
    # This timeline pins no media, so any hashing is the replay's own; a
    # selected media file is covered by the next test.
    first_hashes = list(hashed)
    for _ in range(3):
        assert service.get_timeline_verified_head(service.test_project, "main", authorize=lambda: None) == first
        assert _history(service)["head"]["publication_id"] == accepted["receipt"]["receipt_id"]
    assert replayed == [accepted["receipt"]["receipt_id"]]
    assert hashed == first_hashes


def test_retained_media_selection_is_hashed_once_per_file_identity(service, monkeypatch):
    payload = b"retained selection bytes"
    digest = service.cas.put(payload)["digest"]
    hashed = []
    original = RuntimeService._verify_open_file

    def counted(file_fd, value, size, *, label):
        hashed.append(value)
        return original(file_fd, value, size, label=label)

    monkeypatch.setattr(RuntimeService, "_verify_open_file", staticmethod(counted))
    service._verified_cas_objects.pop(digest, None)
    first = service._verify_child_object_bytes(digest, len(payload), label="selection", capture_custody=True)
    second = service._verify_child_object_bytes(digest, len(payload), label="selection", capture_custody=True)
    assert first == second
    assert hashed == [digest]

    # A different file at the same name is hashed again and refused.
    path = service.cas.path_for(digest)
    path.chmod(0o600)
    replacement = path.with_name(path.name + ".swap")
    replacement.write_bytes(b"X" * len(payload))
    replacement.replace(path)
    with pytest.raises(ConflictError):
        service._verify_child_object_bytes(digest, len(payload), label="selection", capture_custody=True)
    assert hashed == [digest, digest]


@contextmanager
def _live_reads(connection, seen):
    def authorize(action, table, _column, database, _source):
        if action == sqlite3.SQLITE_READ:
            seen.add((database, table))
        return sqlite3.SQLITE_OK

    connection.set_authorizer(authorize)
    try:
        yield
    finally:
        connection.set_authorizer(None)


def test_timeline_verification_never_reads_scheduling_tables(service, monkeypatch):
    provider(service)
    commit(service, body(service))
    _running_attempt(service)
    commits, _ = service._timeline_commits()
    live, snapshot = set(), set()
    original_read = TimelineCommitStore._read_transaction
    original_isolated = TimelineCommitStore._read_isolated

    @contextmanager
    def read_transaction(self):
        if self._snapshot_version is None and self._connection is self.store.conn:
            with _live_reads(self._connection, live), original_read(self):
                yield
        else:
            with original_read(self):
                yield

    def isolated(self, *args, **kwargs):
        open_snapshot = self.store._read_snapshot

        @contextmanager
        def recorded(**options):
            with open_snapshot(**options) as connection:
                yield connection
                snapshot.update(connection.consulted_tables())

        monkeypatch.setattr(self.store, "_read_snapshot", recorded)
        try:
            return original_isolated(self, *args, **kwargs)
        finally:
            monkeypatch.setattr(self.store, "_read_snapshot", open_snapshot)

    monkeypatch.setattr(TimelineCommitStore, "_read_transaction", read_transaction)
    monkeypatch.setattr(TimelineCommitStore, "_read_isolated", isolated)
    commits.clear_replay_memo()
    commit(service, next_request(service), key="second")
    commits.clear_replay_memo()
    service.list_timeline_commits(service.test_project, "main", authorize=lambda: None)
    commits.clear_replay_memo()
    _history(service)
    commits.clear_replay_memo()
    service.get_timeline_verified_head(service.test_project, "main", authorize=lambda: None)
    assert live and snapshot
    assert {"timeline_commit_history", "timeline_events", "command_idempotency"} <= {table for _, table in live | snapshot}
    assert not [name for name in live | snapshot if operational(name)]


def test_fence_triggers_follow_schema_changes_and_fail_closed(service):
    connection = service.store.conn
    commits, _ = service._timeline_commits()
    with service.store._mutex:
        before = commits._store_version()
        fence = connection_fence(service.store, connection)
        # Scheduling writes move only the whole-process write counter.
        connection.execute("UPDATE tasks SET updated_at=updated_at")
        connection.execute("INSERT INTO temp.session_command_replay VALUES ('k', 'a', 'i', 'h', '{}', 'now', 0)")
        after = commits._store_version()
        assert after[1] == before[1]
        # A new TEMP table could shadow a main table: it is fenced too.
        connection.execute("CREATE TEMP TABLE shadow_probe (value TEXT)")
        created = commits._store_version()
        assert created[1] != after[1]
        connection.execute("INSERT INTO temp.shadow_probe VALUES ('x')")
        assert commits._store_version()[1] != created[1]
        # Dropping one of the fence's own triggers moves the fence and reinstalls it.
        name = connection.execute(
            "SELECT name FROM temp.sqlite_master WHERE type='trigger' AND tbl_name='timelines' LIMIT 1").fetchone()[0]
        settled = commits._store_version()
        connection.execute(f'DROP TRIGGER temp."{name}"')
        reinstalled = commits._store_version()
        assert reinstalled[1] != settled[1]
        assert connection.execute("SELECT 1 FROM temp.sqlite_master WHERE name=?", (name,)).fetchone()
        connection.execute("UPDATE timelines SET name=name")
        assert commits._store_version()[1] != reinstalled[1]
        # Same-project next_seq growth keeps every "seq < next_seq" fact; a decrease does not.
        grown = commits._store_version()
        connection.execute("UPDATE project_sequences SET next_seq=next_seq+1 WHERE project_id=?",
                           (service.test_project,))
        assert commits._store_version()[1] == grown[1]
        connection.execute("UPDATE project_sequences SET next_seq=next_seq-1 WHERE project_id=?",
                           (service.test_project,))
        assert commits._store_version()[1] != grown[1]
        assert fence is connection_fence(service.store, connection)


def test_fence_falls_back_to_total_changes_without_triggers(service):
    connection = service.store.conn
    commits, _ = service._timeline_commits()
    with service.store._mutex:
        connection.execute("PRAGMA query_only=ON")
        try:
            connection.execute("CREATE TEMP TABLE IF NOT EXISTS never_created (value TEXT)")
        except sqlite3.OperationalError:
            pass
        connection.execute("PRAGMA query_only=OFF")
        fence = connection_fence(service.store, connection)
        fence.schema = None
        connection.execute("BEGIN")
        try:
            version = commits._store_version()
            assert version[1][0] == "untracked"
            # total_changes counts changed rows, so the scheduling write must change one.
            assert connection.execute(
                "INSERT INTO capabilities(id, definition_digest, created_at, updated_at) "
                "VALUES ('fallback.cap', 'sha256:' || lower(hex(zeroblob(32))), 'now', 'now')").rowcount == 1
            # Without triggers even a scheduling write moves the fence.
            assert commits._store_version()[1] != version[1]
        finally:
            connection.rollback()


def test_operational_tables_are_scheduling_state_only():
    timeline_inputs = {"timelines", "timeline_events", "timeline_commit_history", "command_idempotency",
                       "parent_composition_heads", "project_sequences", "projects", "objects",
                       "project_objects", "managed_output_associations", "managed_output_lifecycle",
                       "generations", "generation_variants", "tasks", "attempts", "runs", "task_specs",
                       "task_dependencies", "continuation_admissions"}
    assert not {table for _, table in OPERATIONAL_TABLES} & timeline_inputs
    assert operational((None, "executors")) and not operational((None, "timelines"))
    assert not operational(("main", "tasks"))


def test_settled_task_rows_move_the_fence_and_running_ones_do_not(service):
    attempt = _running_attempt(service)
    commits, _ = service._timeline_commits()
    connection = service.store.conn
    with service.store._mutex:
        quiet = commits._store_version()
        _scheduling_churn(service, attempt, "running")
        assert commits._store_version()[1] == quiet[1]
    lease = {"lease_id": attempt["lease_id"], "fence": attempt["fence"], "runtime_epoch": attempt["runtime_epoch"]}
    with service.store._mutex:
        before = commits._store_version()
    service.settle_attempt(attempt["attempt_id"], {**lease, "outputs": [], "result": {"answer": 1}},
                           idempotency_key="fence-settle")
    with service.store._mutex:
        settled = commits._store_version()
        # Completing the task and settling its attempt are fenced writes.
        assert settled[1] != before[1]
        assert connection.execute("SELECT status FROM tasks WHERE attempt_id=?",
                                  (attempt["attempt_id"],)).fetchone()[0] == "completed"
        # So is any later write to that completed task or settled attempt.
        connection.execute("UPDATE tasks SET updated_at=updated_at WHERE attempt_id=?", (attempt["attempt_id"],))
        touched = commits._store_version()
        assert touched[1] != settled[1]
        connection.execute("UPDATE attempts SET lease_expires_at=lease_expires_at WHERE id=?", (attempt["attempt_id"],))
        assert commits._store_version()[1] != touched[1]
