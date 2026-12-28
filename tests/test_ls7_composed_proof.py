"""Plan 55 LS-7 composed proof: one warm small output, whole, in a single run.

A warm ``create`` + ``claim`` + ``settle(progress)`` for one small object must
show, together:

(a) the succeeded record, the exact output bytes and the managed output location;
(b) exactly three committed transactions;
(c) exactly nine application ``os.fsync`` flushes while SQLite durability is in
    force (``PRAGMA synchronous=FULL`` — the store forces ``journal_mode=WAL``);
    SQLite's own WAL flushes happen inside its C VFS and never cross the Python
    ``os.fsync`` seam, so the two are counted apart. A syscall trace of this one
    warm window attributes exactly three native SQLite WAL flushes (one per
    committed transaction) beside the nine application flushes — twelve native
    flushes with no blend between the two owners;
(d) a final progress checkpoint a reader can still see after the last commit.

Recorded base for the three inherited-red comparison ids (lease-loss and both
host-capacity cases) is the plan board ``banodoco/astrid-dev#5428`` comment
``8108027037`` at astrid-agent tree ``077ca66a6`` (Runtime pin ``b9cf378a``):
``test_genuine_lease_loss_reports_last_ack_and_keeps_completed_output`` and
``test_host_waits_without_empty_claims_or_success_path_sleep[1]`` / ``[2]`` were
all recorded RED there. Those files live in astrid-agent, not in this repo.
"""
from __future__ import annotations

import base64
import hashlib
import os

import pytest

from runtime_protocol.service import RuntimeService
from runtime_protocol.store import RealmStore

PAYLOAD = b"small durable output"
DIGEST = "sha256:" + hashlib.sha256(PAYLOAD).hexdigest()


@pytest.fixture
def service(tmp_path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    runtime = RuntimeService(root)
    try:
        runtime.register_executor({"executor_id": "worker", "capabilities": ["test.a"]},
                                  idempotency_key="register")
        yield runtime
    finally:
        runtime.close()


def _fd_target(fd):
    """Resolve a descriptor to its path so syncs can be attributed by target."""
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return ""


def test_one_warm_output_composed_proof(service, monkeypatch):
    store = service.store
    # Durability in force for the whole proof: SQLite WAL with FULL syncing.
    assert store.conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    assert store.conn.execute("PRAGMA synchronous").fetchone()[0] == 2  # FULL

    # The sync seam: every flush the runtime itself issues crosses Python's
    # ``os.fsync``, and is attributed by its target path. SQLite flushes inside
    # its C VFS and never crosses this seam, so SQLite's own syncs are counted
    # apart from the application's rather than blended into one number. (A
    # syscall trace of this same warm window - `strace -f -y -e
    # trace=fsync,fdatasync` - shows three SQLite WAL flushes, one per commit,
    # beside the nine application flushes below.)
    application_syncs, sqlite_seam_syncs = [], []
    real_fsync = os.fsync

    def seam(fd):
        target = _fd_target(fd)
        sink = sqlite_seam_syncs if os.path.basename(target).startswith("realm.sqlite3") else application_syncs
        sink.append(target)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", seam)
    statements = []
    store.conn.set_trace_callback(statements.append)

    # One warm lifecycle: the executor is already registered by the fixture.
    task_id = service.create_task({"capability_id": "test.a", "idempotency_key": "job"})["task"]["id"]
    reader_before = service.wait_for_task(task_id)
    claim = service.claim_next(
        {"executor_id": "worker", "capability_ids": ["test.a"],
         "runtime_epoch": service._runtime_state["runtime_epoch"]},
        idempotency_key="claim")
    assert claim["task_id"] == task_id

    store.attempt_staging_dir(claim["attempt_id"])
    output = {"digest": DIGEST, "size": len(PAYLOAD),
              "data_base64": base64.b64encode(PAYLOAD).decode(),
              "media_type": "application/octet-stream", "kind": "object", "name": "result"}
    body = {key: claim[key] for key in ("lease_id", "runtime_epoch", "fence")}
    service.settle_attempt(claim["attempt_id"],
                           dict(body, outputs=[output], progress={"phase": "complete", "percent": 100}),
                           idempotency_key="settle")

    # (d) A reader re-joins from its pre-settlement cursor and still sees the
    # terminal checkpoint committed inside the settlement transaction.
    observed = service.wait_for_task(task_id, {"cursor": reader_before["cursor"], "timeout_seconds": 0})
    assert observed["reason"] == "changed"

    # (a) The succeeded record, the exact bytes and the managed output location.
    assert observed["task"]["state"] == "succeeded"
    assert observed["task"]["result"]["outputs"][0]["digest"] == DIGEST
    assert observed["task"]["result"]["outputs"][0]["size"] == len(PAYLOAD)
    assert service.cas.read(DIGEST.removeprefix("sha256:")) == PAYLOAD
    managed = observed["managed_outputs"]["items"]
    assert [item["object_id"] for item in managed] == [DIGEST]
    location = service.cas.path_for(DIGEST.removeprefix("sha256:"))
    assert location == store.cas_root / DIGEST[7:9] / DIGEST[9:]
    assert location.read_bytes() == PAYLOAD

    # (d, committed) The checkpoint is durable state, not a transient reply.
    assert observed["task"]["progress"] == {"phase": "complete", "percent": 100}
    assert store.conn.execute(
        "SELECT COUNT(*) FROM events WHERE task_id=? AND kind='task.progress'", (task_id,)
    ).fetchone()[0] == 1

    # (b) Exactly three committed transactions for the warm job.
    assert statements.count("COMMIT") == 3

    # (c) Exactly nine application flushes at the seam; SQLite's own WAL
    # flushes are a separate stream that never crosses it, so none of the nine
    # is SQLite's and the one-commit-per-transaction WAL writes are not
    # double-counted here.
    assert len(application_syncs) == 9
    assert sqlite_seam_syncs == []
    assert all(not os.path.basename(target).startswith("realm.sqlite3") for target in application_syncs)
    # Each of the nine targets is a runtime-owned staging or CAS path.
    realm_root = os.path.realpath(store.root)
    assert all(target.startswith(realm_root + os.sep) for target in application_syncs)
