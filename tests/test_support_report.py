"""Settings' workspace check runs beside live work, and is exactly as strict as before.

GET /v1/diagnostics is what the App sends when Settings opens. It used to run
the full doctor while holding the store mutex, so every save and read waited
for it. These tests stop a real check halfway and look at what else can happen.
"""
from __future__ import annotations

import json
import os
import re
import threading
from contextlib import contextmanager

import pytest

from door_helpers import start_door_world
from runtime_protocol import cancellation, service as service_module
from runtime_protocol.errors import IntegrityDeadlineExceeded, RealmAdmissionError
from runtime_protocol.store import RealmStore
from runtime_protocol.timeline_commit_store import TimelineCommitStore
from test_deferred_history_verification import _next, _pending_owner, _register
from test_timeline_commit_port import commit, service  # noqa: F401 (shared fixture)
from tests.history_forgery import forge_history_row

DIAGNOSTICS = "/api/runtime/v1/diagnostics"
HANG = 60  # A hang guard only. Nothing here is decided by how long it took.


@pytest.fixture
def world(tmp_path):
    """A running Runtime with its browser door, one media file and one saved edit."""
    world = start_door_world(tmp_path)
    runtime = world.daemon.service
    try:
        project = runtime.create_project({"slug": "film", "name": "Film"})["id"]
        _register(runtime, project)
        runtime.create_timeline(project, "main", idempotency_key="main")
        runtime.ingest(project, b"first clip", idempotency_key="first-clip")
        commit(runtime, _next(runtime, "before"), key="before")
        # A slow machine must not run out of the 5 second default while a test holds a check still.
        runtime.store.admission_timeout = 600.0
        yield world
    finally:
        world.stop()


class _Gate:
    """Holds the first check that arrives, until released."""

    def __init__(self):
        self.reached, self.released = threading.Event(), threading.Event()

    def hold(self):
        if not self.reached.is_set():
            self.reached.set()
            assert self.released.wait(HANG), "the test never released the check"


@contextmanager
def _settings_opened(world, monkeypatch, stage):
    """Open Settings and stop its check in the middle of ``stage``. Yields its report, filled in at the end."""
    gate, inside, report = _Gate(), threading.local(), {}
    if stage == "media":
        digest = RealmStore._cas_digest
        monkeypatch.setattr(RealmStore, "_cas_digest", lambda self, *a, **k: (gate.hold(), digest(self, *a, **k))[1])
    else:
        scan, inputs = TimelineCommitStore.integrity_errors, TimelineCommitStore._verify_inputs

        def scanning(self, **options):
            inside.scan = True
            try:
                return scan(self, **options)
            finally:
                inside.scan = False

        def reading(self, document):
            if getattr(inside, "scan", False):
                gate.hold()
            return inputs(self, document)

        monkeypatch.setattr(TimelineCommitStore, "integrity_errors", scanning)
        monkeypatch.setattr(TimelineCommitStore, "_verify_inputs", reading)

    settings = threading.Thread(target=lambda: report.update(world.call(DIAGNOSTICS).json()))
    settings.start()
    try:
        assert gate.reached.wait(HANG), "the check never started"
        yield report
    finally:
        gate.released.set()
        settings.join(HANG)
    assert not settings.is_alive()


def _count(monkeypatch, name):
    """Count the calls of one RealmStore check."""
    calls, original = [], getattr(RealmStore, name)
    monkeypatch.setattr(RealmStore, name, lambda self, *a, **k: (calls.append(1), original(self, *a, **k))[1])
    return calls


def _dated(report):
    match = re.search(r"^Workspace checked +as it was at (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC)$", report, re.M)
    return match and match[1]


def _media_file(runtime):
    digest = runtime.store.conn.execute("SELECT digest FROM objects WHERE size=?", (len(b"first clip"),)).fetchone()[0]
    return runtime.store.cas_root / digest[:2] / digest[2:]


@pytest.mark.parametrize("stage", ["media", "history"])
def test_saves_imports_and_reads_go_on_while_settings_checks_the_workspace(world, monkeypatch, stage):
    runtime = world.daemon.service
    with _settings_opened(world, monkeypatch, stage) as settings:
        free = runtime.store._mutex.acquire(blocking=False)
        assert free, "Settings' check holds the store lock, so every save and read waits for it"
        runtime.store._mutex.release()
        saved = [commit(runtime, _next(runtime, f"during-{n}"), key=f"during-{n}")["data"]["status"] for n in range(3)]
        runtime.ingest(runtime.test_project, b"imported during the check", idempotency_key="during")
        head = runtime.get_timeline_verified_head(runtime.test_project, "main", authorize=lambda: None)
        assert head["canonical_document"]["parent_revision"]["payload"]["meta"]["org.example.timeline"]["note"] == "during-2"
        assert settings == {}, "the check should still be running"
        asking, late = _asked_late(world, monkeypatch)
    asking.join(HANG)
    assert saved == ["accepted"] * 3
    # Work that landed beside the check is not mistaken for damage. A request
    # that joined after it gets the same answer, dated to when the check began.
    for report in (settings["report"], late["report"]):
        assert "This Runtime's support state: ready (healthy=True)" in report
    assert _dated(settings["report"]) == _dated(late["report"]) != None
    assert commit(runtime, _next(runtime, "after"), key="after")["data"]["status"] == "accepted"


def test_the_check_is_the_doctors_own(world):
    store = world.daemon.service.store
    catalog = world.support / "catalog.json"
    beside, locked = store.snapshot_doctor(catalog_path=catalog), store.doctor(catalog_path=catalog)
    assert beside.pop("damage_seen") is False and beside.pop("as_of")
    for report in (beside, locked):
        assert report["checks"]["deep_verification"].pop("verified_at")
    assert beside == locked and beside["checks"]["deep_verification"] == {"performed": True, "result": "ok"}


def _asked_late(world, monkeypatch):
    """Send a second Settings request and return once it has joined the running check: its thread, and its report to come.

    It goes to the owner's listener, because the browser door answers nobody once saves have ended.
    """
    lock, joined, report = world.daemon.service._support_check_lock, threading.Event(), {}

    class Observed:
        release = lock.release

        def acquire(self, **options):
            joined.set()
            return lock.acquire(**options)

    asking = threading.Thread(target=lambda: report.update(json.loads(world.owner("GET", "/v1/diagnostics")[1])))
    with monkeypatch.context() as watched:
        watched.setattr(world.daemon.service, "_support_check_lock", Observed())
        asking.start()
        assert joined.wait(HANG), "the late request never joined"
    return asking, report


def test_two_requests_at_once_share_one_check(world, monkeypatch):
    """The App asks twice whenever Settings opens."""
    checks = _count(monkeypatch, "_integrity_report")
    with _settings_opened(world, monkeypatch, "media") as first:
        asking, second = _asked_late(world, monkeypatch)
    asking.join(HANG)
    assert "healthy=True" in first["report"] and "healthy=True" in second["report"]
    assert len(checks) == 1
    # Sharing ends with the check. The next request looks again.
    assert world.call(DIAGNOSTICS).status == 200
    assert len(checks) == 2


def test_settings_left_open_during_a_long_check_does_not_use_up_the_browsers_connections(world, monkeypatch):
    """Requests that find a check running do not wait for minutes. They answer, and never claim a result they lack."""
    runtime, checks = world.daemon.service, _count(monkeypatch, "_integrity_report")
    monkeypatch.setattr(service_module, "SUPPORT_CHECK_JOIN_SECONDS", 0)
    with _settings_opened(world, monkeypatch, "media") as first:
        for _ in range(6):
            report = world.call(DIAGNOSTICS).json()["report"]
            assert "This Runtime's support state: not_checked (healthy=False)" in report
        assert first == {} and len(checks) == 1
        assert commit(runtime, _next(runtime, "during"), key="during")["data"]["status"] == "accepted"
    assert "healthy=True" in first["report"]
    assert len(checks) == 1


@pytest.mark.parametrize("damage, issue", [
    ("changed", "corrupt_cas"), ("cut short", "corrupt_cas"), ("missing", "reachable_cas"), ("history", "revisions"),
])
def test_damage_that_happens_while_astrid_runs_is_reported_and_ends_saves(world, damage, issue):
    runtime = world.daemon.service
    assert "healthy=True" in world.call(DIAGNOSTICS).json()["report"]
    if damage == "history":
        forge_history_row(runtime.store.conn, "UPDATE timeline_commit_history SET records_json='{}' WHERE intent='recorded'")
    else:
        path = _media_file(runtime)
        path.unlink()
        if damage != "missing":
            path.write_bytes(b"other clip" if damage == "changed" else b"first")

    report = world.call(DIAGNOSTICS).json()["report"]
    assert report.startswith("Astrid diagnostics: NOT OK.")
    assert "This Runtime's support state: unhealthy (healthy=False)" in report
    assert f"- {issue}" in report
    projects = runtime.store.conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
    with pytest.raises(RealmAdmissionError, match="not admitted for mutations") as refusal:
        runtime.create_project({"slug": "refused", "name": "Refused"})
    assert issue in refusal.value.details["issues"]
    assert runtime.store.conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == projects
    assert runtime.health()["status"] == "degraded"
    # The door closes with it, as before.
    assert world.call("/api/runtime/v1/projects/film").status == 503


@pytest.mark.parametrize("stage", ["media", "history"])
def test_a_check_that_runs_out_of_time_says_so_and_does_not_end_saves(world, monkeypatch, stage):
    runtime = world.daemon.service

    def out_of_time(*_args, **_options):
        raise IntegrityDeadlineExceeded("realm inspection timed out")

    with monkeypatch.context() as slow:
        if stage == "media":
            slow.setattr(RealmStore, "_cas_digest", out_of_time)
        else:
            slow.setattr(TimelineCommitStore, "integrity_errors", out_of_time)
        report = world.call(DIAGNOSTICS).json()["report"]
    assert "This Runtime's support state: not_checked (healthy=False)" in report
    assert commit(runtime, _next(runtime, "after"), key="after")["data"]["status"] == "accepted"
    assert runtime.health()["status"] == "ok"
    assert world.call("/api/runtime/v1/projects/film").status == 200


def test_damage_the_live_check_finds_meanwhile_wins_for_everyone_who_asked(world, monkeypatch):
    """The running check had already passed the file when it was damaged. Neither its own request nor a late one may say ready."""
    runtime = world.daemon.service
    with _settings_opened(world, monkeypatch, "history") as first:
        path = _media_file(runtime)
        path.unlink()
        path.write_bytes(b"other clip")
        assert runtime.doctor()["issues"] == ["corrupt_cas"]
        assert runtime.health()["status"] == "degraded"
        asking, late = _asked_late(world, monkeypatch)
    asking.join(HANG)
    for report in (first["report"], late["report"]):
        assert "This Runtime's support state: unhealthy (healthy=False)" in report
        assert "- corrupt_cas" in report
        assert _dated(report) is None
    with pytest.raises(RealmAdmissionError, match="not admitted for mutations"):
        runtime.create_project({"slug": "refused", "name": "Refused"})


def test_a_verdict_the_live_check_is_about_to_reach_is_waited_for(world, monkeypatch):
    """The last moment: the snapshot check ends clean while a live check that has seen the damage is still running."""
    runtime, mutex = world.daemon.service, world.daemon.service.store._mutex
    catalog, started, go = RealmStore._catalog_check, threading.Event(), threading.Event()

    class Observed:
        release = mutex.release

        def acquire(self, *args, **options):
            if runtime._support_checks_finished:
                go.set()  # The clean report is ready and asks for the lock. Only now may the live check end.
            return mutex.acquire(*args, **options)

        def __enter__(self):
            return self.acquire()

        def __exit__(self, *_):
            self.release()

    def slow_live_check(self, path):
        if self is runtime.store:
            started.set()
            assert go.wait(HANG)
        return catalog(self, path)

    live = threading.Thread(target=runtime.doctor)
    try:
        with _settings_opened(world, monkeypatch, "history") as first:
            path = _media_file(runtime)
            path.unlink()
            path.write_bytes(b"other clip")
            monkeypatch.setattr(RealmStore, "_catalog_check", slow_live_check)
            live.start()
            assert started.wait(HANG)
            monkeypatch.setattr(runtime.store, "_mutex", Observed())
    finally:
        go.set()
        live.join(HANG)
        monkeypatch.setattr(runtime.store, "_mutex", mutex)
    assert "This Runtime's support state: unhealthy (healthy=False)" in first["report"]
    assert "- corrupt_cas" in first["report"]


def test_saves_ended_by_a_lost_workspace_are_reported_too(world, monkeypatch):
    """health() ends saves when it can no longer read the realm. The next report may not call that ready."""
    runtime, live = world.daemon.service, RealmStore._read_snapshot

    @contextmanager
    def unreadable(self, **_options):
        raise OSError("realm database is unavailable")
        yield

    with monkeypatch.context() as gone:
        gone.setattr(RealmStore, "_read_snapshot", unreadable)
        assert runtime.health(identity_probe=True)["status"] == "degraded"
    assert RealmStore._read_snapshot is live
    report = json.loads(world.owner("GET", "/v1/diagnostics")[1])["report"]
    assert "This Runtime's support state: unhealthy (healthy=False)" in report
    assert "- runtime_liveness_failed" in report


@pytest.mark.parametrize("damage", ["media changed", "media missing", "foreign key", "event chain"])
def test_damage_seen_before_time_runs_out_still_ends_saves(world, monkeypatch, damage):
    """The report cannot name it, but what a cut-off check had already found is not forgotten."""
    runtime = world.daemon.service
    db, digest, seen = runtime.store.conn, RealmStore._cas_digest, []

    def out_of_time(*_args, **_options):
        raise IntegrityDeadlineExceeded("realm inspection timed out")

    def reading(self, name, **options):
        if seen:
            out_of_time()
        try:
            actual = digest(self, name, **options)
        except OSError:
            seen.append(name)
            raise
        if actual != name:
            seen.append(name)
        return actual

    if damage.startswith("media"):
        # Time runs out on the file after the damaged one, or on the scan that follows the last file.
        path = _media_file(runtime)
        path.unlink()
        if damage == "media changed":
            path.write_bytes(b"other clip")
        monkeypatch.setattr(RealmStore, "_cas_digest", reading)
        monkeypatch.setattr(RealmStore, "_cas_orphans", out_of_time)
    else:
        if damage == "foreign key":
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute("UPDATE timelines SET project_id='gone' WHERE id='main'")
            db.execute("PRAGMA foreign_keys=ON")
        else:
            db.execute("UPDATE timeline_events SET event_hash=? WHERE timeline_id='main'", ("0" * 64,))
        monkeypatch.setattr(RealmStore, "_catalog_check", out_of_time)

    report = world.call(DIAGNOSTICS).json()["report"]
    assert "This Runtime's support state: not_checked (healthy=False)" in report
    with pytest.raises(RealmAdmissionError, match="not admitted for mutations"):
        runtime.create_project({"slug": "refused", "name": "Refused"})
    assert runtime.health()["status"] == "degraded"


def test_a_finding_the_live_workspace_does_not_share_ends_nothing(world, monkeypatch):
    """Runtime never deletes a media row. If one went anyway, only the live check may call it damage."""
    runtime, locked = world.daemon.service, _count(monkeypatch, "doctor")
    with _settings_opened(world, monkeypatch, "media") as settings:
        path = _media_file(runtime)
        digest = path.parent.name + path.name
        for table in ("project_objects", "objects"):
            runtime.store.conn.execute(f"DELETE FROM {table} WHERE digest=?", (digest,))
        path.unlink()
    assert len(locked) == 1, "the snapshot's finding goes to the live check"
    assert "healthy=True" in settings["report"]
    assert commit(runtime, _next(runtime, "after"), key="after")["data"]["status"] == "accepted"


def test_a_workspace_no_snapshot_can_open_is_judged_by_the_live_check(world, monkeypatch):
    runtime, locked = world.daemon.service, _count(monkeypatch, "doctor")

    @contextmanager
    def unavailable(self, **_options):
        raise OSError("realm root is unavailable")
        yield

    monkeypatch.setattr(RealmStore, "_read_snapshot", unavailable)
    assert runtime.support_report()["ok"] is True
    assert len(locked) == 1


def test_a_workspace_still_being_verified_after_startup_is_not_checked_twice(service, monkeypatch):  # noqa: F811
    root, project = service.store.root, service.test_project
    commit_provider = service.test_provider  # keep the fixture's provider alive until the owner is replaced
    service.close()
    assert commit_provider is not None
    runtime, release = _pending_owner(root, project, monkeypatch)
    try:
        checks = _count(monkeypatch, "integrity_report")
        report = runtime.support_report()
        assert report["verification"]["state"] == "pending" and report["state"] == "not_checked"
        assert checks == []
    finally:
        release.set()
        runtime.close()


def test_closing_astrid_ends_a_running_check_without_a_verdict(service, monkeypatch):  # noqa: F811
    root, reached, ended = service.store.root, threading.Event(), []
    service.ingest(service.test_project, b"clip", idempotency_key="clip")

    def reading(self, _digest, **_options):
        reached.set()
        # What a real read does between two blocks of a large file.
        for _ in range(HANG * 100):
            cancellation.check()
            threading.Event().wait(0.01)
        raise AssertionError("the check was never cancelled")

    def settings():
        try:
            ended.append(service.support_report())
        except BaseException as exc:
            ended.append(exc)

    with monkeypatch.context() as slow:
        slow.setattr(RealmStore, "_cas_digest", reading)
        asking = threading.Thread(target=settings)
        asking.start()
        assert reached.wait(HANG)
        service.close()
        asking.join(HANG)
    assert [type(value) for value in ended] == [cancellation.StartupCancelled]
    assert service._admission_failure is None
    # The snapshot was gone before the store closed: SQLite could fold its log
    # back into the database, and the next start still trusts this shutdown.
    assert not os.path.exists(f"{service.store.db_path}-wal")
    assert json.loads((root / "admission-state.json").read_text())["clean_shutdown"] is True
    assert RealmStore.inspect_realm(root, timeout_seconds=600)["checks"]["deep_verification"]["performed"] is False


def test_closing_astrid_does_not_wait_for_a_step_that_cannot_be_cancelled(service, monkeypatch):  # noqa: F811
    """One read of a very large file can outlast the wait. The store closes anyway and nothing is lost or judged."""
    root, gate, ended = service.store.root, _Gate(), []
    service.ingest(service.test_project, b"clip", idempotency_key="clip")
    digest = RealmStore._cas_digest

    def settings():
        try:
            ended.append(service.support_report())
        except BaseException as exc:
            ended.append(exc)

    with monkeypatch.context() as slow:
        slow.setattr(RealmStore, "_cas_digest", lambda self, *a, **k: (gate.hold(), digest(self, *a, **k))[1])
        asking = threading.Thread(target=settings)
        asking.start()
        assert gate.reached.wait(HANG)
        service.create_project({"slug": "beside", "name": "Saved beside the check"})
        service.close()
        assert service.store.conn is None and ended == []
        gate.released.set()
        asking.join(HANG)
    assert [type(value) for value in ended] == [cancellation.StartupCancelled]
    assert service._admission_failure is None
    reopened = RealmStore(root, admission_timeout=600)
    try:
        assert reopened.conn.execute("SELECT name FROM projects WHERE slug='beside'").fetchone()[0] == "Saved beside the check"
        assert reopened.doctor()["ok"] is True
    finally:
        reopened.close()
