"""Startup and doctor timing receipts are opt-in, bounded and partition wall time."""
import io
import json
import os
import subprocess
import sys
import time

import pytest

from runtime_protocol import startup_timing
from runtime_protocol.store import RealmStore
from runtime_protocol.service import RuntimeService
from tests.lanes import requires_posix_stop_signals


def _emit(timing):
    stream, stderr = io.StringIO(), sys.stderr
    sys.stderr = stream
    try:
        timing.emit()
    finally:
        sys.stderr = stderr
    prefix, _, line = stream.getvalue().partition(" ")
    return prefix, json.loads(line)


class _Clock:
    """A monotonic clock the test advances by hand."""

    def __init__(self):
        self.now = 0

    def monotonic_ns(self):
        return self.now

    def advance(self, milliseconds):
        self.now += milliseconds * 1_000_000


def test_nested_stages_partition_the_wall_time_once(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(startup_timing, "time", clock)
    timing = startup_timing.StageTiming("startup")
    timing.begin("outer")
    clock.advance(10)
    timing.begin("inner")
    clock.advance(10)
    timing.end("inner")
    clock.advance(10)
    timing.end("outer")
    clock.advance(10)
    timing.begin("after")
    timing.count("rows", 12)
    timing.count("bad name", 1)
    timing.count("negative", -1)
    timing.outcome = "ready"
    clock.advance(5)
    prefix, payload = _emit(timing)

    assert prefix == "runtime.startup.timing"
    assert payload["event"] == "startup_timing" and payload["outcome"] == "ready"
    assert payload["wall_ms"] == 45
    assert payload["counts"] == {"rows": 12}
    # Inclusive durations contain nested stages; the exclusive partition does not.
    assert payload["timings_ms"] == {"outer": 30, "inner": 10, "after": 5}
    assert payload["exclusive_timings_ms"] == {"outer": 20, "inner": 10, "unattributed": 10, "after": 5}
    assert payload["stage_spans_ms"]["inner"] == {"start_ms": 10, "end_ms": 20, "duration_ms": 10}
    assert payload["stage_spans_ms"]["after"]["end_ms"] == 45


def test_closing_a_stage_closes_the_stages_opened_inside_it():
    timing = startup_timing.StageTiming("startup")
    timing.begin("outer")
    timing.begin("inner")
    timing.end("outer")
    assert "inner" in timing._spans and not timing._open
    # Ending an unknown or closed stage is a no-op, never an error.
    timing.end("inner")
    timing.end("missing")
    timing.begin("Not a stage name")
    assert set(timing._spans) == {"outer", "inner"}


def test_receipts_are_written_only_when_enabled(monkeypatch):
    monkeypatch.delenv(startup_timing._ENV, raising=False)
    stream, stderr = io.StringIO(), sys.stderr
    sys.stderr = stream
    try:
        assert startup_timing.current_timing() is startup_timing._DISABLED
        with startup_timing.capture("startup") as timing:
            assert timing is startup_timing._DISABLED
            timing.begin("ignored")
        assert stream.getvalue() == ""

        monkeypatch.setenv(startup_timing._ENV, "1")
        with startup_timing.capture("startup") as timing:
            assert startup_timing.current_timing() is timing
            with timing.stage("provider_load"):
                pass
            timing.outcome = "ready"
        with pytest.raises(ValueError, match="boom"):
            with startup_timing.capture("doctor") as failing:
                failing.begin("realm_inspection")
                raise ValueError("boom")
        assert startup_timing.current_timing() is startup_timing._DISABLED
    finally:
        sys.stderr = stderr
    lines = stream.getvalue().splitlines()
    assert [line.split(" ", 1)[0] for line in lines] == ["runtime.startup.timing", "runtime.doctor.timing"]
    ready, failed = (json.loads(line.split(" ", 1)[1]) for line in lines)
    assert ready["outcome"] == "ready" and set(ready["timings_ms"]) == {"provider_load"}
    assert set(ready["exclusive_timings_ms"]) == {"provider_load", "unattributed"}
    assert failed["outcome"] == "failed" and set(failed["exclusive_timings_ms"]) == {"realm_inspection", "unattributed"}
    assert failed["wall_ms"] == sum(failed["exclusive_timings_ms"].values())
    assert all(len(line.encode()) <= startup_timing._MAX_LINE_BYTES for line in lines)


def _receipt(text, prefix):
    return next(json.loads(line[len(prefix):]) for line in text.splitlines() if line.startswith(prefix))


@requires_posix_stop_signals
def test_doctor_and_daemon_receipts_name_their_stages(tmp_path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    service = RuntimeService(root)
    try:
        project = service.create_project({"slug": "timing", "name": "Timing"})["id"]
        service.create_timeline(project, "main", idempotency_key="create-main")
    finally:
        service.close()
    env = {**os.environ, startup_timing._ENV: "1"}
    doctor = subprocess.run([sys.executable, "-m", "runtime_protocol", "doctor", "--root", str(root), "--json"],
                            capture_output=True, text=True, env=env, check=False, timeout=120)
    assert doctor.returncode == 0, doctor.stderr
    receipt = _receipt(doctor.stderr, "runtime.doctor.timing ")
    inspection = {"realm_inspection", "snapshot_copy", "integrity_report", "sqlite_quick_check",
                  "foreign_key_check", "schema", "timeline_history"}
    assert receipt["event"] == "doctor_timing" and receipt["outcome"] == "ok"
    assert inspection <= set(receipt["timings_ms"])
    assert sum(receipt["exclusive_timings_ms"].values()) == receipt["wall_ms"]
    assert "runtime.startup.timing" not in doctor.stderr

    support = tmp_path / "support"
    support.mkdir()
    daemon = subprocess.Popen(
        [sys.executable, "-m", "runtime_protocol", "start", "--root", str(root),
         "--support-root", str(support), "--admission-timeout", "60"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 60
        while not (support / "discovery.json").exists():
            assert daemon.poll() is None, daemon.stderr.read()
            assert time.monotonic() < deadline, "daemon did not publish discovery.json"
            time.sleep(0.02)
        time.sleep(0.2)  # the CLI installs its stop handlers just after readiness
        daemon.terminate()
        out, err = daemon.communicate(timeout=30)
    finally:
        if daemon.poll() is None:
            daemon.kill()
            daemon.communicate()
    assert daemon.returncode == 0, err
    assert json.loads(out.splitlines()[0])["endpoint"]
    receipt = _receipt(err, "runtime.startup.timing ")
    assert receipt["event"] == "startup_timing" and receipt["outcome"] == "ready"
    assert inspection | {"startup_identity", "process_control", "provider_load", "service_open", "realm_admission",
                         "open_connection", "history_guards", "revision_page_index", "admission_state",
                         "realm_session", "startup_recovery",
                         "credentials", "http_bind", "catalog_register", "discovery_publish", "http_serve",
                         } <= set(receipt["timings_ms"])
    assert sum(receipt["exclusive_timings_ms"].values()) == receipt["wall_ms"]
    assert "runtime.doctor.timing" not in err
