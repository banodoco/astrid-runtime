"""The cold-start harness writes the shape it documents and measures the real start."""
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _run(script, *args):
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(
        path for path in (str(ROOT), os.environ.get("PYTHONPATH")) if path)}
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / script), *map(str, args)],
                            capture_output=True, text=True, env=env, check=False, timeout=600)
    assert result.returncode == 0, result.stdout + result.stderr
    return result


@pytest.mark.skipif(not hasattr(os, "wait4"), reason="child CPU time needs os.wait4")
def test_harness_generates_the_documented_shape_and_measures_the_real_cold_start(tmp_path):
    seed = tmp_path / "seed" / "realm"
    generated = _run("cold_start_realm.py", "--root", seed, "--projects", 2, "--timelines", 3,
                     "--objects", 4, "--receipts", 30)
    shape = json.loads((tmp_path / "seed" / "realm.shape.json").read_text(encoding="utf-8"))
    assert json.loads(generated.stdout.strip().splitlines()[-1])["database_megabytes"] == shape["database_megabytes"]
    assert shape["tables"]["projects"] == 2 and shape["tables"]["timelines"] == 3
    assert shape["tables"]["objects"] == 4 and shape["tables"]["command_idempotency"] == 30
    assert shape["receipts_by_kind"] == {
        "project.create": 2, "timeline.create": 3, "parent_composition.publish": 3,
        "object.ingest": 4, "timeline.commit": 18}
    assert shape["commits_per_timeline"] == [6, 6, 6]
    assert shape["tables"]["timeline_commit_history"] == 21 and shape["clean_shutdown"] is True
    assert shape["database_bytes"] > 0 and shape["cas_bytes"] == 4 * shape["object_bytes"]

    output = tmp_path / "cold-start.json"
    _run("cold_start_measure.py", "--realm", seed, "--output", output, "--workdir", tmp_path / "work",
         "--admission-timeout", "60")
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["realm_shape"] == shape
    assert [case["name"] for case in report["cases"]] == ["clean", "untrusted", "clean+doctor"]
    for case in report["cases"]:
        receipt = case["startup"]
        assert receipt["event"] == "startup_timing" and receipt["outcome"] == "ready"
        assert case["daemon_exit_code"] == 0
        assert sum(receipt["exclusive_timings_ms"].values()) == receipt["wall_ms"]
        assert {"timeline_history", "snapshot_copy", "discovery_publish", "credentials"} <= set(receipt["timings_ms"])
        assert case["spawn_to_discovery_ms"] >= receipt["wall_ms"] > 0
        assert case["process_overhead_ms"] >= 0 and case["cpu_seconds"] > 0 and case["max_rss_bytes"] > 0
    by_name = {case["name"]: case for case in report["cases"]}
    assert by_name["clean"]["trusted_previous"] is True and by_name["clean"]["deep_verification_ran"] is False
    assert by_name["untrusted"]["trusted_previous"] is False and by_name["untrusted"]["deep_verification_ran"] is True
    assert by_name["clean"]["doctor"] is None and by_name["clean+doctor"]["competing_doctor"] is True
    doctor = by_name["clean+doctor"]["doctor"]
    assert doctor["exit_code"] == 0 and doctor["report_ok"] is True and doctor["report_status"] == "ok"
    assert doctor["receipt"]["event"] == "doctor_timing" and doctor["receipt"]["outcome"] == "ok"
    assert doctor["cpu_seconds"] > 0 and doctor["spawn_to_exit_ms"] >= doctor["receipt"]["wall_ms"]
    contention = report["contention"]
    assert contention["cpu_together_seconds"] == round(
        by_name["clean+doctor"]["cpu_seconds"] + doctor["cpu_seconds"], 3)
    assert contention["start_wall_delta_ms"] == (
        by_name["clean+doctor"]["spawn_to_discovery_ms"] - by_name["clean"]["spawn_to_discovery_ms"])
    assert contention["cpu_ratio"] > 1
    # Disposable copies are removed; the seed is untouched.
    assert not (tmp_path / "work" / "clean").exists() and not (tmp_path / "work" / "clean_doctor").exists()
    assert json.loads((tmp_path / "seed" / "realm.shape.json").read_text(encoding="utf-8")) == shape
    assert not list(tmp_path.glob("seed/realm.realm.sqlite3-*"))


def _case(name, *, doctor=None, **overrides):
    process = {"cpu_seconds": 5.0, "user_seconds": 1.0, "system_seconds": 4.0, "max_rss_bytes": 2**20}
    return {"name": name, "error": None, "daemon_exit_code": 0, "spawn_to_discovery_ms": 5000,
            "startup": {"wall_ms": 4900, "timings_ms": {"timeline_history": 4000},
                        "exclusive_timings_ms": {"timeline_history": 4000, "credentials": 900}},
            "doctor": doctor, **process, **overrides}


def _exhausted_doctor(**overrides):
    # A doctor that spent its whole admission budget: it reports, writes its
    # receipt and exits non-zero.
    return {"exit_code": 1, "report_status": "not_checked", "report_ok": False, "started_before_ready": True,
            "receipt": {"outcome": "not_checked", "wall_ms": 600000}, "spawn_to_exit_ms": 601000,
            "cpu_seconds": 6.0, "user_seconds": 2.0, "system_seconds": 4.0, **overrides}


def test_a_doctor_that_spent_its_budget_is_a_measurement_not_a_harness_failure():
    spec = importlib.util.spec_from_file_location("cold_start_measure", ROOT / "scripts" / "cold_start_measure.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module._complete(_case("clean+doctor", doctor=_exhausted_doctor()))
    assert module._complete(_case("clean+doctor", doctor=_exhausted_doctor(exit_code=0, report_status="ok")))
    # Without a report or without its receipt the doctor was not measured.
    assert not module._complete(_case("clean+doctor", doctor=_exhausted_doctor(receipt=None)))
    assert not module._complete(_case("clean+doctor", doctor=_exhausted_doctor(report_status=None)))
    assert not module._complete(_case("clean", daemon_exit_code=1))

    shape = {"tables": {"projects": 2, "timelines": 3, "objects": 4, "command_idempotency": 30},
             "receipts_by_kind": {"timeline.commit": 18}, "commits_per_timeline": [6, 6],
             "database_megabytes": 0.1, "cas_bytes": 4 * 65536}
    cases = [_case("clean"), _case("clean+doctor", doctor=_exhausted_doctor())]
    lines = module.summary({"realm_shape": shape, "cases": cases,
                            "contention": module._contention(cases)}).splitlines()
    assert "| Doctor report | not_checked (exit code 1) |" in lines
    assert "| Doctor CPU | 6.0 s (user 2.0 s, system 4.0 s) |" in lines
    assert "| Runtime deferred history verification | no |" in lines
    assert "| CPU ratio against the alone start | 2.20x |" in lines
    cases[1]["startup"]["timings_ms"]["deferred_history"] = 0
    assert ("| Runtime deferred history verification | yes |" in
            module.summary({"realm_shape": shape, "cases": cases,
                            "contention": module._contention(cases)}).splitlines())
