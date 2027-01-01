"""Measure the real Runtime cold start on disposable copies of a generated realm.

For every case a fresh copy of the realm from ``scripts/cold_start_realm.py``
is started with the real ``python -m runtime_protocol start`` entrypoint and
the arguments the installed launcher passes (600 s admission budget, owner
lock, bootstrap token, rotating log). Readiness is ``discovery.json`` in the
support root, as reported in banodoco/astrid-dev#5373. The harness timestamps
readiness when the daemon's endpoint line appears in its log: the CLI prints
that line after publishing ``discovery.json`` and writing its startup
receipt, so the measured interval always covers that receipt.

``ASTRID_RUNTIME_STARTUP_DIAGNOSTICS=1`` makes the daemon and doctor write one
timing receipt each; this script reads them from the daemon's rotating log and
from doctor's stderr. Every case records the wall time from spawn to
readiness, the daemon's named startup stages, and each process's CPU time and
peak RSS. Cases:

``clean``
    The realm as the generator left it: a clean shutdown, so startup trusts
    the previous deep verification and skips the deep tier.
``untrusted``
    The same realm without ``admission-state.json``: no trusted previous
    verification, so startup also rehashes CAS objects and event chains.
``clean+doctor``
    ``clean`` while a competing ``python -m runtime_protocol doctor`` (the
    command a premature ``astrid status`` runs) starts ``--doctor-delay``
    seconds after the daemon. When the daemon is ready before the delay
    elapses, the doctor starts right after readiness instead, so every run
    records one; ``started_before_ready`` tells whether it overlapped the
    start.

Usage::

    python scripts/cold_start_measure.py --realm /tmp/cold-start/realm \
        --output /tmp/cold-start/cold-start.json

POSIX only (child CPU time comes from ``os.wait4``). Copies and support roots
are deleted afterwards unless ``--keep`` is given. The seed realm is never
started or modified. The realm's shape and the measurements are printed as
Markdown tables and written to the JSON report. The script exits non-zero only
when a case could not be measured (no receipt, a daemon that exited before
readiness or did not stop orderly, a doctor that produced neither report nor
receipt), never because a start or a doctor is slow: a doctor that spends its
whole admission budget is recorded with its ``not_checked`` report.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from astrid_runtime.runtime_boundary import DEFAULT_ADMISSION_TIMEOUT_SECONDS  # noqa: E402

STARTUP_PREFIX = "runtime.startup.timing "
DOCTOR_PREFIX = "runtime.doctor.timing "
ENDPOINT_PREFIX = '{"credential_file"'
DIAGNOSTICS_ENV = "ASTRID_RUNTIME_STARTUP_DIAGNOSTICS"
POLL_SECONDS = 0.02
CASES = ("clean", "untrusted", "clean+doctor")
TOP_STAGES = 6


def _receipt(text, prefix):
    """The first JSON receipt line with ``prefix``, or None."""
    for line in text.splitlines():
        if line.startswith(prefix):
            return json.loads(line[len(prefix):])
    return None


def _log_text(log_path):
    return log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""


class _Child:
    """One Runtime process, reaped with its resource usage."""

    def __init__(self, argv, out_path, err_path):
        self.started = time.monotonic()
        self.finished = self.usage = None
        self.out_path, self.err_path = Path(out_path), Path(err_path)
        self.out = open(self.out_path, "wb")
        self.err = open(self.err_path, "wb")
        self.process = subprocess.Popen(argv, stdout=self.out, stderr=self.err,
                                       env={**os.environ, DIAGNOSTICS_ENV: "1"})
        self.pid = self.process.pid

    def exited(self):
        if self.finished is not None:
            return True
        if os.waitid is None:
            return self.process.poll() is not None
        try:
            return os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
        except ChildProcessError:
            return True

    def _reap(self, timeout):
        deadline = None if timeout is None else time.monotonic() + timeout
        status = None
        while True:
            try:
                # A non-blocking wait4 answers (0, 0, ...) while the child runs.
                reaped, status, self.usage = os.wait4(self.pid, os.WNOHANG if deadline is not None else 0)
                if reaped or deadline is None:
                    break
            except ChildProcessError:
                break
            if time.monotonic() > deadline:
                raise TimeoutError(f"process {self.pid} did not exit")
            time.sleep(POLL_SECONDS)
        if status is not None:
            self.process.returncode = os.waitstatus_to_exitcode(status)
        self.finished = time.monotonic()
        self.out.close()
        self.err.close()
        return self.process.returncode

    def wait(self, timeout=None):
        return self._reap(timeout)

    def stop(self, timeout=60):
        """SIGTERM (the Runtime's orderly stop), then SIGKILL after ``timeout``."""
        if not self.exited():
            try:
                self.process.send_signal(signal.SIGTERM)
            except ProcessLookupError:
                pass
        try:
            return self._reap(timeout)
        except TimeoutError:
            self.process.kill()
            return self._reap(None)

    def out_text(self):
        return self.out_path.read_text(encoding="utf-8", errors="replace")

    def err_text(self):
        return self.err_path.read_text(encoding="utf-8", errors="replace")


def _usage(usage):
    if usage is None:
        return {}
    # ru_maxrss is KiB on Linux and bytes on macOS.
    rss = usage.ru_maxrss if sys.platform == "darwin" else usage.ru_maxrss * 1024
    return {"cpu_seconds": round(usage.ru_utime + usage.ru_stime, 3),
            "user_seconds": round(usage.ru_utime, 3), "system_seconds": round(usage.ru_stime, 3),
            "max_rss_bytes": rss}


def _identity(path):
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    return [metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns]


def _copy_realm(seed, destination, *, trusted):
    shutil.copytree(seed, destination, symlinks=True)
    state_path = destination / "admission-state.json"
    if not trusted:
        state_path.unlink()
    else:
        # A clean shutdown's marker names its SQLite files by identity and the
        # copy has new inodes. Rebind exactly the identities Runtime writes on
        # an orderly close, so startup trusts the previous verification.
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["sqlite_components"] = {name: _identity(destination / name) for name in state["sqlite_components"]}
        state_path.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
    return destination


def _start_argv(realm, support_root, shape, admission_timeout):
    return [sys.executable, "-X", "utf8", "-m", "runtime_protocol", "start",
            "--authoring-profile", "neutral", "--root", str(realm),
            "--support-root", str(support_root), "--display-name", "Cold-start realm",
            "--realm-id", shape["realm_id"], "--owner-lock", str(support_root / "instance.lock"),
            "--bootstrap-token-file", str(support_root / "bootstrap-token"),
            "--admission-timeout", str(admission_timeout), "--log-file", str(support_root / "runtime.log")]


def _doctor_argv(realm, admission_timeout):
    return [sys.executable, "-X", "utf8", "-m", "runtime_protocol", "doctor",
            "--root", str(realm), "--json", "--admission-timeout", str(admission_timeout)]


def _deep_verified_at(realm):
    try:
        return json.loads((realm / "admission-state.json").read_text(encoding="utf-8"))["deep_verified_at"]
    except (OSError, ValueError, KeyError):
        return None


def _failure(*texts):
    for text in texts:
        if text.strip():
            return text[-2000:]
    return "no daemon output"


def _await_endpoint(log_path, daemon):
    """(ready, error): when the daemon's endpoint line appears in the log, or why it never did."""
    deadline = time.monotonic() + 10
    while True:
        if any(line.startswith(ENDPOINT_PREFIX) for line in _log_text(log_path).splitlines()):
            return time.monotonic(), None
        if daemon.exited() or time.monotonic() > deadline:
            return None, f"daemon published discovery.json but no endpoint line:\n{_failure(daemon.err_text(), _log_text(log_path))}"
        time.sleep(POLL_SECONDS)


def _doctor_result(child, ready):
    try:
        report = json.loads(child.out_text())
    except ValueError:
        report = None
    deep = report.get("checks", {}).get("deep_verification") if report else None
    return {
        "spawn_to_exit_ms": round((child.finished - child.started) * 1000),
        "exit_code": child.process.returncode,
        "started_before_ready": None if ready is None else child.started < ready,
        "report_status": report.get("status") if report else None,
        "report_ok": report.get("ok") if report else None,
        "deep_verification_performed": deep.get("performed") if deep else None,
        "receipt": _receipt(child.err_text(), DOCTOR_PREFIX),
        **_usage(child.usage),
    }


def _measure_case(seed, shape, name, *, trusted, doctor, doctor_delay, admission_timeout, workdir):
    realm = _copy_realm(seed, workdir / "realm", trusted=trusted)
    support_root = workdir / "support"
    support_root.mkdir()
    token = support_root / "bootstrap-token"
    with open(token, "x", encoding="utf-8") as handle:
        handle.write(os.urandom(32).hex())
    os.chmod(token, 0o600)
    log_path = support_root / "runtime.log"
    previous_deep_verified_at = _deep_verified_at(realm)
    doctor_argv = _doctor_argv(realm, admission_timeout)
    daemon = _Child(_start_argv(realm, support_root, shape, admission_timeout),
                    workdir / "daemon.out", workdir / "daemon.err")
    competing = None
    ready = error = None
    try:
        while not (support_root / "discovery.json").exists():
            if daemon.exited():
                error = f"daemon exited before readiness:\n{_failure(daemon.err_text(), _log_text(log_path))}"
                break
            if time.monotonic() - daemon.started > admission_timeout * 2 + 60:
                error = "daemon did not publish discovery.json"
                break
            if doctor and competing is None and time.monotonic() - daemon.started >= doctor_delay:
                competing = _Child(doctor_argv, workdir / "doctor.out", workdir / "doctor.err")
            time.sleep(POLL_SECONDS)
        if error is None:
            ready, error = _await_endpoint(log_path, daemon)
            time.sleep(0.1)
        if doctor and competing is None:
            competing = _Child(doctor_argv, workdir / "doctor.out", workdir / "doctor.err")
        daemon.stop()
        if competing is not None:
            competing.wait(admission_timeout * 2 + 60)
    finally:
        if daemon.finished is None:
            daemon.stop(5)
        if competing is not None and competing.finished is None:
            competing.stop(5)
    receipt = _receipt(_log_text(log_path), STARTUP_PREFIX)
    # Interpreter start, imports and the harness's own poll latency before and after the receipt.
    overhead = None if receipt is None or ready is None else round((ready - daemon.started) * 1000) - receipt["wall_ms"]
    return {
        "name": name,
        "trusted_previous": trusted,
        "competing_doctor": bool(doctor),
        "error": error,
        "spawn_to_discovery_ms": None if ready is None else round((ready - daemon.started) * 1000),
        "daemon_exit_code": daemon.process.returncode,
        "deep_verification_ran": _deep_verified_at(realm) != previous_deep_verified_at,
        "startup": receipt,
        "process_overhead_ms": overhead,
        **_usage(daemon.usage),
        "doctor": None if competing is None else _doctor_result(competing, ready),
    }


def _find(cases, name):
    return next((case for case in cases if case["name"] == name), None)


def _measured(case):
    return case["error"] is None and case["startup"] is not None and "cpu_seconds" in case


def _complete(case):
    doctor = case["doctor"]
    # A doctor that exhausted its budget still measured: it reports
    # ``not_checked``, writes its receipt and exits non-zero.
    return (case["error"] is None and case["startup"] is not None and case["daemon_exit_code"] == 0
            and (doctor is None or (doctor["receipt"] is not None and doctor["report_status"] is not None)))


def _contention(cases):
    alone, with_doctor = _find(cases, "clean"), _find(cases, "clean+doctor")
    if not _measured(alone) or not _measured(with_doctor) or with_doctor["doctor"] is None:
        return None
    doctor = with_doctor["doctor"]
    together = with_doctor["cpu_seconds"] + doctor["cpu_seconds"]
    return {
        "start_alone_ms": alone["spawn_to_discovery_ms"],
        "start_with_doctor_ms": with_doctor["spawn_to_discovery_ms"],
        "start_wall_delta_ms": with_doctor["spawn_to_discovery_ms"] - alone["spawn_to_discovery_ms"],
        "doctor_started_before_ready": doctor["started_before_ready"],
        "doctor_wall_ms": doctor["spawn_to_exit_ms"],
        "doctor_cpu_seconds": doctor.get("cpu_seconds"),
        "cpu_together_seconds": round(together, 3),
        "cpu_ratio": round(together / alone["cpu_seconds"], 2),
    }


def _seconds(milliseconds):
    return "-" if milliseconds is None else f"{milliseconds / 1000:.2f} s"


def _first_line(text):
    """First line of a failure message, or a placeholder when there is none."""
    return (text.splitlines() or ["no detail"])[0]


def _seconds_split(process):
    """CPU seconds with the user/system split of a reaped child."""
    if "cpu_seconds" not in process:
        return "-"
    return (f"{process['cpu_seconds']} s (user {process['user_seconds']} s, "
            f"system {process['system_seconds']} s)")


def _top_stages(receipt):
    if receipt is None:
        return "no startup receipt"
    stages = sorted(receipt["exclusive_timings_ms"].items(), key=lambda item: -item[1])[:TOP_STAGES]
    total = max(1, receipt["wall_ms"])
    return ", ".join(f"{name} {ms / 1000:.2f} s ({ms * 100 // total}%)" for name, ms in stages if ms > 0)


def summary(report):
    shape = report["realm_shape"]
    tables = shape["tables"]
    commits = shape["commits_per_timeline"]
    kinds = ", ".join(f"{kind} {count}" for kind, count in sorted(shape["receipts_by_kind"].items()))
    lines = ["| Realm | Value |", "| --- | ---: |",
             f"| Projects / timelines / objects | {tables['projects']} / {tables['timelines']} / {tables['objects']} |",
             f"| `command_idempotency` rows | {tables['command_idempotency']} ({kinds}) |",
             f"| Commits per timeline | {commits[0]} to {commits[-1]} |",
             f"| `realm.sqlite3` | {shape['database_megabytes']} MB |",
             f"| CAS | {shape['cas_bytes'] / 1_000_000:.1f} MB |",
             "",
             "| Case | Spawn to readiness | Runtime startup | Startup stages (exclusive) | Daemon CPU | Peak RSS |",
             "| --- | ---: | ---: | --- | ---: | ---: |"]
    for case in report["cases"]:
        receipt = case["startup"]
        # A case that raised inside main() carries only name/error/startup/doctor:
        # read the timing with .get() and never index an empty error string.
        stages = (_top_stages(receipt) if case["error"] is None
                  else f"failed: {_first_line(case['error'])}")
        lines.append(
            f"| {case['name']} | {_seconds(case.get('spawn_to_discovery_ms'))} | "
            f"{_seconds(receipt['wall_ms']) if receipt else '-'} | {stages} | "
            f"{_seconds_split(case)} | {case.get('max_rss_bytes', 0) / 2**20:.0f} MiB |")
    contention = report["contention"]
    if contention:
        doctor = _find(report["cases"], "clean+doctor")["doctor"]
        deferred = "deferred_history" in _find(report["cases"], "clean+doctor")["startup"]["timings_ms"]
        lines += ["", "| Competing doctor | Value |", "| --- | ---: |",
                  f"| Doctor started before readiness | {'yes' if contention['doctor_started_before_ready'] else 'no'} |",
                  f"| Doctor report | {doctor['report_status']} (exit code {doctor['exit_code']}) |",
                  f"| Doctor wall time (spawn to exit) | {_seconds(contention['doctor_wall_ms'])} |",
                  f"| Doctor CPU | {_seconds_split(doctor)} |",
                  f"| Start wall time alone | {_seconds(contention['start_alone_ms'])} |",
                  f"| Start wall time with doctor | {_seconds(contention['start_with_doctor_ms'])} |",
                  f"| Runtime deferred history verification | {'yes' if deferred else 'no'} |",
                  f"| Start wall inflation | {_seconds(contention['start_wall_delta_ms'])} |",
                  f"| CPU together (daemon + doctor) | {contention['cpu_together_seconds']} s |",
                  f"| CPU ratio against the alone start | {contention['cpu_ratio']:.2f}x |"]
    return "\n".join(lines)


def _git_rev():
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], check=False, capture_output=True, text=True,
                               cwd=ROOT).stdout.strip() or None
    except OSError:
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--realm", required=True, type=Path, help="seed realm written by cold_start_realm.py")
    parser.add_argument("--workdir", type=Path, help="parent for the disposable copies (default: a temp dir)")
    parser.add_argument("--output", type=Path, help="JSON report path (default: <workdir>/cold-start.json)")
    parser.add_argument("--cases", nargs="+", choices=CASES, default=list(CASES))
    parser.add_argument("--doctor-delay", type=float, default=0.0,
                        help="seconds after the daemon spawn before a competing doctor starts (default: with it)")
    parser.add_argument("--admission-timeout", type=float, default=DEFAULT_ADMISSION_TIMEOUT_SECONDS,
                        help="startup and doctor budget in seconds (default: the installed launcher's)")
    parser.add_argument("--keep", action="store_true", help="keep the disposable copies")
    args = parser.parse_args(argv)
    if not hasattr(os, "wait4"):
        parser.error("child CPU time needs os.wait4; run this harness on Linux or macOS")
    seed = args.realm.expanduser().resolve()
    shape_path = seed.with_name(seed.name + ".shape.json")
    if not shape_path.is_file():
        parser.error(f"--realm has no shape report beside it: {shape_path}")
    shape = json.loads(shape_path.read_text(encoding="utf-8"))
    workdir = args.workdir.expanduser().resolve() if args.workdir else Path(tempfile.mkdtemp(prefix="astrid-cold-start-"))
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        cases = []
        for name in args.cases:
            case_dir = workdir / name.replace("+", "_")
            case_dir.mkdir()
            print(f"measuring {name} ...", flush=True)
            try:
                case = _measure_case(
                    seed, shape, name, trusted=name != "untrusted", doctor=name.endswith("+doctor"),
                    doctor_delay=args.doctor_delay, admission_timeout=args.admission_timeout, workdir=case_dir)
            except Exception as exc:
                # One broken case must not cost the others their report.
                case = {"name": name, "error": f"{type(exc).__name__}: {exc}", "startup": None, "doctor": None}
            cases.append(case)
            if not args.keep:
                shutil.rmtree(case_dir, ignore_errors=True)
        report = {
            "schema": "astrid-runtime-cold-start/1",
            "runtime_checkout": _git_rev(),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "admission_timeout_seconds": args.admission_timeout,
            "doctor_delay_seconds": args.doctor_delay,
            "realm_shape": shape,
            "cases": cases,
            "contention": _contention(cases),
        }
        output = args.output or workdir / "cold-start.json"
        output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"output": str(output),
                          "spawn_to_discovery_ms": {case["name"]: case.get("spawn_to_discovery_ms") for case in cases}}))
        print(summary(report))
        failed = [case["name"] for case in cases if not _complete(case)]
        return 1 if failed else 0
    finally:
        if not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
