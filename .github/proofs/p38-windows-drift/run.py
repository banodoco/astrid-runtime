"""Dormant source-only Plan 38 observer; default action prints the fixed plan.

Non-native: python run.py --self-check
Future, separately admitted venue: python run.py --execute ADMISSION.json
There is deliberately no workflow, network client, installer, retry or dispatch.
Admission is a review/venue receipt supplied by the manager, not a way for this
source candidate to authorize itself. No admission accompanies this candidate.
"""
from __future__ import annotations

import argparse
import ast
import ctypes
import hashlib
import importlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
import types
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

HERE = Path(__file__).resolve().parent
CONTRACT = json.loads((HERE / "contract.json").read_text())
PACKAGE = "_p38_windows_drift_observer"


def module(name):
    # Avoid occupying public names such as 'win32' or 'observe' in the test
    # interpreter. No product file or import hook is modified.
    if PACKAGE not in sys.modules:
        package = types.ModuleType(PACKAGE)
        package.__path__ = [str(HERE)]
        sys.modules[PACKAGE] = package
    elif sys.modules[PACKAGE].__path__ != [str(HERE)]:
        raise RuntimeError("observer namespace collision")
    return importlib.import_module(PACKAGE + "." + name)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def source_manifest():
    return {name: sha256(HERE / name) for name in CONTRACT["files"]}


def dump(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def pytest_options(collect=False):
    # -vv followed by -q still has positive verbosity and prints a tree instead
    # of exact node IDs. Collection is a separate fixed command in every arm.
    options = list(CONTRACT["pytest_options"])
    if collect:
        options = [x for x in options if x not in ("-vv", "-rA")]
        options += ["--collect-only", "-q"]
    return options


def under(child, parent):
    try:
        Path(child).resolve().relative_to(Path(parent).resolve())
        return True
    except ValueError:
        return False


def git(root, *args):
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError("git read failed: " + " ".join(args))
    return result.stdout.strip()


def pair_receipt(admission):
    receipt = {}
    for role in ("runtime", "agent"):
        root = Path(admission[role + "_dir"]).resolve()
        head, tree = git(root, "rev-parse", "HEAD"), git(root, "rev-parse", "HEAD^{tree}")
        dirty = git(root, "status", "--porcelain=v1", "--untracked-files=all")
        receipt[role] = {"root": str(root), "head": head, "tree": tree, "dirty": dirty}
        if head != CONTRACT[role]["commit"] or tree != CONTRACT[role]["tree"] or dirty:
            raise RuntimeError("INCOMPLETE: " + role + " checkout differs from frozen clean pair")
    hashes = {p: sha256(Path(admission["runtime_dir"]) / p) for p in CONTRACT["sources"]}
    if any(hashes[p] != expected["sha256"] for p, expected in CONTRACT["sources"].items()):
        raise RuntimeError("INCOMPLETE: frozen product/test source bytes differ")
    receipt["source_sha256"] = hashes
    return receipt


def normalized(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def environment_receipt(admission):
    expected = CONTRACT["platform"]
    if (sys.platform != "win32" or platform.machine() != expected["machine"]
            or ctypes.sizeof(ctypes.c_void_p) != 8 or platform.python_version() != expected["python"]
            or platform.win32_ver()[1] != expected["windows_version"]):
        raise RuntimeError("INCOMPLETE: interpreter/Windows version differs")
    for name in ("ImageOS", "ImageVersion"):
        if os.environ.get(name) != expected[name]:
            raise RuntimeError("INCOMPLETE: hosted image differs: " + name)
    for name, value in CONTRACT["environment"].items():
        if os.environ.get(name, "") != value:
            raise RuntimeError("INCOMPLETE: original environment differs: " + name)
    forbidden = ("PYTHONTRACEMALLOC", "PYTHONMALLOC", "PYTHONHASHSEED", "PYTHONPROFILEIMPORTTIME", "PYTHONFAULTHANDLER")
    if any(os.environ.get(name) for name in forbidden):
        raise RuntimeError("INCOMPLETE: extra interpreter instrumentation environment")
    packages, duplicates = {}, []
    for distribution in importlib.metadata.distributions():
        name = normalized(distribution.metadata["Name"])
        if name in packages:
            duplicates.append(name)
        packages[name] = distribution.version
    mismatch = {name: {"expected": version, "actual": packages.get(name)}
                for name, version in CONTRACT["resolved_packages"].items() if packages.get(name) != version}
    if mismatch or duplicates:
        raise RuntimeError("INCOMPLETE: resolved package mismatch/duplicates: " + json.dumps({"mismatch": mismatch, "duplicates": duplicates}))
    editables = {}
    for name, relative in CONTRACT["editable_installs"].items():
        distribution = importlib.metadata.distribution(name)
        data = json.loads(distribution.read_text("direct_url.json") or "{}")
        parsed = urlparse(data.get("url", ""))
        if parsed.scheme != "file" or not data.get("dir_info", {}).get("editable"):
            raise RuntimeError("INCOMPLETE: editable receipt unavailable: " + name)
        actual = Path(url2pathname(unquote(parsed.path))).resolve()
        role, _, suffix = relative.partition("/")
        expected_path = (Path(admission[role + "_dir"]) / suffix).resolve()
        if actual != expected_path:
            raise RuntimeError("INCOMPLETE: editable import root differs: " + name)
        editables[name] = str(actual)
    return {"python": sys.version, "executable": sys.executable,
            "os": platform.platform(), "packages": packages, "editables": editables,
            "extra_packages": {n: v for n, v in packages.items() if n not in CONTRACT["resolved_packages"]},
            "historical_extra_package_identity": "UNAVAILABLE",
            "original_environment": {n: os.environ.get(n, "") for n in CONTRACT["environment"]}}


def admission(path):
    data = json.loads(Path(path).read_text())
    for key in CONTRACT["admission_required"] + ["runtime_dir", "agent_dir", "output_dir", "execution_authorized"]:
        if key not in data:
            raise RuntimeError("INCOMPLETE: admission field missing: " + key)
    if data["execution_authorized"] is not True or data["partial_observation_only"] is not True or data["hosted_zero_cost_confirmation"] is not True:
        raise RuntimeError("INCOMPLETE: execution/partial-evidence/zero-cost admission absent")
    for key in ("manager_admission_url", "independent_source_review_url", "runner_entrypoint_url"):
        if not isinstance(data[key], str) or not data[key].startswith("https://github.com/"):
            raise RuntimeError("INCOMPLETE: review/venue receipt URL absent")
    if not re.fullmatch(r"[0-9a-f]{40}", data["observer_commit"]):
        raise RuntimeError("INCOMPLETE: reviewed observer SHA absent")
    if data["observer_sha256"] != source_manifest():
        raise RuntimeError("INCOMPLETE: staged observer differs from admitted manifest")
    if any(data[role + "_commit"] != CONTRACT[role]["commit"] for role in ("runtime", "agent")):
        raise RuntimeError("INCOMPLETE: admitted product pair differs")
    if data["action_revisions"] != CONTRACT["action_revisions"]:
        raise RuntimeError("INCOMPLETE: action revisions differ from fixed plan")
    required = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_OS": "Windows",
                "RUNNER_ARCH": "X64", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_RUN_ID": str(data["github_run_id"])}
    if data["github_run_attempt"] != 1 or any(os.environ.get(k) != v for k, v in required.items()):
        raise RuntimeError("INCOMPLETE: separately admitted hosted first attempt required")
    temporary = os.environ.get("RUNNER_TEMP")
    if not temporary or not under(HERE, temporary) or not under(data["output_dir"], temporary):
        raise RuntimeError("INCOMPLETE: observer and output must be staged inside RUNNER_TEMP")
    for role in ("runtime", "agent"):
        if under(HERE, data[role + "_dir"]) or under(data["output_dir"], data[role + "_dir"]):
            raise RuntimeError("INCOMPLETE: observer/output must be outside product checkouts")
    data["environment_receipt"] = environment_receipt(data)
    return data


def binaries():
    paths = [Path(sys.executable), Path(sys.base_prefix) / "python311.dll"]
    paths += [Path(os.environ["SystemRoot"]) / "System32" / n for n in ("kernel32.dll", "KernelBase.dll", "ntdll.dll", "advapi32.dll")]
    return {str(p): sha256(p) for p in paths}


def controls():
    """One fixed sequence, in its own interpreter; no Runtime/test imports."""
    win = module("win32")
    native = win.Native(CONTRACT["bounds"])
    errors = native.errors
    saved = errors.save()
    result = {"status": "INCOMPLETE", "qualification": "UNRESOLVED", "issues": [],
              "pid": os.getpid(), "sequence": [], "raw_lock_close": "UNAVAILABLE"}
    try:
        private, raw = 0x1357, 0x2468
        errors.private_set(private)
        errors.raw_set(raw)
        for label in ("warm", "noop_before", "noop_after"):
            sample = native.census(label)
            result["sequence"].append(sample)
            if errors.save() != (private, raw):
                result["issues"].append("ERROR_STATE_CHANGED:" + label)
        lock = threading.RLock()
        result["sequence"].append(native.census("rlock_live"))
        del lock  # ordinary refcount retirement, no forced GC or sleep
        result["sequence"].append(native.census("rlock_deleted"))
        if errors.save() != (private, raw):
            result["issues"].append("ERROR_STATE_CHANGED:RLock_samples")
        # An observer-owned function object; no product binding/handle involved.
        seen = {}
        fn = native.kernel.GetProcessHandleCount
        def mutate(returned, state):
            seen.update(result=returned, state=state)
            errors.private_set(0xAA)
            errors.raw_set(0xBB)
        def callback(returned, function, args):
            return win.unchanged_result(returned, errors, mutate, lambda e: result["issues"].append("CONTROL_ERRCHECK:" + e))
        fn.errcheck = callback
        try:
            count = win.U32()
            returned = fn(native.current, ctypes.byref(count))
            state_after = errors.save()
            result["result_control"] = {"returned": returned, "same_object": returned is seen.get("result"),
                    "saved_errors": seen.get("state"), "after_errors": state_after}
            if not returned or returned is not seen.get("result") or state_after != seen.get("state"):
                result["issues"].append("RESULT_OR_ERROR_STATE_CONTROL_FAILED")
        finally:
            del fn.errcheck
        seq = result["sequence"]
        for item in seq:
            result["issues"].extend(item["issues"])
            if item["count_before"]["value"] != item["count_after_cleanup"]["value"]:
                result["issues"].append("CONTROL_OBSERVER_HANDLE_DELTA:" + item["label"])
        values = lambda sample: {r["handle"]: r["type_query"].get("type") for r in sample["rows"]}
        baseline, noop, live, retired = map(values, seq[1:])
        added = live.keys() - noop.keys()
        if baseline != noop:
            result["issues"].append("NOOP_CENSUS_DIFFERENCE")
        if len(added) != 1 or any(live[h] != "Semaphore" for h in added) or any(live.get(h) != t for h, t in noop.items()):
            result["issues"].append("RLOCK_LIVE_ASSOCIATION_NOT_UNIQUE")
        if retired != noop:
            result["issues"].append("RLOCK_POST_RETIREMENT_TABLE_DIFFERS")
        count_values = [s["count_after_cleanup"]["value"] for s in seq[1:]]
        if count_values != [count_values[0], count_values[0], count_values[0] + 1, count_values[0]]:
            result["issues"].append("RLOCK_COUNT_CONTROL_DIFFERS")
        result["candidate_lock_values"] = sorted(added)
        result["qualification"] = "FIXED_PARTIAL_CONTROLS_OBSERVED" if not result["issues"] else "REJECTED"
        result["limit"] = "Association only; weakref/native RLock close result and stable generation are not obtained. No observer transparency claim."
        return result
    finally:
        errors.restore(saved)


def child(args):
    data = admission(args.admission)
    root = Path(data["runtime_dir"]).resolve()
    pair_receipt(data)
    os.chdir(root)
    sys.path[0] = str(root)
    output = Path(data["output_dir"])
    if args.child == "capability-controls":
        result = controls()
        dump(output / "controls.json", result)
        return 0 if result["qualification"] == "FIXED_PARTIAL_CONTROLS_OBSERVED" else 2
    arm = args.child[0]
    collect = args.child.endswith("-collect")
    destination = output / arm
    observer = module("observe").Observer(CONTRACT, root, arm)
    import pytest
    options = pytest_options(collect)
    if not collect:
        options += ["--junitxml=" + str(destination / "junit.xml")]
    options += CONTRACT["selectors"]
    code = None
    artifact_failed = False
    try:
        observer.start()
        code = int(pytest.main(options, plugins=[observer]))
    finally:
        try:
            observed = observer.finish(code)
            observed["command"] = options
            observed["entrypoint_difference"] = "pytest.main explicit plugin; stdlib/bootstrap imports, source checks and path restoration before tests"
            observed["path0"] = sys.path[0]
            dump(destination / ("collection-observed.json" if collect else "observed.json"), observed)
        except Exception as exc:
            # Original nonzero pytest exit must never become success. If writing
            # fails, keep that exit; successful pytest becomes incomplete (2).
            print("INCOMPLETE: observation write failed: " + type(exc).__name__, file=sys.stderr)
            artifact_failed = True
        print("P38_ORIGINAL_PYTEST_EXIT=" + str(code))
    return 2 if code == 0 and artifact_failed else code


def invoke(command, cwd, log, summary, name):
    started = time.time_ns()
    with Path(log).open("wb") as stream:
        result = subprocess.run(command, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT, check=False)
    summary["steps"].append({"name": name, "command": command, "cwd": str(cwd),
                             "exit": result.returncode, "start_ns": started, "end_ns": time.time_ns()})
    return result.returncode


def outcome_exit(steps):
    # Keep every original code in the archive; the controller also stays nonzero.
    failures = [s["exit"] for s in steps if s["exit"] != 0]
    if failures:
        return failures[0] if 0 < failures[0] < 256 else 1
    return 2  # intrinsic attribution gaps never become a green proof


def execute(path):
    data = admission(path)
    root, output = Path(data["runtime_dir"]).resolve(), Path(data["output_dir"]).resolve()
    if output.exists():
        raise RuntimeError("INCOMPLETE: output already exists; no retries/overwrite admitted")
    before = pair_receipt(data)
    output.mkdir(parents=True, exist_ok=False)
    summary = {"schema": 1, "status": "INCOMPLETE", "steps": [], "issues": [],
               "admission": data, "before": before, "observer_sha256": source_manifest(),
               "historical_attribution": "UNAVAILABLE", "actual_fixed_plan": []}
    script = str(HERE / "run.py")
    def run_child(name, log):
        return invoke([sys.executable, script, "--child", name, "--admission", str(Path(path).resolve())], root, log, summary, name)
    try:
        summary["binaries_sha256"] = binaries()
        (output / "source").mkdir()
        for name in CONTRACT["files"]:
            shutil.copyfile(HERE / name, output / "source" / name)
        summary["actual_fixed_plan"].append("capability-controls")
        if run_child("capability-controls", output / "controls.log") != 0:
            summary["issues"].append("CAPABILITY_CONTROLS_REJECTED; no product tests started")
            return outcome_exit(summary["steps"])
        summary["actual_fixed_plan"].append("primitive-home-guard")
        guard = [sys.executable, "-m", "pytest", *CONTRACT["pytest_options"],
                 "--junitxml=" + str(output / "guard.xml"), "tests/test_one_implementation.py"]
        if invoke(guard, root, output / "guard.log", summary, "primitive-home-guard") != 0:
            summary["issues"].append("UNCHANGED_GUARD_FAILED")
            return outcome_exit(summary["steps"])
        for arm in "ABC":
            destination = output / arm
            destination.mkdir()
            summary["actual_fixed_plan"].append(arm + "-collect")
            if arm == "A":
                command = [sys.executable, "-m", "pytest", *pytest_options(True), *CONTRACT["selectors"]]
                code = invoke(command, root, destination / "collection.log", summary, "A-collect")
            else:
                code = run_child(arm + "-collect", destination / "collection.log")
            ids = module("analyze").collected_from_log((destination / "collection.log").read_text(errors="replace"))
            if code or ids != CONTRACT["ordered_ids"]:
                summary["issues"].append("COLLECTION_MISMATCH:" + arm)
                break
            summary["actual_fixed_plan"].append(arm)
            if arm == "A":
                command = [sys.executable, "-m", "pytest", *CONTRACT["pytest_options"],
                    "--junitxml=" + str(destination / "junit.xml"), *CONTRACT["selectors"]]
                code = invoke(command, root, destination / "pytest.log", summary, "A")
            else:
                code = run_child(arm, destination / "pytest.log")
            # A normal test failure (1) is retained and does not change this
            # predeclared sequence. Interrupt/internal/usage failures stop it.
            if code not in (0, 1):
                summary["issues"].append("ARM_ABORTED:" + arm)
                break
    except Exception as exc:
        summary["issues"].append("HARNESS_ERROR:" + type(exc).__name__ + ":" + str(exc))
    finally:
        try:
            summary["after"] = pair_receipt(data)
            if source_manifest() != summary["observer_sha256"]:
                summary["issues"].append("OBSERVER_SOURCE_CHANGED_DURING_RUN")
        except Exception as exc:
            summary["issues"].append("FINAL_SOURCE_CHECK_FAILED:" + str(exc))
        try:
            dump(output / "summary.json", summary)
            analysis = module("analyze").compare(output, CONTRACT)
            dump(output / "analysis.json", analysis)
        except Exception as exc:
            print("INCOMPLETE: final artifact/analysis failure: " + str(exc), file=sys.stderr)
    return outcome_exit(summary["steps"])


def self_check():
    for name in CONTRACT["files"]:
        if name.endswith(".py"):
            ast.parse((HERE / name).read_text(), filename=name, feature_version=(3, 11))
    result = module("analyze").self_check(CONTRACT)
    if outcome_exit([{"exit": 1}]) != 1 or outcome_exit([{"exit": 0}]) != 2:
        raise ValueError("raw pytest failure/INCOMPLETE exit policy violated")
    result["checks"].extend(["all four Python sources parse", "pytest failure retained; success cannot clear attribution"])
    result["observer_sha256"] = source_manifest()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--self-check", action="store_true")
    choice.add_argument("--execute", metavar="ADMISSION")
    choice.add_argument("--child", choices=["capability-controls", "B-collect", "B", "C-collect", "C"])
    parser.add_argument("--admission")
    args = parser.parse_args()
    try:
        if args.self_check:
            print(json.dumps(self_check(), indent=2))
            return 0
        if args.execute:
            return execute(args.execute)
        if args.child:
            if not args.admission:
                raise RuntimeError("INCOMPLETE: child also requires separate admission")
            return child(args)
        print(json.dumps({"status": "DORMANT_SOURCE_ONLY", "fixed_plan": CONTRACT["fixed_plan"],
                          "pair": {r: CONTRACT[r] for r in ("runtime", "agent")},
                          "execution": "requires separate reviewed source and hosted venue admission",
                          "intrinsic_gaps": CONTRACT["intrinsic_gaps"]}, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "INCOMPLETE", "blocker": type(exc).__name__ + ":" + str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
