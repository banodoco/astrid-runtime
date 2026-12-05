"""Offline, fail-closed reconciliation. This file never loads Windows APIs.

No aggregate count, balanced native subset, unchanged test result, weakref
retirement or candidate semaphore correlation closes the historical finding.
Exit 2 means INCOMPLETE even when all available records are well formed.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET


def canonical_ids(ids):
    return hashlib.sha256(("\n".join(ids) + "\n").encode()).hexdigest()


def validate_contract(contract):
    ids = contract["ordered_ids"]
    if len(ids) != 244 or len(set(ids)) != 244:
        raise ValueError("contract must contain 244 distinct IDs")
    if ids[230] != contract["target"] or canonical_ids(ids) != contract["ids_sha256"]:
        raise ValueError("contract order/target/digest mismatch")
    if contract["fixed_plan"] != ["capability-controls", "primitive-home-guard", "A-collect", "A", "B-collect", "B", "C-collect", "C"]:
        raise ValueError("fixed plan changed")
    if contract["native_policy"]["capture_flags"] != 4 or contract["native_policy"]["fallback_apis"]:
        raise ValueError("unsupported probe policy")
    return {"ids": len(ids), "target_ordinal": 231, "ids_sha256": canonical_ids(ids)}


def collected_from_log(text):
    # --collect-only -q emits one exact node ID per line. Never infer IDs from
    # a count or fold repeated IDs; mismatch/duplication is evidence loss.
    return [line.strip() for line in text.splitlines() if line.startswith("tests/") and "::" in line and not re.search(r"\s(?:PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)(?:\s|$)", line)]


def executed_from_log(text):
    return [match.group(1) for line in text.splitlines()
            if (match := re.match(r"^(tests/.*?::.*?)\s+(?:PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)(?:\s|$)", line))]


def junit_results(path, expected):
    by_key = {}
    for node in expected:
        filename, test = node.split("::", 1)
        classname = filename[:-3].replace("/", ".")
        key = (classname, test)
        if key in by_key:
            raise ValueError("ambiguous expected JUnit identity")
        by_key[key] = node
    rows, issues = {}, []
    try:
        tree = ET.parse(path)
        for case in tree.iter("testcase"):
            node = by_key.get((case.get("classname"), case.get("name")))
            if node is None:
                issues.append("UNMAPPED_JUNIT_ID")
                continue
            if node in rows:
                issues.append("DUPLICATE_JUNIT_ID:" + node)
                continue
            tags = {child.tag for child in case}
            outcome = "ERROR" if "error" in tags else "FAILED" if "failure" in tags else "SKIPPED" if "skipped" in tags else "PASSED"
            rows[node] = {"outcome": outcome,
                          "phase_detail": "not recorded by original A entrypoint"}
    except (OSError, ET.ParseError) as exc:
        issues.append("JUNIT_UNREADABLE:" + type(exc).__name__)
    for node in expected:
        if node not in rows:
            rows[node] = {"outcome": "UNOBSERVED", "phase_detail": "absent from JUnit; execution not inferred"}
            issues.append("MISSING_JUNIT_ID:" + node)
    return rows, issues


def phase_results(reports, expected):
    phases = {node: {} for node in expected}
    issues = []
    for row in reports:
        node, phase = row.get("node"), row.get("phase")
        if node not in phases or phase not in ("setup", "call", "teardown"):
            issues.append("UNKNOWN_PHASE_ID")
            continue
        if phase in phases[node]:
            issues.append("DUPLICATE_PHASE_ID:" + node)
            continue
        phases[node][phase] = row.get("outcome", "UNKNOWN")
        if row.get("wasxfail"):
            issues.append("XFAIL_PHASE_REQUIRES_DIFFERENTIAL:" + node)
    for node in expected:
        for phase in ("setup", "call", "teardown"):
            absent = "UNEXECUTED" if phase == "call" and phases[node].get("setup") in ("failed", "skipped") else "UNOBSERVED"
            phases[node].setdefault(phase, absent)
    return phases, issues


def ledger(events):
    generations, unmatched, failed = {}, [], []
    for row in events:
        kind, generation = row.get("kind"), row.get("generation")
        if kind == "native_acquire":
            if not row.get("success"):
                failed.append(row)
                continue
            if generation is None or generation in generations:
                unmatched.append({"reason": "ACQUISITION_GENERATION_MISSING_OR_REPEATED", "event": row})
                continue
            generations[generation] = {"acquire": row, "closes": [], "disposition": "NO_CHECKED_CLOSE_OBSERVED"}
        elif kind == "native_close":
            record = generations.get(generation)
            if record is None or record["acquire"].get("handle") != row.get("handle"):
                unmatched.append({"reason": "CLOSE_WITHOUT_OBSERVED_GENERATION", "event": row})
                continue
            record["closes"].append(row)
            if len(record["closes"]) != 1:
                record["disposition"] = "MULTIPLE_CLOSE_ATTEMPTS"
            elif row.get("success"):
                record["disposition"] = "ONE_CHECKED_CLOSE_OBSERVED"
            else:
                record["disposition"] = "CLOSE_FAILED_OR_UNCERTAIN"
    return {"generations": list(generations.values()), "unmatched": unmatched,
            "failed_acquisitions": failed,
            "still_open_or_uncertain": [row for row in generations.values() if row["disposition"] != "ONE_CHECKED_CLOSE_OBSERVED"],
            "limit": "bounded observed bindings; one close does not exclude unobserved close/reuse"}


def inventory_delta(start, end):
    before = {row["handle"]: row for row in start.get("rows", [])}
    after = {row["handle"]: row for row in end.get("rows", [])}
    return {
        "removed_values": [before[h] for h in sorted(before.keys() - after.keys())],
        "added_values": [after[h] for h in sorted(after.keys() - before.keys())],
        "same_slot_different_type": [{"before": before[h], "after": after[h]} for h in sorted(before.keys() & after.keys())
                if before[h].get("type_query", {}).get("type") != after[h].get("type_query", {}).get("type")],
        "same_slot_same_type_identity_unproven": [h for h in sorted(before.keys() & after.keys())
                if before[h].get("type_query", {}).get("type") == after[h].get("type_query", {}).get("type")],
        "net_table_values": len(after) - len(before),
        "identity_policy": "No persistent generation inferred from value/type equality",
    }


def lock_candidates(observed):
    windows = {}
    for census in observed.get("censuses", []):
        match = re.fullmatch(r"owner_(\d+)_construction_(call|return)", census.get("label", ""))
        if match:
            windows.setdefault(int(match[1]), {})[match[2]] = census
    rows = []
    for owner, pair in windows.items():
        row = {"owner": owner, "status": "UNRESOLVED", "native_close_result": "UNAVAILABLE",
               "generation": "UNPROVEN", "lock": None}
        states = [e for e in observed.get("events", []) if e.get("kind") == "owner_state" and e.get("owner") == owner and e.get("lock") is not None]
        if states:
            row["lock"] = states[0]["lock"]
        if "call" in pair and "return" in pair:
            delta = inventory_delta(pair["call"], pair["return"])
            row["construction_delta"] = delta
            row["census_indices"] = [pair[p]["index"] for p in ("call", "return")]
            added = delta["added_values"]
            if (not pair["call"].get("issues") and not pair["return"].get("issues")
                    and len(added) == 1 and added[0].get("type_query", {}).get("type") == "Semaphore"
                    and not delta["removed_values"] and not delta["same_slot_different_type"]):
                row["status"] = "CANDIDATE_ASSOCIATION_ONLY"
                row["candidate_value"] = added[0]["handle"]
        row["retirements"] = [e for e in observed.get("events", []) if e.get("kind") == "weakref_retired" and e.get("owner") in (owner, row["lock"])]
        row["limit"] = "Non-atomic construction window; no stable object identity or checked CPython native close."
        rows.append(row)
    return rows


def interval(observed, contract):
    events = observed.get("events", [])
    counts = [e for e in events if e.get("kind") == "original_count" and e.get("node") == contract["target"]]
    lines = Counter(e.get("line") for e in events if e.get("kind") == "target_line" and e.get("node") == contract["target"])
    result = {"original_counts": counts,
              "iterations_reaching_body_assertion": lines[1666],
              "assertion_lines": {str(n): "REACHED" if lines[n] else "UNOBSERVED" for n in (1667, 1670, 1671)},
              "channel_close_line": "REACHED" if lines[1669] else "UNOBSERVED",
              "issues": [], "status": "INCOMPLETE"}
    before = [e for e in counts if e.get("caller_line") == 1663]
    after = [e for e in counts if e.get("caller_line") == 1667]
    if (len(before) != 1 or len(after) != 1
            or any(type(x.get("value")) is not int for x in before + after)
            or before[0]["seq"] >= after[0]["seq"]):
        result["issues"].append("ORIGINAL_COUNT_INTERVAL_MISSING")
        return result
    first, last = before[0], after[0]
    result["original_delta"] = last["value"] - first["value"]
    if first["value"] != last["value"]:
        # On the frozen, non-optimized source, these exact original returns make
        # the equality assertion fail. Later teardown cannot execute its tail.
        result["assertion_lines"]["1667"] = "REACHED"
        for line in ("1670", "1671"):
            if result["assertion_lines"][line] == "REACHED":
                result["issues"].append("SOURCE_COUNT_TRACE_CONTRADICTION")
            else:
                result["assertion_lines"][line] = "UNEXECUTED"
        if result["channel_close_line"] == "REACHED":
            result["issues"].append("SOURCE_COUNT_TRACE_CONTRADICTION")
        else:
            result["channel_close_line"] = "UNEXECUTED"
        result["tail_disposition_basis"] = "frozen source plus original unequal count returns"
    between = [e for e in events if first["seq"] < e.get("seq", -1) < last["seq"]]
    result["interval_native_acquisitions"] = [e for e in between if e.get("kind") == "native_acquire"]
    result["interval_native_close_attempts"] = [e for e in between if e.get("kind") == "native_close"]
    result["interval_retirements"] = [e for e in between if e.get("kind") == "weakref_retired"]
    result["interval_gc"] = [e for e in between if e.get("kind", "").startswith("gc_")]
    snapshots = [c for c in observed.get("censuses", []) if c.get("label") == "after_original_count" and c.get("node") == contract["target"]]
    if len(snapshots) < 2:
        result["issues"].append("BRACKETING_TABLES_MISSING")
    else:
        result["table_delta"] = inventory_delta(*snapshots[:2])
        result["table_sample_indices"] = [c["index"] for c in snapshots[:2]]
        result["table_matches_original_delta"] = result["table_delta"]["net_table_values"] == result["original_delta"]
        if not result["table_matches_original_delta"]:
            result["issues"].append("NONATOMIC_COUNT_TABLE_MISMATCH")
        if any(c.get("issues") for c in snapshots[:2]):
            result["issues"].append("BRACKETING_TABLE_INCOMPLETE")
    if lines[1666] != 20:
        result["issues"].append("TWENTY_ORIGINAL_ITERATIONS_NOT_OBSERVED")
    result["unresolved"] = ["No raw CPython RLock close results", "Unobserved same-type slot reuse possible",
        "All acquisitions and removals listed separately; no net cancellation of a possible leak",
        "Tables are after counts, not atomic with them; fixture teardown is outside this interval"]
    return result


def compare(directory, contract):
    directory = Path(directory)
    summary = json.loads((directory / "summary.json").read_text())
    out = {"schema": 1, "status": "INCOMPLETE", "historical_attribution": "UNAVAILABLE",
           "issues": list(contract["intrinsic_gaps"]), "raw_steps": summary.get("steps", []),
           "arms": {}, "result_differences": [], "observer_effects": "UNRESOLVED"}
    out["issues"].extend(summary.get("issues", []))
    for arm in "ABC":
        entry = directory / arm
        if not (entry / "junit.xml").exists():
            out["issues"].append("ARM_NOT_COMPLETED:" + arm)
        results, problems = junit_results(entry / "junit.xml", contract["ordered_ids"])
        item = {"results": results, "issues": problems}
        execution_log = entry / "pytest.log"
        if not execution_log.exists() or executed_from_log(execution_log.read_text(errors="replace")) != contract["ordered_ids"]:
            item["issues"].append("ACTUAL_EXECUTION_ID_ORDER_UNVERIFIED")
        collected = entry / "collection.log"
        if not collected.exists() or collected_from_log(collected.read_text(errors="replace")) != contract["ordered_ids"]:
            item["issues"].append("COLLECTION_MISMATCH")
        observation = entry / "observed.json"
        if arm in "BC":
            if observation.exists():
                observed = json.loads(observation.read_text())
                item["phases"], problems = phase_results(observed.get("reports", []), contract["ordered_ids"])
                item["issues"].extend(problems + observed.get("issues", []))
                if observed.get("collection") != contract["ordered_ids"]:
                    item["issues"].append("EXECUTION_COLLECTION_MISMATCH")
                if observed.get("events_dropped") or observed.get("censuses_dropped"):
                    item["issues"].append("OBSERVATION_LOSS")
                seq = [e.get("seq") for e in observed.get("events", [])]
                if seq != list(range(len(seq))):
                    item["issues"].append("EVENT_SEQUENCE_GAP")
                item["interval"] = interval(observed, contract)
                item["lock_candidates"] = lock_candidates(observed)
                item["native_ledger"] = ledger(observed.get("events", []))
                item["origins"] = observed.get("origins", {})
            else:
                item["issues"].append("OBSERVED_ARTIFACT_MISSING")
        else:
            item["issues"].append("A_SAME_PROCESS_ORIGINS_AND_PASSING_PHASE_DETAILS_NOT_OBSERVED")
        out["arms"][arm] = item
    for node in contract["ordered_ids"]:
        outcomes = {a: out["arms"][a]["results"][node]["outcome"] for a in "ABC"}
        if len(set(outcomes.values())) > 1:
            out["result_differences"].append({"node": node, "outcomes": outcomes})
    if out["result_differences"]:
        out["observer_effects"] = "DIFFERENCE_DETECTED_CAUSAL_ATTRIBUTION_UNRESOLVED"
    out["baseline_differential"] = "Use supplied env/baseline-diff.py separately; these are raw ID outcomes, not a pass/regression adjudication."
    out["possible_compensating_leak"] = "OPEN"
    out["conclusion"] = "Partial new-interval evidence only. No historical identities or harmlessness claim."
    return out


def self_check(contract):
    """Synthetic, non-native checks of failure modes; never imports product/pytest."""
    import tempfile
    from .observe import Buffer, Observer
    from .win32 import layout_checks, unchanged_result, scalar, PTR

    checks = []
    def check(value, name):
        if not value:
            raise ValueError("self-check failed: " + name)
        checks.append(name)
    validate_contract(contract)
    check(True, "244-ID contract and frozen order")
    for ids in (contract["ordered_ids"][:-1], [contract["ordered_ids"][0]] * 244):
        bad = dict(contract, ordered_ids=ids)
        try:
            validate_contract(bad)
        except ValueError:
            check(True, "reject missing/duplicate collection IDs")
        else:
            raise ValueError("bad IDs accepted")
    check(layout_checks()["entry"] == 136, "Windows x64 ctypes layout (no DLL load)")
    check(scalar(None) == 0 and scalar(PTR()) == 0 and scalar(PTR(40)) == 40,
          "null/raw/ctypes handle values retain failed-call evidence")
    buffer = Buffer(1)
    buffer.append(1)
    check(not buffer.append(2) and buffer.values() == [1] and buffer.dropped == 1, "no-wrap overflow records loss")
    class FakeErrors:
        state = (17, 91)
        def save(self): return self.state
        def restore(self, state): self.state = state
    fake, sentinel, failures = FakeErrors(), object(), []
    def callback(result, saved):
        fake.state = (3, 4)
        raise ValueError("synthetic observer error")
    check(unchanged_result(sentinel, fake, callback, failures.append) is sentinel
          and fake.state == (17, 91) and failures == ["ValueError"], "raw result identity and both error stores restored on callback error")
    # Exercise the actual installed callback factory, not just its helper.
    class Function: pass
    class FakeNative:
        def matches_export(self, function, name): return True
    class DLL: pass
    dll = DLL()
    dll.CloseHandle = Function()
    observer = Observer.__new__(Observer)
    observer.native, observer.errors = FakeNative(), fake
    observer.bound, observer.issues = [], set()
    observer.contract = {"bounds": {"native_generations": 4}}
    observer.event = lambda *a, **k: None
    observer.native_result = lambda name, raw, args, saved: callback(raw, saved)
    observer.bind(dll, ("CloseHandle",))
    check(dll.CloseHandle.errcheck(sentinel, dll.CloseHandle, ()) is sentinel
          and fake.state == (17, 91) and "ERRCHECK_ERROR:ValueError" in observer.issues,
          "installed result-only callback preserves result/errors when observer raises")
    events = [dict(kind="native_acquire", handle=40, generation=1, success=True),
              dict(kind="native_close", handle=40, generation=1, success=True),
              dict(kind="native_acquire", handle=40, generation=2, success=True),
              dict(kind="native_acquire", handle=48, generation=3, success=True),
              dict(kind="native_close", handle=48, generation=3, success=False)]
    reconciled = ledger(events)
    check(len(reconciled["generations"]) == 3 and len(reconciled["still_open_or_uncertain"]) == 2,
          "reuse creates separate generation; failed/missing closes stay open")
    row = lambda h, t: {"handle": h, "type_query": {"type": t}}
    delta = inventory_delta({"rows": [row(4, "Event"), row(8, "Process"), row(12, "Event")]},
                            {"rows": [row(8, "Token"), row(16, "Semaphore")]})
    check(len(delta["removed_values"]) == 2 and len(delta["added_values"]) == 1
          and len(delta["same_slot_different_type"]) == 1, "negative net does not cancel addition or numeric reuse")
    phases, _ = phase_results([{"node": "x", "phase": "setup", "outcome": "failed"}], ["x"])
    check(phases["x"]["call"] == "UNEXECUTED", "setup error does not imply executed/passing call")
    with tempfile.TemporaryDirectory() as temp:
        p = Path(temp) / "junit.xml"
        p.write_text('<testsuite><testcase classname="tests.x" name="test_x"><error/></testcase><testcase classname="tests.x" name="test_x"/></testsuite>')
        rows, issues = junit_results(p, ["tests/x.py::test_x", "tests/x.py::test_y"])
        check(rows["tests/x.py::test_x"]["outcome"] == "ERROR" and rows["tests/x.py::test_y"]["outcome"] == "UNOBSERVED"
              and any(x.startswith("DUPLICATE") for x in issues), "JUnit duplicate/error/missing identities fail closed")
    check(interval({"events": []}, contract)["status"] == "INCOMPLETE", "absent measured interval remains incomplete")
    sample = {"events": [{"kind": "original_count", "node": contract["target"], "seq": 0, "value": 665, "caller_line": 1663},
                         {"kind": "original_count", "node": contract["target"], "seq": 1, "value": 658, "caller_line": 1667}]}
    check(interval(sample, contract)["assertion_lines"]["1671"] == "UNEXECUTED"
          and interval({"events": []}, contract)["assertion_lines"]["1671"] == "UNOBSERVED",
          "known equality failure leaves tail unexecuted; missing trace stays unknown")
    check(executed_from_log("tests/x.py::test_x FAILED [ 50%]\ntests/x.py::test_y SKIPPED [100%]\n") ==
          ["tests/x.py::test_x", "tests/x.py::test_y"], "actual execution IDs include failed/skipped cases")
    return {"status": "STRUCTURAL_CHECKS_COMPLETED", "checks": checks,
            "native_execution": False, "product_imports": False,
            "limitation": "No Windows ABI/API behavior, source-hook timing, pytest coverage, or observer transparency qualification"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?")
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args()
    contract = json.loads(Path(__file__).with_name("contract.json").read_text())
    if args.self_check:
        if __package__:
            result = self_check(contract)
        else:
            from run import module
            result = module("analyze").self_check(contract)
        print(json.dumps(result, indent=2))
        return 0
    if not args.directory:
        parser.error("directory or --self-check required")
    print(json.dumps(compare(args.directory, contract), indent=2))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
