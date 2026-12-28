"""Generate a disposable realm shaped like the slow cold-start realm.

Every row is written through the real Runtime service (canonical realm
creation, the real commit port and acceptance, real object ingest), so the
result passes real startup admission. The timeline provider is the smallest
one the port accepts: each commit sets one parent-payload field to a value
that grows by one note, so every accepted revision stores a larger canonical
document, as real editing does. The Agent's authoring provider is not needed.

``--receipts`` is the number of ``command_idempotency`` rows. Projects,
timelines, the bootstrap publication each new timeline writes, and objects
have fixed receipts; the remainder becomes timeline commits spread evenly over
the timelines. Defaults reproduce the shape reported in
banodoco/astrid-dev#5373: 18 projects, 23 timelines, 301 objects and 2,679
receipts, i.e. 2,314 commits (14 timelines with 101 and 9 with 100).

Usage::

    python scripts/cold_start_realm.py --root /tmp/cold-start/realm

The realm is left as a clean shutdown, exactly like a realm the Runtime
closed orderly. ``scripts/cold_start_measure.py`` starts disposable copies of
it; never start this root itself. The shape actually written (row counts per
table and per receipt kind, ``realm.sqlite3`` and CAS bytes, generation
seconds) is printed and written to ``--report``.
"""
from __future__ import annotations

import argparse
import copy
import json
import sqlite3
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from runtime_protocol.contract_metadata import SCHEMA_DIGEST  # noqa: E402
from runtime_protocol.service import RuntimeService
from runtime_protocol.store import RealmStore
from runtime_protocol.timeline_commit_port import route_path
from runtime_protocol.timeline_commit_validation import digest, validate_commit_value

DEFAULT_PROJECTS = 18
DEFAULT_TIMELINES = 23
DEFAULT_OBJECTS = 301
DEFAULT_RECEIPTS = 2679
DEFAULT_OBJECT_BYTES = 64 * 1024
# Text bytes appended by every commit; calibrated so the default shape lands
# near the reported ~175 MB database.
DEFAULT_NOTE_BYTES = 71
COUNTED_TABLES = (
    "projects", "timelines", "command_idempotency", "objects", "project_objects",
    "timeline_commit_history", "timeline_events", "parent_composition_revisions",
    "parent_composition_heads", "internal_timeline_revisions",
    "composition_revision_dependencies", "composition_revision_occurrences",
)
# timeline.create and the bootstrap parent_composition.publish it writes.
FIXED_RECEIPTS_PER_TIMELINE = 2


class _PreparedProvider:
    """Accept one ``doc.patch`` that sets the parent payload's ``meta`` to the request's value."""

    provider_id = "astrid-v1"
    interface_version = 1
    contract_digest = SCHEMA_DIGEST

    @staticmethod
    def commit(context, port):
        request = context["request"]
        head = port.head()
        source = port.revision_closure(head["revision_id"])
        document = copy.deepcopy(source)
        change = request["commands"][0]["args"]["changes"][0]
        parent = document["parent_revision"]
        parent["payload"]["meta"] = change["value"]
        parent["revision_id"] = "cold-start-" + context["idempotency_key"]
        parent["content_digest"] = digest(parent["payload"])
        step = {**request["steps"][0], "patch": [change], "dependencies": list(request.get("reads", []))}
        binding = {"key": "doc.patch:0", "ref": "parent", "physical_ref": "parent",
                   "revision_id": source["parent_revision"]["revision_id"],
                   "content_digest": source["parent_revision"]["content_digest"],
                   "policy": "fixed", "dependencies": [], "path": change["path"], "change": change,
                   "write_range": [0, 1], "command_ordinal": 0, "change_ordinal": 0, "phase": "input",
                   "boundary": {"base_revision_id": request["base_revision_id"],
                                "base_publication_id": request["base_publication_id"],
                                "evaluated_head": head, "command_ordinal": 0, "change_ordinal": 0,
                                "step_id": step["id"], "phase": "input"}}
        record = {"ordinal": 0, "command": request["commands"][0],
                  "writes": [{"ref": "parent", "path": change["path"], "before": change["before"],
                              "after": {"state": "present", "value": change["value"]}}],
                  "reads": [], "selections": [], "bindings": [binding], "created": [],
                  "dependencies": [], "derived_writes": []}
        prepared = {"expected_head": head, "canonical_document": document,
                    "document_digest": digest(document),
                    "records": {"schema_version": 1, "commands": [record], "undo_of": [],
                                "restored_from": None, "label": request["label"],
                                "merge_mode": "fields", "steps": [step]},
                    "id_map": {}, "semantic_events": [],
                    "provider_version": "cold-start-realm-1", "compiler_version": "cold-start-realm-1"}
        validate_commit_value(prepared, "PreparedCommit")
        return port.accept(prepared)


def _meta(commits, note_bytes):
    """The ``meta`` value after ``commits`` appends: one note per accepted commit."""
    text = ("cold-start-realm-note " * (note_bytes // 22 + 1))[:note_bytes]
    return {"org.example.coldstart": {"notes": [{"n": index, "text": text} for index in range(commits + 1)]}}


def _commit_body(service, project, timeline_id, notes, before):
    head = service.get_project_timeline(project, timeline_id)
    change = {"op": "set", "ref": "parent", "path": ["meta"], "before": before, "value": notes}
    command = {"schema_version": 1, "op": "doc.patch", "version": "1", "select": None,
               "args": {"changes": [change]}}
    return {"api_version": 1, "project_id": project, "timeline_id": timeline_id,
            "base_revision_id": head["head_revision_id"],
            "base_publication_id": head["head_publication_id"],
            "commands": [command], "label": "Cold-start realm edit", "merge": "fields", "reads": [],
            "steps": [{"id": "note", "label": "Append one note", "intent": "Annotate", "tags": [],
                       "command_ordinals": [0], "patch": [change]}]}


def _commits_per_timeline(total, timelines):
    base, extra = divmod(total, timelines)
    return [base + (1 if index < extra else 0) for index in range(timelines)]


def _timelines(project_ids, count):
    """(project, timeline id) pairs; timeline ids are unique across the realm."""
    projects = len(project_ids)
    return [(project_ids[index % projects], f"timeline-{index:02d}") for index in range(count)]


def generate(root, *, projects, timelines, objects, receipts, object_bytes, note_bytes):
    """Write the realm and return its measured shape."""
    fixed = projects + timelines * FIXED_RECEIPTS_PER_TIMELINE + objects
    if receipts < fixed:
        raise ValueError(f"--receipts {receipts} cannot hold {fixed} fixed receipts")
    if timelines < 1 or projects < 1 or timelines > projects * 64:
        raise ValueError("--timelines must be between 1 and 64 per project")
    if object_bytes < 8:
        raise ValueError("--object-bytes must be at least 8")
    started = time.monotonic()
    RealmStore.initialize(root, display_name="Cold-start realm").close()
    service = RuntimeService(root)
    try:
        service.register_timeline_commit_provider(_PreparedProvider)
        realm_id = service.realm["id"]
        project_ids = [service.create_project(
            {"slug": f"cold-start-{index:02d}", "name": f"Cold-start project {index:02d}"},
            idempotency_key=f"cold-start-project-{index:02d}",
        )["id"] for index in range(projects)]
        scopes = _timelines(project_ids, timelines)
        for index, (project, timeline_id) in enumerate(scopes):
            service.create_timeline(project, timeline_id, idempotency_key=f"cold-start-timeline-{index:02d}")
        for index in range(objects):
            service.ingest(scopes[index % timelines][0], index.to_bytes(4, "big") + bytes([index % 251]) * (object_bytes - 4),
                           media_type="application/octet-stream",
                           original_name=f"cold-start-object-{index:03d}.bin",
                           idempotency_key=f"cold-start-object-{index:03d}")
        for index, commits in enumerate(_commits_per_timeline(receipts - fixed, timelines)):
            project, timeline_id = scopes[index]
            before = {"state": "absent"}
            for commit in range(commits):
                notes = _meta(commit, note_bytes)
                service.commit_timeline(
                    project, timeline_id, _commit_body(service, project, timeline_id, notes, before),
                    idempotency_key=f"cold-start-commit-{index:02d}-{commit:04d}", publisher="cold-start-realm",
                    invocation_path=route_path(project, timeline_id), authorize=lambda: None)
                before = {"state": "present", "value": notes}
    finally:
        service.close()
    shape = _shape(root, dict(projects=projects, timelines=timelines, objects=objects,
                              receipts=receipts, object_bytes=object_bytes, note_bytes=note_bytes,
                              realm_id=realm_id, generation_seconds=round(time.monotonic() - started, 3)))
    written = shape["tables"]
    if written["objects"] != objects or written["command_idempotency"] != receipts:
        raise RuntimeError(f"realm shape differs from the request: {written}")
    return shape


def _shape(root, requested):
    connection = sqlite3.connect(f"file:{root / 'realm.sqlite3'}?mode=ro", uri=True)
    try:
        tables = {table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                  for table in COUNTED_TABLES}
        receipts = dict(connection.execute(
            "SELECT command_kind, COUNT(*) FROM command_idempotency GROUP BY command_kind"))
        commits = [row[0] for row in connection.execute(
            "SELECT COUNT(*) FROM timeline_commit_history WHERE intent='recorded' GROUP BY timeline_id")]
    finally:
        connection.close()
    database = (root / "realm.sqlite3").stat().st_size
    return {
        **requested,
        "tables": tables,
        "receipts_by_kind": receipts,
        "commits_per_timeline": sorted(commits),
        "database_bytes": database,
        "database_megabytes": round(database / 1_000_000, 1),
        "cas_bytes": sum(path.stat().st_size for path in (root / "cas" / "sha256").glob("*/*")),
        "clean_shutdown": json.loads((root / "admission-state.json").read_text(encoding="utf-8"))["clean_shutdown"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", required=True, type=Path, help="new realm root; must not exist")
    parser.add_argument("--report", type=Path, help="shape report path (default: <root>.shape.json)")
    parser.add_argument("--projects", type=int, default=DEFAULT_PROJECTS)
    parser.add_argument("--timelines", type=int, default=DEFAULT_TIMELINES)
    parser.add_argument("--objects", type=int, default=DEFAULT_OBJECTS)
    parser.add_argument("--receipts", type=int, default=DEFAULT_RECEIPTS,
                        help="command_idempotency rows to write (default %(default)s)")
    parser.add_argument("--object-bytes", type=int, default=DEFAULT_OBJECT_BYTES)
    parser.add_argument("--note-bytes", type=int, default=DEFAULT_NOTE_BYTES,
                        help="text bytes appended by every commit (default %(default)s)")
    args = parser.parse_args(argv)
    root = args.root.expanduser().resolve()
    if root.exists() or root.is_symlink():
        parser.error(f"--root must not exist: {root}")
    root.parent.mkdir(parents=True, exist_ok=True)
    shape = generate(root, projects=args.projects, timelines=args.timelines, objects=args.objects,
                     receipts=args.receipts, object_bytes=args.object_bytes, note_bytes=args.note_bytes)
    report = args.report or root.with_name(root.name + ".shape.json")
    report.write_text(json.dumps(shape, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: shape[key] for key in (
        "projects", "timelines", "objects", "receipts_by_kind", "database_megabytes", "cas_bytes",
        "clean_shutdown", "generation_seconds")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
