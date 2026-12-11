"""One-off migration ``timeline-track-status/v1``: stored track ``role`` -> ``status``.

Timeline tracks used to carry ``role: "output" | "source"``. The timeline
schema now carries an open ``status`` instead and refuses ``role``; Runtime
has no compatibility read. A realm stored before that change is converted
here, once and explicitly, and nowhere else.

The command works on an authenticated backup and writes a new backup; it
never changes its source. Converting a stored parent revision changes its
content digest, so the migration carries the change everywhere the realm
records that revision's content:

* ``parent_composition_revisions``: payload and ``content_digest``;
* ``timeline_events``: payloads that quote converted content or an old
  digest, with each affected timeline's hash chain recomputed forward;
* ``command_idempotency.result_json``: stored results, so a replay returns
  the converted revision (``request_hash`` is the original request and is
  kept);
* ``project_documents``: stored timeline documents.

Track ``role`` values map ``output -> output`` and ``source -> reference``.
Anything else is refused: an unknown role, a track carrying both ``role`` and
``status``, a revision whose stored digest does not match its payload, or any
track ``role``, old digest or old event hash that survives in a place this
migration does not own. The new backup is signed with the source's key, and
verified before it is published at the destination.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
from pathlib import Path

from .backup import (
    _authenticated_digest,
    _file_record_at,
    _manifest_digest_payload,
    _manifest_mac,
    _resolve_key,
    verify_backup,
)
from .dirfd import absolute_path
from .errors import ConflictError, ValidationError
from .util import canonical_json, now

MIGRATION_ID = "timeline-track-status/v1"
MINIMUM_SCHEMA_VERSION = 31
ROLE_TO_STATUS = {"output": "output", "source": "reference"}


def confirmation_for(realm_id: str) -> str:
    return f"MIGRATE TRACK STATUS {realm_id}"


def _digest(value) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _convert_track(track: dict, where: str) -> dict:
    if "status" in track:
        raise ValidationError(
            "track carries both role and status; refusing to choose",
            details={"where": where, "track_id": track.get("id")},
        )
    role = track["role"]
    if not isinstance(role, str) or role not in ROLE_TO_STATUS:
        raise ValidationError(
            "track role has no status mapping",
            details={"where": where, "track_id": track.get("id"), "role": role},
        )
    return {("status" if key == "role" else key): (ROLE_TO_STATUS[role] if key == "role" else item)
            for key, item in track.items()}


def convert_track_roles(value, *, where: str = "value"):
    """Return ``(converted, count)``: every ``tracks[*].role`` becomes ``status``.

    Only objects inside a ``tracks`` list are touched; ``role`` keys elsewhere
    (reference associations, process roles) are other vocabularies.
    """
    count = 0

    def walk(item):
        nonlocal count
        if isinstance(item, list):
            return [walk(entry) for entry in item]
        if not isinstance(item, dict):
            return item
        result = {}
        for key, entry in item.items():
            if key == "tracks" and isinstance(entry, list):
                converted = []
                for track in entry:
                    if isinstance(track, dict) and "role" in track:
                        track = _convert_track(track, where)
                        count += 1
                    converted.append(walk(track))
                result[key] = converted
            else:
                result[key] = walk(entry)
        return result

    return walk(value), count


def _has_track_role(value) -> bool:
    if isinstance(value, list):
        return any(_has_track_role(item) for item in value)
    if isinstance(value, dict):
        tracks = value.get("tracks")
        if isinstance(tracks, list) and any(isinstance(track, dict) and "role" in track for track in tracks):
            return True
        return any(_has_track_role(item) for item in value.values())
    return False


def _replace_strings(value, mapping: dict[str, str]):
    if not mapping:
        return value
    if isinstance(value, str):
        return mapping.get(value, value)
    if isinstance(value, list):
        return [_replace_strings(item, mapping) for item in value]
    if isinstance(value, dict):
        return {mapping.get(key, key): _replace_strings(item, mapping) for key, item in value.items()}
    return value


def _tables(connection) -> list[str]:
    return [row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]


def _columns(connection, table: str) -> list[str]:
    return [row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')]


def _rewrite_database(connection: sqlite3.Connection) -> dict:
    counts = {"revisions": 0, "tracks": 0, "documents": 0, "events": 0, "rehashed_events": 0, "receipts": 0}
    digests: dict[str, str] = {}
    old_document_digests: set[str] = set()

    def rewrite_revisions(table: str, label: str) -> None:
        for row in connection.execute(
            f"SELECT id, payload_json, content_digest FROM {table} ORDER BY rowid"
        ).fetchall():
            payload = json.loads(row["payload_json"])
            converted, count = convert_track_roles(payload, where=f"{label} revision {row['id']}")
            converted = _replace_strings(converted, digests)
            if converted == payload:
                continue
            if _digest(payload) != row["content_digest"]:
                raise ConflictError(f"{label} revision digest does not match its stored payload",
                                    details={"revision_id": row["id"]})
            new_digest = _digest(converted)
            if row["content_digest"] in digests and digests[row["content_digest"]] != new_digest:
                raise ConflictError("one stored digest would convert to two digests", details={"revision_id": row["id"]})
            digests[row["content_digest"]] = new_digest
            connection.execute(
                f"UPDATE {table} SET payload_json=?, content_digest=? WHERE id=?",
                (canonical_json(converted), new_digest, row["id"]),
            )
            counts["revisions"] += 1
            counts["tracks"] += count

    # Revision payloads pin their children, so hash from the leaves upwards.
    # A parent (or shot) with no track roles can still change solely because
    # one of its child content pins changed.
    rewrite_revisions("internal_timeline_revisions", "internal timeline")
    rewrite_revisions("shot_revisions", "shot")
    child_digests = dict(digests)
    rewrite_revisions("parent_composition_revisions", "parent")

    # The normalized occurrence closure and optional publication manifest
    # duplicate those child pins outside the hashed parent payload.
    for old, new in child_digests.items():
        connection.execute(
            "UPDATE composition_revision_dependencies SET content_digest=? "
            "WHERE content_digest=? AND dependency_kind IN ('shot_revision', 'internal_timeline_revision')",
            (new, old),
        )
    if child_digests:
        occurrence_columns = ("placement_json", "source_offset_json", "speed_json", "transform_json", "provenance_json")
        for row in connection.execute(
            "SELECT rowid, " + ", ".join(occurrence_columns) + " FROM composition_revision_occurrences"
        ).fetchall():
            for column in occurrence_columns:
                value = json.loads(row[column])
                converted = _replace_strings(value, child_digests)
                if converted != value:
                    connection.execute(f"UPDATE composition_revision_occurrences SET {column}=? WHERE rowid=?",
                                       (canonical_json(converted), row["rowid"]))
        if "commit_manifest_json" in _columns(connection, "parent_composition_revisions"):
            for row in connection.execute(
                "SELECT id, commit_manifest_json FROM parent_composition_revisions WHERE commit_manifest_json IS NOT NULL"
            ).fetchall():
                manifest = json.loads(row["commit_manifest_json"])
                converted = _replace_strings(manifest, child_digests)
                if converted != manifest:
                    connection.execute("UPDATE parent_composition_revisions SET commit_manifest_json=? WHERE id=?",
                                       (canonical_json(converted), row["id"]))

    if "project_documents" in _tables(connection):
        for row in connection.execute("SELECT rowid, id, content_json FROM project_documents ORDER BY rowid").fetchall():
            content = json.loads(row["content_json"])
            converted, count = convert_track_roles(content, where=f"project document {row['id']}")
            if not count:
                continue
            old_document_digests.add(_digest(content))
            connection.execute("UPDATE project_documents SET content_json=? WHERE rowid=?",
                               (canonical_json(converted), row["rowid"]))
            counts["documents"] += 1
            counts["tracks"] += count

    for row in connection.execute("SELECT rowid, result_json FROM command_idempotency ORDER BY rowid").fetchall():
        try:
            result = json.loads(row["result_json"])
        except ValueError:
            continue  # compaction markers are not JSON documents
        converted, _ = convert_track_roles(result, where="command receipt")
        converted = _replace_strings(converted, digests)
        if converted != result:
            connection.execute("UPDATE command_idempotency SET result_json=? WHERE rowid=?",
                               (canonical_json(converted), row["rowid"]))
            counts["receipts"] += 1

    event_hashes: dict[str, str] = {}
    timelines = [row[0] for row in connection.execute("SELECT DISTINCT timeline_id FROM timeline_events ORDER BY timeline_id")]
    for timeline_id in timelines:
        previous = ""
        rewriting = False
        for event in connection.execute(
            "SELECT id, kind, payload_json, previous_hash, event_hash, created_at FROM timeline_events WHERE timeline_id=? ORDER BY id",
            (timeline_id,),
        ).fetchall():
            payload = json.loads(event["payload_json"])
            if not rewriting:
                expected = hashlib.sha256(canonical_json({
                    "timeline_id": timeline_id, "kind": event["kind"], "payload": payload,
                    "previous_hash": event["previous_hash"], "created_at": event["created_at"],
                }).encode()).hexdigest()
                if event["previous_hash"] != previous or expected != event["event_hash"]:
                    raise ConflictError("timeline event chain is already broken; refusing to rehash it",
                                        details={"timeline_id": timeline_id, "event_id": event["id"]})
            converted, _ = convert_track_roles(payload, where=f"timeline event {event['id']}")
            converted = _replace_strings(converted, digests)
            if converted != payload:
                counts["events"] += 1
                rewriting = True
            if rewriting:
                new_hash = hashlib.sha256(canonical_json({
                    "timeline_id": timeline_id, "kind": event["kind"], "payload": converted,
                    "previous_hash": previous, "created_at": event["created_at"],
                }).encode()).hexdigest()
                connection.execute(
                    "UPDATE timeline_events SET payload_json=?, previous_hash=?, event_hash=? WHERE id=?",
                    (canonical_json(converted), previous, new_hash, event["id"]),
                )
                if new_hash != event["event_hash"]:
                    event_hashes[event["event_hash"]] = new_hash
                    counts["rehashed_events"] += 1
                previous = new_hash
            else:
                previous = event["event_hash"]

    _refuse_leftovers(connection, digests, old_document_digests, event_hashes)
    return {"counts": counts, "digests": digests, "event_hashes": event_hashes}


def _refuse_leftovers(connection, digests, document_digests, event_hashes) -> None:
    """Fail closed when old content survives somewhere this migration does not own."""
    needles = {old.split(":", 1)[1]: "content digest" for old in digests}
    needles.update({old.split(":", 1)[1]: "document digest" for old in document_digests})
    needles.update({old: "timeline event hash" for old in event_hashes})
    for table in _tables(connection):
        for column in _columns(connection, table):
            for (value,) in connection.execute(f'SELECT "{column}" FROM "{table}" WHERE typeof("{column}")=\'text\''):
                for needle, label in needles.items():
                    if needle in value:
                        raise ConflictError(f"old {label} is still referenced where this migration does not rewrite it",
                                            details={"table": table, "column": column, "value": needle})
                if '"role"' in value and value[:1] in "{[":
                    try:
                        parsed = json.loads(value)
                    except ValueError:
                        continue
                    if _has_track_role(parsed):
                        raise ConflictError("a track role is stored where this migration does not convert it",
                                            details={"table": table, "column": column})


def _scan_cas(cas_root: Path, digests: dict[str, str]) -> None:
    needles = [old.split(":", 1)[1].encode() for old in digests]
    if not needles or not cas_root.is_dir():
        return
    for path in sorted(cas_root.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            if any(needle in data for needle in needles):
                raise ConflictError("an immutable CAS object quotes a converted revision digest",
                                    details={"object": path.name})


def migrate_backup_track_status(source: str | Path, destination: str | Path, *,
                                key: bytes | None = None, key_path: str | Path | None = None,
                                confirmation: str | None = None) -> dict:
    """Convert track ``role`` to ``status`` in an authenticated backup.

    ``source`` is verified with ``key``/``key_path`` (the operator's backup
    key). The converted realm is written to ``destination`` (which must not
    exist) as a new backup signed with the same key.
    """
    source = absolute_path(source)
    destination = absolute_path(destination)
    if key is None and key_path is None:
        raise ValidationError("track status migration requires the backup key (key_path)")
    if os.path.lexists(destination):
        raise ConflictError("migration destination already exists", details={"destination": str(destination)})
    from .store import SCHEMA_VERSION

    verified = verify_backup(source, key=key, key_path=key_path, older_schema=True)
    manifest = verified["manifest"]
    realm_id = str(manifest["realm"]["id"])
    schema_version = int(manifest["schema"]["version"])
    if not MINIMUM_SCHEMA_VERSION <= schema_version <= SCHEMA_VERSION:
        raise ValidationError(f"track status migration supports canonical schema v{MINIMUM_SCHEMA_VERSION}..v{SCHEMA_VERSION}",
                              details={"schema_version": schema_version})
    expected = confirmation_for(realm_id)
    if confirmation != expected:
        raise ValidationError(f"track status migration requires confirmation exactly '{expected}'")
    auth_key = _resolve_key(manifest, key=key, key_path=key_path)

    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=destination.parent))
    try:
        os.chmod(staging, 0o700)
        shutil.copy2(source / "realm.sqlite3", staging / "realm.sqlite3")
        shutil.copy2(source / "cas-manifest.json", staging / "cas-manifest.json")
        shutil.copytree(source / "cas", staging / "cas")
        connection = sqlite3.connect(staging / "realm.sqlite3", isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA journal_mode=DELETE")
            connection.execute("BEGIN IMMEDIATE")
            try:
                rewritten = _rewrite_database(connection)
                if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise ConflictError("migrated realm failed foreign-key validation")
                if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise ConflictError("migrated realm failed SQLite integrity check")
                connection.execute("COMMIT")
            except BaseException:
                connection.execute("ROLLBACK")
                raise
        finally:
            connection.close()
        _scan_cas(staging / "cas", rewritten["digests"])
        if not rewritten["counts"]["tracks"]:
            raise ValidationError("backup stores no track role; nothing to migrate")

        new_manifest = {key_: value for key_, value in _manifest_digest_payload(manifest).items()}
        fd = os.open(staging, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            record = _file_record_at(fd, "realm.sqlite3")
        finally:
            os.close(fd)
        new_manifest["files"] = {**manifest["files"], "realm.sqlite3": record}
        new_manifest["database_sha256"] = record["sha256"]
        authentication = dict(manifest["authentication"])
        if key_path is not None:
            authentication["key_path"] = str(absolute_path(key_path))
        new_manifest["authentication"] = authentication
        new_manifest["migrations"] = [*manifest.get("migrations", []), {
            "id": MIGRATION_ID, "source_manifest_sha256": manifest["manifest_sha256"], "migrated_at": now(),
        }]
        new_manifest["manifest_sha256"] = _authenticated_digest(new_manifest)
        new_manifest["manifest_hmac"] = _manifest_mac(new_manifest, auth_key)
        (staging / "manifest.json").write_text(canonical_json(new_manifest) + "\n", encoding="utf-8")
        result = verify_backup(staging, key=auth_key, older_schema=True)
        if result["manifest"]["schema"]["version"] != schema_version:
            raise ConflictError("migrated backup changed schema version")
        os.rename(staging, destination)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return {
        "ok": True, "migration": MIGRATION_ID, "realm_id": realm_id, "schema_version": schema_version,
        "destination": str(destination), "manifest_sha256": new_manifest["manifest_sha256"],
        "source_manifest_sha256": manifest["manifest_sha256"], **rewritten["counts"],
        "digests": rewritten["digests"],
    }
