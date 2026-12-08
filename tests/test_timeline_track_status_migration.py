"""The one-off ``migrate-track-status`` command (timeline-track-status/v1)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tarfile
from pathlib import Path

import pytest

from precut_realm_fixture import FIXTURE_BACKUP_KEY
from runtime_protocol import timeline_status_migration as migration
from runtime_protocol.backup import _authenticated_digest, _manifest_digest_payload, _manifest_mac, restore_backup, verify_backup
from runtime_protocol.cli import main as cli_main
from runtime_protocol.upgrade import inspect_realm_schema, migrate_canonical_to_current
from runtime_protocol.util import canonical_json

FIXTURES = Path(__file__).with_name("fixtures")
MIGRATED = {
    "precut-v31.tar.gz": ("backup",),
    "precut-anchor-v31.tar.gz": ("backup",),
    "precut-raw-v31.tar.gz": ("backup",),
    "precut-music-documents-v31.tar.gz": ("backup",),
    "precut-two-projects-v31.tar.gz": ("backup",),
    "precut-baseline-v31.tar.xz": ("film",),
}
OWNED = ("parent_composition_revisions", "timeline_events", "command_idempotency", "project_documents")


def _extract(archive: str, destination: Path) -> Path:
    destination.mkdir()
    with tarfile.open(FIXTURES / archive) as tar:
        tar.extractall(destination, filter="data")
    return destination


def _tracks(value):
    if isinstance(value, list):
        for item in value:
            yield from _tracks(item)
    elif isinstance(value, dict):
        if isinstance(value.get("tracks"), list):
            yield from (track for track in value["tracks"] if isinstance(track, dict))
        for item in value.values():
            yield from _tracks(item)


def _stored_tracks(database: Path) -> list[dict]:
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
        found = []
        for table, column in (("parent_composition_revisions", "payload_json"), ("project_documents", "content_json"),
                              ("command_idempotency", "result_json"), ("timeline_events", "payload_json")):
            for (value,) in connection.execute(f"SELECT {column} FROM {table}"):
                try:
                    found.extend(_tracks(json.loads(value)))
                except ValueError:
                    pass
        return found


def _resign(backup: Path) -> None:
    manifest = json.loads((backup / "manifest.json").read_text())
    database = (backup / "realm.sqlite3").read_bytes()
    record = {"sha256": hashlib.sha256(database).hexdigest(), "size": len(database)}
    manifest = _manifest_digest_payload(manifest)
    manifest["files"]["realm.sqlite3"] = record
    manifest["database_sha256"] = record["sha256"]
    manifest["manifest_sha256"] = _authenticated_digest(manifest)
    manifest["manifest_hmac"] = _manifest_mac(manifest, FIXTURE_BACKUP_KEY)
    (backup / "manifest.json").write_text(canonical_json(manifest) + "\n")


def _legacy_backup(tmp_path: Path, monkeypatch, mutate=None, track_update=None) -> Path:
    """Rebuild a consistent pre-migration (``role``) backup from the committed fixture.

    The inverse uses the migration's own rewrite with the mapping reversed, so
    digests, receipts and the event chain stay consistent; it then re-signs.
    """
    backup = _extract("precut-v31.tar.gz", tmp_path / "legacy") / "backup"
    reverse = {"output": "output", "reference": "source"}

    def to_role(value, *, where="value"):
        count = 0

        def walk(item):
            nonlocal count
            if isinstance(item, list):
                return [walk(entry) for entry in item]
            if not isinstance(item, dict):
                return item
            out = {}
            for key, entry in item.items():
                if key == "tracks" and isinstance(entry, list):
                    rows = []
                    for track in entry:
                        if isinstance(track, dict) and "status" in track:
                            count += 1
                            track = {("role" if k == "status" else k): (reverse[v] if k == "status" else v)
                                     for k, v in track.items()}
                            if track_update is not None:
                                track_update(track)
                        rows.append(walk(track))
                    out[key] = rows
                else:
                    out[key] = walk(entry)
            return out

        return walk(value), count

    with monkeypatch.context() as patch:
        patch.setattr(migration, "convert_track_roles", to_role)
        patch.setattr(migration, "_refuse_leftovers", lambda *args: None)
        with sqlite3.connect(backup / "realm.sqlite3", isolation_level=None) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("BEGIN IMMEDIATE")
            migration._rewrite_database(connection)
            if mutate is not None:
                mutate(connection)
            connection.execute("COMMIT")
    _resign(backup)
    return backup


def _key(tmp_path: Path, key: bytes = FIXTURE_BACKUP_KEY) -> Path:
    path = tmp_path / "backup-key"
    path.write_bytes(key)
    path.chmod(0o600)
    return path


def _run(backup: Path, destination: Path, key_path: Path, confirm: str | None = None, capsys=None) -> dict:
    realm_id = json.loads((backup / "manifest.json").read_text())["realm"]["id"]
    code = cli_main(["migrate-track-status", "--backup", str(backup), "--destination", str(destination),
                     "--key-path", str(key_path), "--confirm", confirm or migration.confirmation_for(realm_id)])
    result = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert (code == 0) == bool(result.get("ok"))
    return result


def _rows(database: Path) -> dict:
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
        return {table: connection.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall() for table in OWNED}


def _tree(path: Path) -> dict:
    return {str(item.relative_to(path)): item.read_bytes() for item in sorted(path.rglob("*")) if item.is_file()}


@pytest.mark.parametrize("archive", sorted(MIGRATED))
def test_committed_fixtures_store_status_and_carry_the_migration_record(tmp_path, archive):
    root = _extract(archive, tmp_path / "archive")
    for name in MIGRATED[archive]:
        manifest = verify_backup(root / name, key=FIXTURE_BACKUP_KEY, older_schema=True)["manifest"]
        assert manifest["schema"]["version"] == 31
        assert manifest["migrations"][-1]["id"] == migration.MIGRATION_ID
        tracks = _stored_tracks(root / name / "realm.sqlite3")
        assert all("role" not in track for track in tracks)
        assert any(track.get("status") == "output" for track in tracks)
    for manifest_path in root.glob("*/manifest.json"):
        tracks = _stored_tracks(manifest_path.parent / "realm.sqlite3")
        assert all("role" not in track for track in tracks)


def test_migration_reproduces_the_committed_fixture_and_leaves_its_source_alone(tmp_path, monkeypatch, capsys):
    legacy = _legacy_backup(tmp_path, monkeypatch)
    assert any("role" in track for track in _stored_tracks(legacy / "realm.sqlite3"))
    before = _tree(legacy)
    destination = tmp_path / "migrated"
    result = _run(legacy, destination, _key(tmp_path), capsys=capsys)
    assert result["ok"] and result["migration"] == migration.MIGRATION_ID
    assert (result["revisions"], result["tracks"], result["events"], result["receipts"]) == (1, 1, 1, 1)
    assert _tree(legacy) == before
    committed = _extract("precut-v31.tar.gz", tmp_path / "committed") / "backup"
    assert _rows(destination / "realm.sqlite3") == _rows(committed / "realm.sqlite3")
    assert _tree(destination / "cas") == _tree(committed / "cas")
    verified = verify_backup(destination, key=FIXTURE_BACKUP_KEY, older_schema=True)
    assert verified["manifest"]["migrations"][-1]["source_manifest_sha256"] == json.loads(
        (legacy / "manifest.json").read_text())["manifest_sha256"]
    restored = tmp_path / "restored"
    restore_backup(destination, restored, key=FIXTURE_BACKUP_KEY, older_schema=True)
    identity = inspect_realm_schema(restored)
    migrate_canonical_to_current(restored, confirmation=f"MIGRATE CANONICAL {identity['realm_id']}")


def _refused(tmp_path, backup, capsys, *, key_path=None, confirm=None, destination=None):
    destination = destination or tmp_path / "migrated"
    existed = destination.exists()
    result = _run(backup, destination, key_path or _key(tmp_path), confirm=confirm, capsys=capsys)
    assert not result["ok"]
    assert destination.exists() == existed
    assert not [path for path in destination.parent.iterdir() if path.name.startswith(f".{destination.name}.")]
    return result["error"]["message"]


def test_refuses_a_wrong_confirmation(tmp_path, monkeypatch, capsys):
    legacy = _legacy_backup(tmp_path, monkeypatch)
    assert "confirmation" in _refused(tmp_path, legacy, capsys, confirm="MIGRATE TRACK STATUS someone-else")


def test_refuses_a_key_that_did_not_sign_the_backup(tmp_path, monkeypatch, capsys):
    legacy = _legacy_backup(tmp_path, monkeypatch)
    assert "key" in _refused(tmp_path, legacy, capsys, key_path=_key(tmp_path, b"\x01" * 32))


def test_refuses_a_tampered_backup(tmp_path, monkeypatch, capsys):
    legacy = _legacy_backup(tmp_path, monkeypatch)
    with sqlite3.connect(legacy / "realm.sqlite3") as connection:
        connection.execute("UPDATE projects SET name=name || ' (edited)'")
    assert "mismatch" in _refused(tmp_path, legacy, capsys)


def test_refuses_an_existing_destination(tmp_path, monkeypatch, capsys):
    legacy = _legacy_backup(tmp_path, monkeypatch)
    destination = tmp_path / "taken"
    destination.mkdir()
    assert "already exists" in _refused(tmp_path, legacy, capsys, destination=destination)
    assert list(destination.iterdir()) == []


def test_refuses_a_backup_with_nothing_to_migrate(tmp_path, capsys):
    committed = _extract("precut-v31.tar.gz", tmp_path / "committed") / "backup"
    assert "nothing to migrate" in _refused(tmp_path, committed, capsys)


@pytest.mark.parametrize("update, message", [
    (lambda track: track.update(role="background"), "no status mapping"),
    (lambda track: track.update(status="draft"), "both role and status"),
])
def test_refuses_tracks_it_cannot_convert_unambiguously(tmp_path, monkeypatch, capsys, update, message):
    legacy = _legacy_backup(tmp_path, monkeypatch, track_update=update)
    assert message in _refused(tmp_path, legacy, capsys)


def test_refuses_a_revision_whose_digest_does_not_match_its_payload(tmp_path, monkeypatch, capsys):
    def corrupt(connection):
        connection.execute("UPDATE parent_composition_revisions SET content_digest=? WHERE rowid=1", ("sha256:" + "0" * 64,))
    legacy = _legacy_backup(tmp_path, monkeypatch, mutate=corrupt)
    # The backup doctor already refuses it; the migration's own check is the second line.
    assert _refused(tmp_path, legacy, capsys) == "realm failed integrity checks"


def test_refuses_an_old_digest_held_where_it_does_not_rewrite(tmp_path, monkeypatch, capsys):
    def quote(connection):
        digest = connection.execute("SELECT content_digest FROM parent_composition_revisions WHERE rowid=1").fetchone()[0]
        connection.execute("UPDATE projects SET name=?", (f"pinned {digest}",))
    legacy = _legacy_backup(tmp_path, monkeypatch, mutate=quote)
    assert "where this migration does not rewrite it" in _refused(tmp_path, legacy, capsys)


def test_refuses_to_rehash_an_already_broken_event_chain(tmp_path, monkeypatch, capsys):
    def break_chain(connection):
        connection.execute("UPDATE timeline_events SET event_hash=? WHERE id=(SELECT MIN(id) FROM timeline_events)", ("0" * 64,))
    legacy = _legacy_backup(tmp_path, monkeypatch, mutate=break_chain)
    message = _refused(tmp_path, legacy, capsys)
    assert "integrity" in message or "chain" in message


def test_only_track_roles_are_converted():
    value = {"config": {"tracks": [{"id": "a", "role": "output"}, {"id": "b", "role": "source"}, {"id": "c"}]},
             "associations": [{"reference_id": "r", "role": "canonical"}], "process": {"role": "relay"}}
    converted, count = migration.convert_track_roles(value)
    assert count == 2
    assert converted["config"]["tracks"] == [{"id": "a", "status": "output"}, {"id": "b", "status": "reference"}, {"id": "c"}]
    assert converted["associations"] == value["associations"] and converted["process"] == value["process"]

def test_migration_rewrites_shot_internal_and_parent_occurrence_pins(tmp_path, capsys):
    # Start with a real, authenticated canonical v31 backup. Add a legacy
    # payload-only parent revision and its normalized occurrence/dependency
    # graph directly, so the witness does not use the migration to build its
    # own pre-migration digests.
    legacy = _extract("precut-v31.tar.gz", tmp_path / "legacy") / "backup"
    database = legacy / "realm.sqlite3"
    def digest(payload):
        return "sha256:" + hashlib.sha256(canonical_json(payload).encode()).hexdigest()

    with sqlite3.connect(database) as connection:
        project, timeline, timestamp = connection.execute(
            "SELECT project_id, timeline_id, created_at FROM parent_composition_revisions ORDER BY rowid LIMIT 1"
        ).fetchone()
        shot_id, internal_id, shot_revision_id, parent_id = (
            "migration-shot", "migration-internal", "migration-shot-revision", "migration-parent"
        )
        internal = {
            "tracks": [{"id": "source-plate", "kind": "visual", "role": "source"},
                       {"id": "picture", "kind": "visual", "role": "output"}],
            "clips": [], "effects": [], "audio": [], "layout": {}, "registry": {}, "assets": [],
        }
        old_internal = digest(internal)
        shot = {"name": "Migration shot", "metadata": {}, "items": [],
                "internal_timeline_revision_id": internal_id, "internal_timeline_content_digest": old_internal}
        old_shot = digest(shot)
        provenance = {"shot_revision_content_digest": old_shot, "internal_timeline_content_digest": old_internal}
        occurrence = {"occurrence_id": "migration-occurrence", "shot_id": shot_id,
                      "shot_revision_id": shot_revision_id, "placement": {"track": "picture", "start_ms": 0},
                      "source_offset": 0, "duration_ms": 1000, "speed": 1, "track": "picture",
                      "transform": {}, "gain": 1, "muted": False, "provenance": provenance}
        parent = {"config": {"tracks": [{"id": "picture", "kind": "visual", "status": "output"}]},
                  "registry": {}, "clips": [], "occurrences": [occurrence]}
        old_parent = digest(parent)
        connection.execute(
            "INSERT INTO project_shots(id, project_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (shot_id, project, "Migration shot", timestamp, timestamp),
        )
        connection.execute(
            "INSERT INTO internal_timeline_revisions(id, project_id, timeline_id, payload_json, content_digest, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (internal_id, project, f"shot:{shot_id}", canonical_json(internal), old_internal, timestamp),
        )
        connection.execute(
            "INSERT INTO shot_revisions(id, project_id, shot_id, internal_timeline_revision_id, payload_json, content_digest, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (shot_revision_id, project, shot_id, internal_id, canonical_json(shot), old_shot, timestamp),
        )
        connection.execute(
            "INSERT INTO shot_revision_heads(shot_id, project_id, revision_id, updated_at) VALUES (?, ?, ?, ?)",
            (shot_id, project, shot_revision_id, timestamp),
        )
        connection.execute(
            "INSERT INTO parent_composition_revisions(id, project_id, timeline_id, payload_json, content_digest, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (parent_id, project, timeline, canonical_json(parent), old_parent, timestamp),
        )
        connection.execute(
            "INSERT INTO composition_revision_occurrences(parent_revision_id, occurrence_id, ordinal, project_id, "
            "shot_id, shot_revision_id, placement_json, source_offset_json, duration_ms, speed_json, track, "
            "transform_json, gain, muted, provenance_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (parent_id, occurrence["occurrence_id"], 0, project, shot_id, shot_revision_id,
             canonical_json(occurrence["placement"]), "0", 1000, "1", "picture", "{}", 1, 0,
             canonical_json(provenance)),
        )
        connection.executemany(
            "INSERT INTO composition_revision_dependencies(parent_revision_id, dependency_kind, dependency_id, "
            "content_digest, ordinal) VALUES (?, ?, ?, ?, ?)",
            [(parent_id, "shot_revision", shot_revision_id, old_shot, 0),
             (parent_id, "internal_timeline_revision", internal_id, old_internal, 1)],
        )
    _resign(legacy)
    verify_backup(legacy, key=FIXTURE_BACKUP_KEY, older_schema=True)
    before = _tree(legacy)

    destination = tmp_path / "migrated"
    result = _run(legacy, destination, _key(tmp_path), capsys=capsys)
    assert result["ok"]
    assert result["tracks"] == 2
    assert result["revisions"] == 3
    assert _tree(legacy) == before
    verify_backup(destination, key=FIXTURE_BACKUP_KEY, older_schema=True)

    with sqlite3.connect(destination / "realm.sqlite3") as connection:
        def read_revision(table, revision_id):
            payload, stored_digest = connection.execute(
                f"SELECT payload_json, content_digest FROM {table} WHERE id=?", (revision_id,)
            ).fetchone()
            payload = json.loads(payload)
            assert stored_digest == digest(payload)
            return payload, stored_digest

        migrated_internal, new_internal = read_revision("internal_timeline_revisions", internal_id)
        migrated_shot, new_shot = read_revision("shot_revisions", shot_revision_id)
        migrated_parent, new_parent = read_revision("parent_composition_revisions", parent_id)
        assert migrated_internal["tracks"] == [
            {"id": "source-plate", "kind": "visual", "status": "reference"},
            {"id": "picture", "kind": "visual", "status": "output"},
        ]
        assert migrated_shot == {**shot, "internal_timeline_content_digest": new_internal}
        expected_provenance = {"shot_revision_content_digest": new_shot,
                               "internal_timeline_content_digest": new_internal}
        assert migrated_parent == {**parent, "occurrences": [{**occurrence, "provenance": expected_provenance}]}
        assert json.loads(connection.execute(
            "SELECT provenance_json FROM composition_revision_occurrences WHERE parent_revision_id=?", (parent_id,)
        ).fetchone()[0]) == expected_provenance
        assert connection.execute(
            "SELECT dependency_kind, dependency_id, content_digest FROM composition_revision_dependencies "
            "WHERE parent_revision_id=? ORDER BY ordinal", (parent_id,)
        ).fetchall() == [("shot_revision", shot_revision_id, new_shot),
                         ("internal_timeline_revision", internal_id, new_internal)]
        dump = "\n".join(connection.iterdump())
    expected_digests = {old_internal: new_internal, old_shot: new_shot, old_parent: new_parent}
    assert result["digests"] == expected_digests
    assert all(old != new and old.removeprefix("sha256:") not in dump for old, new in expected_digests.items())
