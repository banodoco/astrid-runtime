"""Regenerate the committed schema-31 fixtures through ``migrate-track-status``.

Run from the repository root:  python tests/regenerate_track_status_fixtures.py

Every backup inside each ``tests/fixtures/precut-*-v31`` archive is passed to
the Runtime command ``migrate-track-status`` (timeline-track-status/v1) with
the public fixture key. A backup that stores no track ``role`` is refused by
the command and kept byte for byte. A converted backup replaces the original
and is re-authenticated by the command. A ``<name>-publications.json``
sidecar holds the receipts the API returned, which the stored receipts
duplicate, so its ``data``/``receipt.result`` are re-read from the converted
database. Nothing in an archive is edited by hand. Other sidecars, such as
``film-input.json`` (the original request bodies), are history and are kept.
Archives are repacked with their original member order and metadata.
"""

from __future__ import annotations

import gzip
import io
import json
import lzma
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tests"))
from precut_realm_fixture import FIXTURE_BACKUP_KEY  # noqa: E402

FIXTURES = REPO / "tests" / "fixtures"


def _run_command(backup: Path, destination: Path, key_path: Path) -> dict:
    realm_id = json.loads((backup / "manifest.json").read_text())["realm"]["id"]
    completed = subprocess.run(
        [sys.executable, "-m", "runtime_protocol", "migrate-track-status", "--backup", str(backup),
         "--destination", str(destination), "--key-path", str(key_path),
         "--confirm", f"MIGRATE TRACK STATUS {realm_id}"],
        cwd=REPO, capture_output=True, text=True, check=False,
    )
    lines = completed.stdout.strip().splitlines()
    if not lines:
        raise SystemExit(f"migrate-track-status printed nothing for {backup}: {completed.stderr}")
    return json.loads(lines[-1])


def _refresh_publications(sidecar: Path, database: Path) -> None:
    entries = json.loads(sidecar.read_text())
    connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    try:
        for entry in entries:
            receipt = entry["receipt"]
            row = connection.execute(
                "SELECT result_json FROM command_idempotency WHERE txn_id=? AND command_kind=? AND idempotency_key=?",
                (receipt["receipt_id"], receipt["command_kind"], receipt["idempotency_key"]),
            ).fetchone()
            if row is None:
                raise SystemExit(f"{sidecar.name}: receipt {receipt['receipt_id']} is not stored")
            result = json.loads(row[0])
            if entry["data"] != receipt["result"]:
                raise SystemExit(f"{sidecar.name}: data and receipt.result already differ")
            entry["data"] = result
            receipt["result"] = result
    finally:
        connection.close()
    sidecar.write_text(json.dumps(entries, indent=2) + "\n")


def _repack(archive: Path, members: list[tarfile.TarInfo], root: Path) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT if any(m.pax_headers for m in members) else tarfile.GNU_FORMAT) as tar:
        for member in members:
            path = root / member.name
            info = tarfile.TarInfo(member.name)
            for field in ("mode", "mtime", "uid", "gid", "uname", "gname", "type"):
                setattr(info, field, getattr(member, field))
            if member.isfile():
                data = path.read_bytes()
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                tar.addfile(info)
    raw = buffer.getvalue()
    if archive.name.endswith(".tar.gz"):
        out = io.BytesIO()
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as stream:
            stream.write(raw)
        archive.write_bytes(out.getvalue())
    elif archive.name.endswith(".tar.xz"):
        archive.write_bytes(lzma.compress(raw, format=lzma.FORMAT_XZ))
    else:
        raise SystemExit(f"unsupported archive: {archive}")


def regenerate(archive: Path, work: Path, key_path: Path) -> list[dict]:
    root = work / archive.name
    root.mkdir()
    with tarfile.open(archive) as tar:
        members = tar.getmembers()
        tar.extractall(root, filter="data")
    names = {member.name for member in members}
    results = []
    for manifest in sorted(root.glob("*/manifest.json")):
        backup = manifest.parent
        converted = work / f"{archive.name}-{backup.name}-converted"
        result = _run_command(backup, converted, key_path)
        if not result.get("ok"):
            error = result.get("error", {})
            if "nothing to migrate" in str(error.get("message", "")):
                continue
            raise SystemExit(f"{archive.name}/{backup.name}: {error}")
        produced = {str(path.relative_to(converted)) for path in converted.rglob("*") if path.is_file()}
        original = {str(path.relative_to(backup)) for path in backup.rglob("*") if path.is_file()}
        if produced != original:
            raise SystemExit(f"{archive.name}/{backup.name}: converted backup has a different file set")
        shutil.rmtree(backup)
        os.rename(converted, backup)
        sidecar = root / f"{backup.name}-publications.json"
        if sidecar.is_file():
            if sidecar.relative_to(root).as_posix() not in names:
                raise SystemExit(f"{sidecar} is not an archive member")
            _refresh_publications(sidecar, backup / "realm.sqlite3")
        results.append({"archive": archive.name, "backup": backup.name, **{
            key: result[key] for key in ("manifest_sha256", "source_manifest_sha256", "revisions", "tracks",
                                         "documents", "events", "rehashed_events", "receipts")}})
    if results:
        _repack(archive, members, root)
    return results


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="track-status-fixtures-") as temporary:
        work = Path(temporary)
        key_path = work / "fixture-backup-key"
        key_path.write_bytes(FIXTURE_BACKUP_KEY)
        os.chmod(key_path, 0o600)
        report = []
        for archive in sorted(FIXTURES.glob("precut-*v31.tar.*")):
            report.extend(regenerate(archive, work, key_path))
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
