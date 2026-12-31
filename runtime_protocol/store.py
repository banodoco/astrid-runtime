from __future__ import annotations

import json
import copy
import ctypes
import errno
import hashlib
import math
from .dirfd import filesystem as os
import re
import sqlite3
import shutil
import stat
import sys
import tempfile
import threading
import time
import uuid
import unicodedata
from collections import defaultdict, deque
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote

from . import platform
from . import cancellation
from .errors import CapabilityUnavailableError, ConflictError, IntegrityDeadlineExceeded, InvalidRequestError, LeaseError, NotFoundError, OwnerBusyError, RealmAdmissionError, ValidationError
from .canonical_schema import (CANONICAL_FORMAT_ID, CANONICAL_SCHEMA_SQL,
                               REQUIREMENTS_OPERATION_FORMAT_ID,
                               REQUIREMENTS_OPERATION_SCHEMA_SQL,
                               REQUIREMENTS_OPERATION_SCHEMA_VERSION,
                               REQUIREMENTS_OPERATION_TABLES)
from .cas import ContentAddressedStore
from .dirfd import remove_tree_at, open_directory_chain
from .snapshot_refs import check_working_copy_base, parent_revision_row, prepare_snapshot, publish_snapshot, rewrite_spec_snapshots, source_kind_of, validate_capture_scope, working_copy_binding
from .sqlite_uri import sqlite_file_uri
from .startup_timing import current_timing
from .storage import free_disk_floor_bytes
from .util import canonical_json, new_id, now
from .visual_seam import (
    admit_closure,
    clip_seconds as _visual_clip_seconds,
    load_closure,
    parent_clips,
    seconds as _visual_seconds,
)
from .visual_boundary import finite as _visual_finite, js_round as _visual_js_round
from .idempotency import command_result, compact_result, expired_result, EXPIRED, RESULT_WINDOW_SECONDS, IdempotencyWindowExpired

class _AdmissionSnapshotMoved(OSError):
    """A detached verification copy must be retried, not treated as corruption."""


REALM_SNAPSHOT_TEMP_PREFIXES = (
    "astrid-runtime-realm-preflight-",
    "astrid-upgrade-observation-",
)
# Short age floor only: it covers the gap between mkdtemp and taking the
# in-use lock below. Whether a copy is still in use is decided by that
# lock, never by age alone -- a long deep inspection holds its copy for
# far longer than any directory mtime stays fresh.
REALM_SNAPSHOT_STALE_SECONDS = 5 * 60
# Upper bound for a temporary output's per-output retention_seconds (ten
# years). Mirrored as `maximum` in contract/schemas/worker.json.
MAX_OUTPUT_RETENTION_SECONDS = 10 * 365 * 24 * 60 * 60
# Named by the storage refusal: the Agent command that lists failed/cancelled
# attempt scratch and removes it only with --yes (banodoco/astrid-dev#1475).
FAILED_ATTEMPT_RECLAIM_COMMAND = "astrid dev reclaim-attempts"
REALM_SNAPSHOT_LOCK_NAME = ".in-use"


def _probe_snapshot_lock(entry: Path) -> tuple[bool, int | None]:
    """Probe a snapshot copy's in-use lock without releasing it early.

    Returns ``(must_skip, descriptor)``. A missing lock file means a
    legacy copy left by code that held no lock, so it is sweepable
    with no descriptor. A lock file that cannot be opened safely (for
    example a symlink, opened with O_NOFOLLOW) or whose lock is held
    by a live holder means the directory must be skipped. When the
    lock is free the returned descriptor holds it; the caller keeps
    it through removal so no holder can take the lock mid-delete,
    then unlocks and closes it. The OS releases the lock when a
    holder process dies, so leftovers from killed inspections stay
    sweepable.
    """
    try:
        descriptor = os.open(
            entry / REALM_SNAPSHOT_LOCK_NAME,
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0),
        )
    except FileNotFoundError:
        return False, None
    except OSError:
        return True, None
    transferred = False
    try:
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                return True, None
        except OSError:
            return True, None
        try:
            platform.lock_file(descriptor, blocking=False)
        except (BlockingIOError, OSError):
            return True, None
        transferred = True
        return False, descriptor
    finally:
        if not transferred:
            os.close(descriptor)


def _remove_stale_realm_snapshot_dirs() -> None:
    """Sweep temp realm copies left behind by killed inspections.

    A preflight or observation killed mid-inspection cannot run its
    TemporaryDirectory cleanup, so each full realm copy would leak in the
    system temp dir forever. Only directories carrying one of our two
    prefixes, past the short age floor, and not holding the in-use lock
    are removed; fresher ones may still be between creation and locking.
    Best-effort: racing another sweep or a live cleanup is fine, and
    nothing outside the two prefixes is touched.
    """
    try:
        base = Path(tempfile.gettempdir())
        cutoff = time.time() - REALM_SNAPSHOT_STALE_SECONDS
        for prefix in REALM_SNAPSHOT_TEMP_PREFIXES:
            for entry in base.glob(prefix + "*"):
                try:
                    if entry.is_symlink() or not entry.is_dir():
                        continue
                    if entry.stat().st_mtime >= cutoff:
                        continue
                    must_skip, descriptor = _probe_snapshot_lock(entry)
                    if must_skip:
                        continue
                    try:
                        shutil.rmtree(entry, ignore_errors=True)
                    finally:
                        if descriptor is not None:
                            try:
                                platform.unlock_file(descriptor)
                            except OSError:
                                pass
                            finally:
                                os.close(descriptor)
                            if entry.exists():
                                shutil.rmtree(entry, ignore_errors=True)
                except OSError:
                    continue
    except OSError:
        pass


@contextmanager
def _realm_snapshot_directory(prefix: str):
    """Yield a locked temp dir for a detached realm copy.

    Stale leftovers are swept first. An exclusive lock on ``.in-use``
    inside the directory is held for the copy's whole lifetime, so a
    concurrent sweep skips this directory however long the inspection
    runs; the lock is
    released before the directory is removed.
    """
    _remove_stale_realm_snapshot_dirs()
    with tempfile.TemporaryDirectory(prefix=prefix) as temporary:
        descriptor = os.open(
            Path(temporary) / REALM_SNAPSHOT_LOCK_NAME,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        locked = False
        try:
            platform.lock_file(descriptor)
            locked = True
            yield Path(temporary)
        finally:
            try:
                if locked:
                    platform.unlock_file(descriptor)
            finally:
                os.close(descriptor)


SCHEMA_VERSION = 33
IDEMPOTENCY_RESULT_WINDOW_SECONDS = 24 * 60 * 60
IDEMPOTENCY_RESULT_MARKER = "__runtime_idempotency_result_expired_v1"
IDEMPOTENCY_RESULT_MARKER_PREFIX = '{"' + IDEMPOTENCY_RESULT_MARKER + '":'
SPEC_RETENTION_DAYS = 30

# D0-3 browser artifact format. These are file-format rules, independent of
# which packs the installer has selected. Only declared collections are read.
PACK_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
PACK_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
PACK_ASSET_MIMES = {
    ".js": "text/javascript", ".css": "text/css", ".png": "image/png",
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".svg": "image/svg+xml",
    ".webp": "image/webp", ".gif": "image/gif", ".woff": "font/woff",
    ".woff2": "font/woff2",
}


def pack_asset_path(value):
    """Require an unambiguous, portable, confined logical artifact name."""
    if (not isinstance(value, str) or not value
            or unicodedata.normalize("NFC", value) != value
            or any(ord(c) < 32 or ord(c) == 127 or c in '\\%?#:<>"|*' for c in value)):
        raise ValidationError("pack asset path must be a normalized confined UTF-8 name")
    try:
        value.encode("utf-8", "strict")
    except UnicodeError as exc:
        raise ValidationError("pack asset path must be valid UTF-8") from exc
    for part in value.split("/"):
        stem = part.split(".")[0].upper()
        if (part in ("", ".", "..") or part.endswith((".", " "))
                or stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
                or stem in {f"{kind}{n}" for kind in ("COM", "LPT") for n in "123456789¹²³"}):
            raise ValidationError("pack asset path contains an unsafe or aliased component")
    return value


def _pack_digest(value, field):
    if not isinstance(value, str) or not PACK_DIGEST_RE.fullmatch(value):
        raise ValidationError(f"pack admission {field} must be a full lowercase SHA-256")
    return value


def _pack_json_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValidationError("pack artifact manifest must contain canonical UTF-8 JSON") from exc


def validate_pack_artifact(record):
    """Validate an installer-owned admission; do not admit caller manifests."""
    manifest = record.get("artifactManifest")
    required = {"version", "packId", "sourceDigest", "digest", "graphIndexDigest",
                "toolchainDigest", "entry", "extensionManifest", "sharedModules", "files"}
    if not isinstance(manifest, dict) or set(manifest) != required:
        raise ValidationError("pack artifact manifest has missing or unsupported fields")
    if hashlib.sha256(_pack_json_bytes(manifest)).hexdigest() != record["artifactManifestDigest"]:
        raise ConflictError("pack artifact manifest hash differs from installed admission")
    if (type(manifest["version"]) is not int or manifest["version"] != 1
            or manifest["entry"] != "index.js"
            or any(manifest[key] != record[key] for key in ("packId", "sourceDigest", "digest"))):
        raise ConflictError("pack artifact identity differs from installed admission")
    for key in ("graphIndexDigest", "toolchainDigest"):
        _pack_digest(manifest[key], key)
    if not isinstance(manifest["extensionManifest"], dict) or not isinstance(manifest["sharedModules"], dict):
        raise ValidationError("pack artifact extensionManifest and sharedModules must be objects")
    for item in manifest["sharedModules"].values():
        if not isinstance(item, dict) or set(item) != {"url", "sha256", "version"}:
            raise ValidationError("pack artifact shared module lock is malformed")
        _pack_digest(item["sha256"], "shared module sha256")
        if not isinstance(item["version"], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", item["version"]):
            raise ValidationError("pack artifact shared module version must be pinned")
        url = item["url"]
        if not isinstance(url, str) or not url.startswith("/"):
            raise ValidationError("pack artifact shared module URL must be host-relative")
        pack_asset_path(url[1:])
    files = manifest["files"]
    if not isinstance(files, list) or not files:
        raise ValidationError("pack artifact files must be a nonempty sorted list")
    by_path, folded, graph = {}, set(), []
    for item in files:
        if not isinstance(item, dict) or set(item) != {"path", "disk", "sha256", "size", "mime"}:
            raise ValidationError("pack artifact file has missing or unsupported fields")
        name = pack_asset_path(item["path"])
        if name.casefold() in folded:
            raise ValidationError("pack artifact file paths collide")
        folded.add(name.casefold())
        by_path[name] = item
        expected_disk = (f'.build/{record["sourceDigest"]}.js' if name == "index.js"
                         else f'.build/{record["sourceDigest"]}/{name}')
        if item["disk"] != expected_disk:
            raise ValidationError("pack artifact disk path differs from the confined build layout", details={"path": name})
        _pack_digest(item["sha256"], f"file {name} sha256")
        if type(item["size"]) is not int or not 0 <= item["size"] <= (1 << 53) - 1:
            raise ValidationError("pack artifact file size must be a nonnegative safe integer", details={"path": name})
        expected_mime = PACK_ASSET_MIMES.get(Path(name).suffix.lower())
        if expected_mime is None or item["mime"] != expected_mime:
            raise ValidationError("pack artifact MIME differs from its supported file extension", details={"path": name})
        if name != "index.js":
            graph.append({"logical_path": name, "sha256": item["sha256"],
                          "size": item["size"], "mime": item["mime"]})
    if list(by_path) != sorted(by_path) or "index.js" not in by_path:
        raise ValidationError("pack artifact files must be sorted and include index.js")
    if by_path["index.js"]["sha256"] != record["digest"]:
        raise ConflictError("pack artifact entry hash differs from admitted bundle digest")
    if hashlib.sha256(_pack_json_bytes(graph)).hexdigest() != manifest["graphIndexDigest"]:
        raise ConflictError("pack artifact graph index hash differs from its file membership")
    return by_path


def _read_pack_json(directory_fd, name):
    """Read regular, no-follow installer metadata without a pathname reopen."""
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory_fd)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > 8 * 1024 * 1024:
            raise ValidationError("installed pack metadata must be a bounded regular JSON file")
        with os.fdopen(os.dup(fd), "rb") as stream:
            data = stream.read(8 * 1024 * 1024 + 1)
        after = os.fstat(fd)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or len(data) != before.st_size):
            raise ConflictError("installed pack metadata changed during admission")
    finally:
        os.close(fd)

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError(f"non-JSON number: {value}")

    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                           parse_constant=invalid_constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ValidationError("installed pack metadata must be unambiguous UTF-8 JSON") from exc
    return value, data


def selected_installed_pack_root(explicit=None):
    """The one installed-pack collection: admission and custody grants both derive from it.

    It is the Agent's `astrid packs install` target (Path.home()/"Astrid"/"packs")
    unless the host explicitly selects another. ASTRID_PACKS_PATH never selects it.
    """
    return Path(explicit).expanduser() if explicit is not None else Path.home() / "Astrid" / "packs"


class InstalledPackAdmissions:
    """Read M1's files in one declared installed collection, without writes.

    Missing admissions do not grant browser access (including ordinary Python
    packs and withdrawn/disabled admissions). Reserved installer directories
    are never installed packs. No environment, source tree or retired-folder
    discovery participates in this authority.
    """

    def __init__(self, root):
        root = Path(root).expanduser()
        if not root.is_absolute() or ".." in root.parts:
            raise ValidationError("installed pack collection must be an absolute folder")
        self.root = root

    def __call__(self, *, pack_id=None):
        collection_fd = None
        records, revision = [], 0
        try:
            try:
                collection_fd = open_directory_chain(self.root)
            except FileNotFoundError:
                return {"version": 1, "revision": 0, "packs": []}
            names = sorted(os.listdir(collection_fd))
            seen = set()
            for name in names:
                if name.startswith(".") or not PACK_ID_RE.fullmatch(name):
                    continue
                if name.casefold() in seen:
                    raise ConflictError("installed pack folder identities collide")
                seen.add(name.casefold())
                if pack_id is not None and name != pack_id:
                    continue
                pack_fd = build_fd = None
                try:
                    info = os.stat(name, dir_fd=collection_fd, follow_symlinks=False)
                    if not stat.S_ISDIR(info.st_mode):
                        if stat.S_ISLNK(info.st_mode):
                            raise ConflictError("installed pack folder must not be a symlink")
                        continue
                    pack_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=collection_fd)
                    try:
                        build_fd = os.open(".build", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=pack_fd)
                        admission, _bytes = _read_pack_json(build_fd, "admission.json")
                    except FileNotFoundError:
                        continue
                    required = {"version", "packId", "sourceDigest", "digest", "artifactManifestDigest",
                                "committedRevision", "transactionId"}
                    if (not isinstance(admission, dict) or set(admission) != required
                            or type(admission["version"]) is not int or admission["version"] != 1
                            or admission["packId"] != name
                            or type(admission["committedRevision"]) is not int
                            or not 0 <= admission["committedRevision"] <= (1 << 53) - 1
                            or not isinstance(admission["transactionId"], str)
                            or not admission["transactionId"] or len(admission["transactionId"]) > 256
                            or any(ord(c) < 32 or ord(c) == 127 for c in admission["transactionId"])):
                        raise ValidationError("installed pack admission fields or folder identity are invalid")
                    for key in ("sourceDigest", "digest", "artifactManifestDigest"):
                        _pack_digest(admission[key], key)
                    manifest, manifest_bytes = _read_pack_json(build_fd, f'{admission["sourceDigest"]}.artifact-manifest.json')
                    if (_pack_json_bytes(manifest) != manifest_bytes
                            or hashlib.sha256(manifest_bytes).hexdigest() != admission["artifactManifestDigest"]):
                        raise ConflictError("installed pack manifest bytes differ from canonical admission digest")
                    held = os.fstat(pack_fd)
                    records.append({key: admission[key] for key in ("packId", "sourceDigest", "digest", "artifactManifestDigest")} | {
                        "root": str(self.root / name), "artifactManifest": manifest, "enabled": True,
                        "rootIdentity": (held.st_dev, held.st_ino),
                    })
                    revision = max(revision, admission["committedRevision"])
                finally:
                    if build_fd is not None:
                        os.close(build_fd)
                    if pack_fd is not None:
                        os.close(pack_fd)
        except OSError as exc:
            raise ConflictError("installed pack admission files are unavailable or unsafe; restore the committed installer files") from exc
        finally:
            if collection_fd is not None:
                os.close(collection_fd)
        return {"version": 1, "revision": revision, "packs": records}


def read_pack_admissions(reader, *, pack_id=None):
    """Take one committed installer snapshot, never a second presence list.

    The composed reader owns atomicity with install/uninstall and returns
    {version:1, revision:int, packs:[{packId, sourceDigest, digest,
    artifactManifestDigest, root, artifactManifest, enabled}]}. A null manifest
    denotes an ordinary pack without browser assets. No RPC writes this data.
    """
    try:
        snapshot = (reader(pack_id=pack_id) if isinstance(reader, InstalledPackAdmissions)
                    else copy.deepcopy(reader()) if reader is not None
                    else {"version": 1, "revision": 0, "packs": []})
    except OSError as exc:
        raise ConflictError("installed pack admissions cannot be read; restore the committed installer record") from exc
    if (not isinstance(snapshot, dict) or set(snapshot) != {"version", "revision", "packs"}
            or type(snapshot["version"]) is not int or snapshot["version"] != 1
            or type(snapshot["revision"]) is not int or not 0 <= snapshot["revision"] <= (1 << 53) - 1
            or not isinstance(snapshot["packs"], list)):
        raise ValidationError("installed pack admission reader must return a version 1 committed snapshot")
    seen, admitted = set(), []
    for record in snapshot["packs"]:
        if not isinstance(record, dict):
            raise ValidationError("installed pack admission must be an object")
        record_id = record.get("packId")
        if not isinstance(record_id, str) or not PACK_ID_RE.fullmatch(record_id):
            raise ValidationError("installed pack admission packId is invalid")
        if record_id.casefold() in seen:
            raise ConflictError("installed pack admission ids collide")
        seen.add(record_id.casefold())
        if pack_id is not None and pack_id != record_id:
            continue
        if type(record.get("enabled")) is not bool:
            raise ValidationError("installed pack admission enabled must be boolean")
        if not record["enabled"] or record.get("artifactManifest") is None:
            continue
        fields = {"packId", "sourceDigest", "digest", "artifactManifestDigest", "root", "artifactManifest", "enabled"}
        if isinstance(reader, InstalledPackAdmissions):
            fields.add("rootIdentity")
        if set(record) != fields:
            raise ValidationError("installed browser pack admission has missing or unsupported fields")
        for key in ("sourceDigest", "digest", "artifactManifestDigest"):
            _pack_digest(record[key], key)
        root = record["root"]
        if not isinstance(root, str) or "\x00" in root or not Path(root).is_absolute() or str(Path(root)) != root or ".." in Path(root).parts:
            raise ValidationError("installed pack admission root must be an absolute canonical folder")
        record["files"] = validate_pack_artifact(record)
        admitted.append(record)
    return snapshot["revision"], sorted(admitted, key=lambda item: item["packId"])


def _local_realm_root(root: str | Path) -> Path:
    root = Path(root).expanduser()
    try:
        if platform.is_remote_filesystem(root):
            raise RealmAdmissionError("realm storage must use a local filesystem; network realm roots are not supported")
        return root.resolve()
    except OSError as exc:
        raise RealmAdmissionError("realm storage filesystem could not be verified as local") from exc


def configured_spec_retention_days() -> int:
    try:
        days = int(os.environ.get("ASTRID_RUNTIME_SPEC_RETENTION_DAYS", str(SPEC_RETENTION_DAYS)))
    except ValueError as exc:
        raise ValidationError("ASTRID_RUNTIME_SPEC_RETENTION_DAYS must be an integer") from exc
    if days < 2:
        raise ValidationError("ASTRID_RUNTIME_SPEC_RETENTION_DAYS must be at least 2")
    return days


_REMOTION_ALPHA_PIXEL_FORMATS = frozenset({"yuva444p10le", "yuva444p12le"})


def _managed_render_uses_alpha(config, profile):
    metadata = config.get("metadata") if isinstance(config, dict) else None
    layer = metadata.get("astrid_layer") if isinstance(metadata, dict) else None
    if isinstance(layer, dict) and layer.get("alpha") is True:
        return True
    pixel_format = profile.get("pixel_format") if isinstance(profile, dict) else None
    return isinstance(pixel_format, str) and pixel_format.lower() in _REMOTION_ALPHA_PIXEL_FORMATS


def retire_terminal_specs(connection: sqlite3.Connection, *, retention_days: int | None = None):
    """Keep terminal summaries while releasing payloads beyond the replay window."""
    if retention_days is None:
        retention_days = configured_spec_retention_days()
    if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 2:
        raise ValidationError("retention_days must be an integer of at least 2")
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat(timespec="milliseconds")
    replay_cutoff = (datetime.now(timezone.utc) - timedelta(seconds=IDEMPOTENCY_RESULT_WINDOW_SECONDS)).isoformat(timespec="milliseconds")
    retired_tasks = connection.execute(
        "UPDATE tasks SET spec_digest=NULL, expected_effect_json=NULL, execution_request_json=NULL "
        "WHERE spec_digest IS NOT NULL AND status IN ('completed','failed','cancelled') AND updated_at < ? "
        "AND run_id IN (SELECT r.id FROM runs r WHERE r.status IN ('completed','failed','cancelled') "
        "AND r.updated_at < ? AND NOT EXISTS (SELECT 1 FROM command_idempotency c "
        "WHERE c.command_kind='task.create' AND c.aggregate_id=COALESCE(r.project_id,'unscoped') "
        "AND c.idempotency_key=r.idempotency_key AND c.created_at >= ?)) "
        "AND id NOT IN (SELECT d.predecessor_task_id FROM task_dependencies d "
        "JOIN tasks active ON active.id=d.continuation_task_id "
        "WHERE active.status NOT IN ('completed','failed','cancelled'))",
        (cutoff, cutoff, replay_cutoff),
    ).rowcount
    retired_runs = connection.execute(
        "UPDATE runs SET spec_digest=NULL WHERE spec_digest IS NOT NULL "
        "AND status IN ('completed','failed','cancelled') AND updated_at < ? "
        "AND id NOT IN (SELECT run_id FROM tasks WHERE spec_digest IS NOT NULL)",
        (cutoff,),
    ).rowcount
    removed_specs = connection.execute(
        "DELETE FROM task_specs WHERE digest NOT IN "
        "(SELECT spec_digest FROM tasks WHERE spec_digest IS NOT NULL "
        "UNION SELECT spec_digest FROM runs WHERE spec_digest IS NOT NULL)"
    ).rowcount
    return {"retired_tasks": retired_tasks, "retired_runs": retired_runs,
            "removed_specs": removed_specs, "retention_days": retention_days}


# Which ledger rows may have their replay result replaced by a hash once the replay window has
# passed: never bulk-ingest results, never the admission of a task that is still live, and a
# publication only when it carries the dependency evidence expired_publication_result keeps.
# Shared by the online prune and offline compaction so the two can't drift apart.
EXPIRABLE_RESULT_SQL = (
    "command_kind NOT IN ('object.ingest','media.import','timeline.commit') "
    "AND NOT (command_kind='task.create' AND primary_stream_id IN "
    "(SELECT run_id FROM tasks WHERE status IN ('queued','running','cancel_requested'))) "
    "AND (command_kind <> 'parent_composition.publish' "
    "OR json_type(result_json, '$.dependency_manifest') = 'object') "
)


def _scoped_expirable_result_sql(project_id):
    """Limit an online sweep to receipts owned by one project.

    The receipt ledger intentionally has no second ownership index.  Project
    identity is already part of the recorded result or can be resolved from
    its existing stream references, so a timeline-scoped mutation can
    sweep its own stale bodies without rewriting another project's receipt.
    """
    return (
        " AND ("
        "json_extract(c.result_json, '$.project_id') = ? "
        "OR json_extract(c.result_json, '$.project.id') = ? "
        "OR (c.command_kind IN ('project.create','project.update') AND c.aggregate_id = ?) "
        "OR c.primary_stream_id IN (SELECT id FROM runs WHERE project_id=?) "
        "OR c.primary_stream_id IN (SELECT id FROM timelines WHERE project_id=?) "
        ")"
    ), (project_id,) * 5


def expired_command_result(result_json):
    return canonical_json({IDEMPOTENCY_RESULT_MARKER: hashlib.sha256(result_json.encode()).hexdigest()})


def expired_publication_result(result_json):
    """Retain the publication witness after its response replay expires."""
    result = json.loads(result_json)
    if not isinstance(result, dict) or not isinstance(result.get("dependency_manifest"), dict):
        raise ValidationError("parent publication result lacks dependency evidence")
    return canonical_json({
        IDEMPOTENCY_RESULT_MARKER: hashlib.sha256(result_json.encode()).hexdigest(),
        "project_id": result.get("project_id"),
        "timeline_id": result.get("timeline_id"),
        "parent_revision_id": result.get("parent_revision_id"),
        "content_digest": result.get("content_digest"),
        "event_id": result.get("event_id"),
        "created_at": result.get("created_at"),
        "dependency_manifest_sha256": hashlib.sha256(
            canonical_json(result["dependency_manifest"]).encode()
        ).hexdigest(),
    })


LEASE_SECONDS = 30
# Hard Runtime bounds survive lease renewal, explicit retry and owner restart:
# both are measured against the existing immutable admission/attempt facts.
MAX_TASK_ATTEMPTS = 3
TASK_DEADLINE_SECONDS = 24 * 60 * 60
EXECUTOR_LIVENESS_SECONDS = 90
REALM_ADMISSION_TIMEOUT_SECONDS = 5.0
_ADMISSION_STATE = "admission-state.json"
OBJECT_ID_RE = re.compile(r"^(?:sha256:)?([0-9a-f]{64})$")
# JSON clients (including TypeScript) must be able to preserve the exact byte
# count used in the admission hash.  Stay within IEEE-754's safe integer range.
MAX_STORAGE_ESTIMATE_BYTES = (1 << 53) - 1
GENERATION_INTENT_STORAGE_KEY = "__runtime_generation_intent"
LEGACY_GENERATION_INTENT_STORAGE_KEY = "generation_intent"
THUMBNAIL_RECIPE_VERSION = 1
# Remotion creates a webpack/Chromium workspace in addition to the
# Runtime-owned materialization and encoded output.
_REMOTION_RUNTIME_WORKSPACE_BYTES = 128 * 1024 * 1024
# Expected usage with a modest allowance for content-dependent sizes.
_MANAGED_RENDER_STORAGE_SAFETY_FACTOR = 1.10
FACT_EXACT_KEYS = frozenset({
    "interpreter", "runtime_lock", "engine_lock", "model_digest",
    "custom_node_digest", "driver", "root", "port",
})
FACT_MINIMUM_KEYS = frozenset({"vram_bytes", "scratch_bytes"})
# Admission checks the complete canonical shape against an isolated snapshot.
# This list is the canonical contract and is intentionally independent of
# any historical schema artifacts:
# an existing database must already have this shape and is never upgraded on
# open or verify.
REQUIRED_SCHEMA_COLUMNS = {
    "attempts": frozenset("id task_id lease_id fence executor_id lease_expires_at settled runtime_epoch recovery_nonce recovery_nonce_expires_at recovery_nonce_used".split()),
    "capabilities": frozenset("id definition_digest status required_resource_keys_json estimated_scratch_bytes estimated_output_bytes unavailable_reason created_at updated_at".split()),
    "command_idempotency": frozenset("command_kind aggregate_id idempotency_key request_hash result_json created_at txn_id primary_stream_id resulting_stream_seq first_project_seq last_project_seq event_ids_json".split()),
    "continuation_admissions": frozenset("continuation_task_id dependency_snapshot_json admitted_at".split()),
    "events": frozenset("id run_id task_id kind payload_json previous_hash event_hash created_at".split()),
    "execution_bindings": frozenset("binding_id task_id run_id attempt_id lease_id fence executor_id session_id runtime_epoch capability_id profile_revision profile_digest release_digest target_kind target_id provider_account_ref pod_id storage_json mounts_json resolved_target_json status created_at updated_at".split()),
    "executors": frozenset("id max_concurrency resource_keys_json capabilities_json protocol created_at runtime_epoch readiness readiness_reason last_seen_at source_digest dependency_digest source_epoch".split()),
    "generation_variants": frozenset("id generation_id object_id variant_type metadata_json thumbnail_object_id thumbnail_source_object_id thumbnail_recipe_version viewed_at created_at".split()),
    "generations": frozenset("id project_id source_task_id type status metadata_json version created_at updated_at".split()),
    "media_references": frozenset("id reference_id media_id role ordinal is_primary metadata_json created_at".split()),
    "media_relations": frozenset("project_id from_digest to_digest kind ordinal metadata_json created_at".split()),
    "managed_output_associations": frozenset("association_id task_id attempt_id project_id output_port group_key generation_id variant_key object_digest manifest_digest size filename media_type ordinal role producer_json provenance_json durability regeneration_json coverage_json created_at".split()),
    "managed_output_lifecycle": frozenset("association_id state version expires_at pinned_at lease_id lease_owner lease_expires_at updated_at created_at".split()),
    "internal_timeline_revisions": frozenset("id project_id timeline_id payload_json content_digest created_at".split()),
    "shot_revisions": frozenset("id project_id shot_id internal_timeline_revision_id payload_json content_digest created_at".split()),
    "parent_composition_revisions": frozenset("id project_id timeline_id payload_json content_digest commit_manifest_json created_at".split()),
    "timeline_commit_history": frozenset("publication_id project_id timeline_id revision_id previous_publication_id previous_revision_id intent records_json metadata_json provider_version compiler_version publisher project_seq".split()),
    "timeline_document_input_contents": frozenset("content_digest content_json content_size created_at".split()),
    "timeline_document_input_bindings": frozenset("project_id document_id document_version content_digest kind document_created_at document_updated_at source_media_id source_id retained_at".split()),
    "timeline_document_input_links": frozenset("project_id timeline_id publication_id revision_id ordinal dependency_kind document_id document_version content_digest linked_at".split()),
    "shot_revision_heads": frozenset("shot_id project_id revision_id updated_at".split()),
    "parent_composition_heads": frozenset("timeline_id project_id revision_id publication_id updated_at".split()),
    "composition_revision_occurrences": frozenset("parent_revision_id occurrence_id ordinal project_id shot_id shot_revision_id placement_json source_offset_json duration_ms speed_json track transform_json gain muted provenance_json".split()),
    "composition_revision_dependencies": frozenset("parent_revision_id dependency_kind dependency_id content_digest ordinal".split()),
    "objects": frozenset("digest size media_type original_name created_at".split()),
    "user_app_state": frozenset({"actor_id", "key", "content_json", "version", "created_at", "updated_at"}),
    "user_preferences": frozenset("actor_id id content version created_at updated_at".split()),
    "project_documents": frozenset("id project_id kind content_json version created_at updated_at".split()),
    "project_document_owners": frozenset("document_id project_id realm_id actor_id".split()),
    "project_objects": frozenset("project_id digest relation created_at".split()),
    "project_references": frozenset("id project_id kind name description metadata_json version created_at updated_at archived_at".split()),
    "project_selections": frozenset("actor_id scope project_id updated_at".split()),
    "project_sequences": frozenset("project_id next_seq".split()),
    "project_shots": frozenset("id project_id name metadata_json version created_at updated_at archived_at".split()),
    "projects": frozenset("id realm_id slug name metadata_json version created_at updated_at idempotency_key".split()),
    "realm": frozenset("id display_name created_at updated_at".split()),
    "realm_lifecycle": frozenset("realm_id state tombstoned_at reason version".split()),
    "recovery_checkpoints": frozenset("id attempt_id task_id executor_id runtime_epoch lease_id fence nonce checkpoint_path checkpoint_digest checkpoint_size state recovery_receipt_json created_at updated_at".split()),
    "reference_links": frozenset("from_reference_id to_reference_id kind metadata_json created_at".split()),
    "reservations": frozenset("task_id resource_key lease_token created_at released_at executor_id fence lease_expires_at runtime_epoch".split()),
    "runs": frozenset("id project_id capability spec_digest status idempotency_key created_at updated_at".split()),
    "runtime_lifecycle": frozenset("id runtime_epoch boot_id previous_boot_id started_at recovered_task_count".split()),
    "shot_items": frozenset("id shot_id media_id sort_key source_frame metadata_json created_at".split()),
    "shot_text_binding_events": frozenset("event_id binding_id project_id seq kind payload_json previous_hash event_hash created_at".split()),
    "shot_text_bindings": frozenset("id project_id shot_id kind slot media_digest event_stream_id head_seq created_at updated_at".split()),
    "task_dependencies": frozenset("continuation_task_id predecessor_task_id ordinal".split()),
    "tasks": frozenset("id run_id capability spec_digest status lease_token executor_id attempt expected_effect_json result_json created_at updated_at capability_digest waiting_reason lease_expires_at lease_fence attempt_id runtime_epoch execution_request_json".split()),
    "task_specs": frozenset("digest body_json created_at".split()),
    "timeline_events": frozenset("id timeline_id kind payload_json previous_hash event_hash created_at".split()),
    "timeline_reference_state": frozenset("id version archived_at".split()),
    "timeline_references": frozenset("id timeline_id object_id role".split()),
    "timeline_render_publications": frozenset("authoring_task_id attempt_id fence runtime_epoch request_hash prepared_json state timeline_id timeline_version render_task_id render_run_id result_json created_at updated_at".split()),
    "timeline_revisions": frozenset("id timeline_id version shots_json references_json created_at".split()),
    "timeline_shot_state": frozenset("id version archived_at".split()),
    "timeline_shots": frozenset("id timeline_id start_ms duration_ms reference_ids_json".split()),
    "timelines": frozenset("id project_id version name created_at archived_at".split()),
    "runtime_schema": frozenset("id format_id version created_at".split()),
}
REQUIRED_SCHEMA_TABLES = frozenset(REQUIRED_SCHEMA_COLUMNS)
_REALM_METADATA_TABLES = frozenset({"runtime_schema", "realm_lifecycle", "runtime_lifecycle"})


def normalize_execution_facts(value, *, field="execution facts"):
    """Validate the small engine-neutral required/verified-facts contract."""
    if not isinstance(value, dict):
        raise ValidationError(f"{field} must be an object")
    unknown = set(value) - {"exact", "minimum"}
    if unknown:
        raise ValidationError(f"{field} contains unsupported fields", details={"fields": sorted(unknown)})
    exact = value.get("exact", {})
    minimum = value.get("minimum", {})
    if not isinstance(exact, dict) or not isinstance(minimum, dict):
        raise ValidationError(f"{field}.exact and {field}.minimum must be objects")
    unknown_exact = set(exact) - FACT_EXACT_KEYS
    if unknown_exact:
        raise ValidationError(f"{field}.exact contains unsupported facts", details={"facts": sorted(unknown_exact)})
    unknown_minimum = set(minimum) - FACT_MINIMUM_KEYS
    if unknown_minimum:
        raise ValidationError(f"{field}.minimum contains unsupported facts", details={"facts": sorted(unknown_minimum)})
    normalized_exact = {}
    for key, fact in exact.items():
        if key == "port":
            if isinstance(fact, bool) or not isinstance(fact, (str, int)) or not fact:
                raise ValidationError(f"{field}.exact.port must be a non-empty string or integer")
            if isinstance(fact, int) and not 0 <= fact <= 65535:
                raise ValidationError(f"{field}.exact.port is out of range")
        elif not isinstance(fact, str) or not fact:
            raise ValidationError(f"{field}.exact.{key} must be a non-empty string")
        normalized_exact[key] = fact
    normalized_minimum = {}
    for key, fact in minimum.items():
        if isinstance(fact, bool) or not isinstance(fact, int):
            raise ValidationError(f"{field}.minimum.{key} must be an integer")
        if fact < 0 or fact > MAX_STORAGE_ESTIMATE_BYTES:
            raise ValidationError(f"{field}.minimum.{key} is out of range")
        normalized_minimum[key] = fact
    return {"exact": normalized_exact, "minimum": normalized_minimum}


def public_task_spec(spec):
    """Split internal generation intent from the public task spec."""
    public = dict(spec or {})
    # v26 is the first-class execution-request authority.  Rows written by
    # the short-lived pre-correction shape may still carry the request in the
    # outer runtime spec; it is a bounded read-compatibility key and never a
    # public spec field.
    public.pop("execution_request", None)
    public.pop("_runtime_reuse_toolchain", None)
    public.pop("_runtime_render_admission", None)
    intent = public.pop(GENERATION_INTENT_STORAGE_KEY, None)
    if intent is None and LEGACY_GENERATION_INTENT_STORAGE_KEY in public:
        intent = public.pop(LEGACY_GENERATION_INTENT_STORAGE_KEY)
    else:
        public.pop(LEGACY_GENERATION_INTENT_STORAGE_KEY, None)
    return public, intent


def canonical_task_spec_for_compare(spec):
    """Canonicalize legacy/current intent storage for idempotency comparison."""
    public, intent = public_task_spec(spec)
    if intent is not None:
        public[GENERATION_INTENT_STORAGE_KEY] = intent
    return public


def legacy_execution_request_from_spec(spec):
    """Read only the inventoried pre-correction outer-spec request shape."""
    if not isinstance(spec, dict) or "execution_request" not in spec:
        return None
    value = spec.get("execution_request")
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValidationError("legacy execution_request row is malformed")
    return value


def _normalize_execution_target(value):
    if not isinstance(value, dict):
        raise ValidationError("execution_request.target must be an object")
    target = json.loads(canonical_json(value))
    kind = target.get("kind")
    if kind not in {"default", "profile", "machine", "runpod"}:
        raise ValidationError("execution_request.target.kind is unsupported")
    common = {"kind", "profile_revision", "profile_digest", "release_digest", "storage", "mounts"}
    if kind == "runpod":
        if set(target) - common - {"pod_id", "provider_account_ref"}:
            raise ValidationError("runpod execution target contains unsupported identity fields")
        if not isinstance(target.get("pod_id"), str) or not target["pod_id"]:
            raise ValidationError("execution_request.target.pod_id is required")
        if not isinstance(target.get("provider_account_ref"), str) or not target["provider_account_ref"]:
            raise ValidationError("execution_request.target.provider_account_ref is required")
    elif kind == "profile":
        if set(target) - common - {"id", "profile_alias"}:
            raise ValidationError("profile execution target contains unsupported identity fields")
        if "id" in target and "profile_alias" in target and target["id"] != target["profile_alias"]:
            raise ValidationError("profile execution target id and profile_alias conflict")
        identifier = target.get("id", target.get("profile_alias"))
        if not isinstance(identifier, str) or not identifier:
            raise ValidationError("execution_request.target profile id is required")
        target["id"] = identifier
        target.pop("profile_alias", None)
    elif kind == "machine":
        if set(target) - common - {"id", "machine_id"}:
            raise ValidationError("machine execution target contains unsupported identity fields")
        if "id" in target and "machine_id" in target and target["id"] != target["machine_id"]:
            raise ValidationError("machine execution target id and machine_id conflict")
        identifier = target.get("id", target.get("machine_id"))
        if not isinstance(identifier, str) or not identifier:
            raise ValidationError("execution_request.target machine id is required")
        target["id"] = identifier
        target.pop("machine_id", None)
    elif set(target) != {"kind"}:
        raise ValidationError("default execution target cannot carry placement identity")
    return target


def normalize_verified_execution_placement(value):
    """Validate actual placement supplied by authenticated worker identity.

    The request/claim target is only a selector.  Actual placement is trusted
    only when the HTTP credential metadata attests it, including a stable
    executor incarnation so a restarted worker cannot inherit an old lease.
    """
    if not isinstance(value, dict) or set(value) != {
        "actual", "verification", "executor_incarnation",
    }:
        raise ValidationError(
            "trusted execution_binding must contain actual, verification, and executor_incarnation"
        )
    actual = _normalize_execution_target(value.get("actual"))
    if actual["kind"] == "default":
        raise ValidationError("execution_binding.actual.kind cannot be default")
    verification = value.get("verification")
    if not isinstance(verification, dict) or set(verification) != {
        "method", "evidence_digest", "verified",
    }:
        raise ValidationError("execution_binding.verification has an invalid shape")
    if verification.get("method") != "credential_claim" or verification.get("verified") is not True:
        raise ValidationError("execution binding placement is not verified by a credential claim")
    digest = verification.get("evidence_digest")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValidationError("execution_binding.verification.evidence_digest is invalid")
    incarnation = value.get("executor_incarnation")
    if not isinstance(incarnation, str) or not incarnation.strip() or len(incarnation) > 256:
        raise ValidationError("execution_binding.executor_incarnation must be a non-empty string")
    return {
        "actual": actual,
        "verification": {
            "method": "credential_claim",
            "evidence_digest": digest,
            "verified": True,
        },
        "executor_incarnation": incarnation.strip(),
    }


def execution_placement_matches(selected, placement):
    """Return whether verified actual placement satisfies a target selector."""
    if not isinstance(selected, dict) or not isinstance(placement, dict):
        return False
    verification = placement.get("verification")
    if not isinstance(verification, dict) or verification.get("verified") is not True:
        return False
    actual = placement.get("actual")
    if not isinstance(actual, dict):
        return False
    if selected.get("kind") != "default" and selected.get("kind") != actual.get("kind"):
        return False
    identity_fields = {
        "default": (),
        "profile": ("id",),
        "machine": ("id",),
        "runpod": ("pod_id", "provider_account_ref"),
    }.get(selected.get("kind"), ())
    for field in identity_fields:
        if selected.get(field) != actual.get(field):
            return False
    for field in (
        "profile_revision", "profile_digest", "release_digest", "storage", "mounts",
    ):
        if field in selected and selected[field] != actual.get(field):
            return False
    return True


def _normalize_execution_request(value, input_object_ids):
    """Validate the Runtime-owned targeted admission envelope.

    This intentionally validates only the scheduler-facing portion of the
    product stencil. Creative fields remain opaque to Runtime, but target
    identity, caller binding material, and the ordered CAS mirror are not.
    """
    if not isinstance(value, dict):
        raise ValidationError("execution_request must be an object")
    if "execution_binding" in value:
        raise ValidationError("caller-supplied execution_binding is not accepted")
    request = json.loads(canonical_json(value))
    request["target"] = _normalize_execution_target(request.get("target"))
    if "remote_activation_required" in request:
        if not isinstance(request["remote_activation_required"], bool):
            raise ValidationError("execution_request.remote_activation_required must be a boolean")
        if request["remote_activation_required"] and request["target"]["kind"] != "runpod":
            raise ValidationError("remote activation requires a RunPod execution target")
    if "inputs" in request:
        inputs = request["inputs"]
        if not isinstance(inputs, list):
            raise ValidationError("execution_request.inputs must be a list")
        declared = []
        names = set()
        for index, item in enumerate(inputs):
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
                raise ValidationError("execution_request.inputs entries must contain a name", details={"index": index})
            if item["name"] in names:
                raise ValidationError("execution_request.inputs contains duplicate names", details={"name": item["name"]})
            names.add(item["name"])
            object_id = item.get("object_id")
            match = OBJECT_ID_RE.fullmatch(object_id) if isinstance(object_id, str) else None
            if not match:
                raise ValidationError("execution_request.inputs.object_id must be a sha256 object ID", details={"index": index})
            declared.append("sha256:" + match.group(1))
        supplied = list(input_object_ids or [])
        supplied_normalized = []
        for index, object_id in enumerate(supplied):
            match = OBJECT_ID_RE.fullmatch(object_id) if isinstance(object_id, str) else None
            if not match:
                raise ValidationError("input_object_ids must contain sha256 object IDs", details={"index": index})
            supplied_normalized.append("sha256:" + match.group(1))
        if len(set(declared)) != len(declared):
            raise ValidationError("execution_request.inputs contains duplicate object IDs")
        if len(set(supplied_normalized)) != len(supplied_normalized):
            raise ValidationError("input_object_ids contains duplicate object IDs")
        if supplied_normalized != declared:
            raise ValidationError(
                "input_object_ids must exactly mirror execution_request.inputs in order",
                details={"expected": declared, "actual": supplied_normalized},
            )
    return request


def task_spec_for_request_hash(spec):
    """Keep the pre-fix request hash stable across the storage-key change."""
    public, intent = public_task_spec(spec)
    if intent is not None:
        public[LEGACY_GENERATION_INTENT_STORAGE_KEY] = intent
    return public


def execution_facts_match(required, verified):
    """Return whether verified facts satisfy every task-selected fact."""
    required = normalize_execution_facts(required, field="required_facts")
    verified = normalize_execution_facts(verified, field="verified_facts")
    verified_exact = verified["exact"]
    for key, expected in required["exact"].items():
        if key not in verified_exact or verified_exact[key] != expected:
            return False
    verified_minimum = verified["minimum"]
    for key, expected in required["minimum"].items():
        if key not in verified_minimum or verified_minimum[key] < expected:
            return False
    return True


@contextmanager
def realm_admission_fence(root, *, blocking=True):
    """Retain directory custody across moves without opening any descendants.

    A replacement may lend the descriptor to startup while retaining the fence
    until startup succeeds or rollback finishes. The borrower never releases it.
    """
    descriptor = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    locked = False
    try:
        platform.lock_file(descriptor, blocking=blocking)
        locked = True
        held = os.fstat(descriptor)
        current = os.stat(root, follow_symlinks=False)
        if not stat.S_ISDIR(current.st_mode) or (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino):
            raise RealmAdmissionError("admission fence does not match realm root")
        yield descriptor
    finally:
        try:
            if locked:
                platform.unlock_file(descriptor)
        finally:
            os.close(descriptor)


class RealmStore:
    """The sole durable writer for one realm.

    A daemon holds ``owner.lock`` for its lifetime.  The connection is
    private to this object and every mutating operation runs under the
    process lock and a SQLite transaction.
    """

    def _store_spec(self, spec):
        body = canonical_json(spec)
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        self.conn.execute(
            "INSERT OR IGNORE INTO task_specs(digest, body_json, created_at) VALUES (?, ?, ?)",
            (digest, body, now()),
        )
        return digest

    def _publish_spec_snapshot(self, snapshot, provenance, project_id):
        """Publish one exact projected document and pin its revision provenance."""
        return publish_snapshot(self.conn, self.cas_root, self.staging_root,
                                snapshot, provenance, project_id)

    def _validate_spec_snapshot_refs(self, spec, project_id, *, prepared=None, capture_validator=None):
        prepared = prepared or {}
        inner = spec.get("spec") if isinstance(spec.get("spec"), dict) else spec
        locations = (inner, inner.get("inputs") if isinstance(inner.get("inputs"), dict) else {})
        refs = [location["timeline_snapshot_ref"] for location in locations
                if isinstance(location.get("timeline_snapshot_ref"), dict)]
        context = inner.get("authority_context") if isinstance(inner.get("authority_context"), dict) else {}
        if not context and isinstance(spec.get("authority_context"), dict):
            context = spec["authority_context"]
        capture_refs = [context[key] for key in
                    ("filmstrip_snapshot_ref", "input_snapshot_ref", "capture_snapshot_ref")
                    if isinstance(context.get(key), dict)]
        refs.extend(capture_refs)
        ids = []
        for ref in refs:
            digest = ref.get("digest")
            if (not isinstance(digest, str) or OBJECT_ID_RE.fullmatch(digest) is None
                    or ref.get("project_id") not in (None, project_id)):
                raise ValidationError("timeline snapshot reference has an invalid digest or project")
            bare = OBJECT_ID_RE.fullmatch(digest).group(1)
            object_row = self.conn.execute("SELECT size FROM objects WHERE digest=?", (bare,)).fetchone()
            try:
                intact = object_row is not None and self._cas_digest(bare) == bare
            except (FileNotFoundError, OSError):
                intact = False
            if not intact and (digest not in prepared or object_row is not None):
                raise NotFoundError("timeline snapshot reference object is missing or corrupt")
            if digest not in prepared and project_id is not None and self.conn.execute(
                "SELECT 1 FROM project_objects WHERE project_id=? AND digest=? AND relation='managed'",
                (project_id, bare),
            ).fetchone() is None:
                raise ConflictError("timeline snapshot reference is outside the task project")
            revision_id = ref.get("revision_id")
            source_kind = source_kind_of(ref)
            snapshot = None
            if ref in capture_refs or source_kind == "working_copy":
                try:
                    snapshot = (prepared[digest] if digest in prepared else
                                json.loads(ContentAddressedStore(self.cas_root).read(bare)))
                except (OSError, ValueError, TypeError) as exc:
                    raise ValidationError("capture snapshot object is malformed") from exc
                if ref in capture_refs:
                    validate_capture_scope(snapshot, ref, context)
            if source_kind == "working_copy":
                binding = working_copy_binding(snapshot, revision_id) if isinstance(snapshot, dict) else None
                if binding is None or binding != ref.get("working_copy") or ref.get("revision_digest") != binding["candidate_digest"]:
                    raise ValidationError("working-copy snapshot binding differs from CAS content")
                check_working_copy_base(self.conn, binding, project_id, ref.get("timeline_id"))
            elif source_kind not in {"revision", "cas"}:
                raise ValidationError("timeline snapshot reference source kind is invalid")
            elif revision_id is not None:
                revision = parent_revision_row(self.conn, revision_id, project_id, ref.get("timeline_id"))
                if revision is None or revision[0] != ref.get("revision_digest"):
                    raise NotFoundError("timeline snapshot reference parent revision is missing or changed")
            if ref in capture_refs and capture_validator is not None:
                capture_validator(snapshot, ref)
            ids.append(digest)
        return ids

    def _admitted_spec_replay(self, project_id, idempotency_key, spec):
        """Whether this idempotency key already admitted exactly this spec."""
        if not idempotency_key:
            return False
        old = self.conn.execute(
            "SELECT * FROM runs WHERE project_id IS ? AND idempotency_key=?", (project_id, idempotency_key),
        ).fetchone()
        if old is None or old["spec_digest"] is None:
            return False
        return (canonical_json(canonical_task_spec_for_compare(self._spec(old)))
                == canonical_json(canonical_task_spec_for_compare(spec)))

    def _load_spec(self, digest):
        if digest is None:
            return {}
        row = self.conn.execute("SELECT body_json FROM task_specs WHERE digest=?", (digest,)).fetchone()
        if row is None or hashlib.sha256(row[0].encode("utf-8")).hexdigest() != digest:
            raise ValidationError("task spec reference is missing or corrupt")
        return json.loads(row[0])

    def _spec(self, row):
        return self._load_spec(row["spec_digest"])

    @classmethod
    def initialize(cls, root: str | Path, *, display_name: str = "Workspace", realm_id: str | None = None):
        """Explicitly create and verify one fresh canonical realm.

        Normal open never creates a root, schema, identity, lock directory, or
        CAS directory.  Creation is a separate operation so a missing path is
        an admission failure rather than an implicit bootstrap.
        """
        root = _local_realm_root(root)
        # Validate the complete identity before touching the requested root.
        # Creation is a sibling build followed by one directory publication;
        # the final name must never expose the schema without its identity.
        if not isinstance(display_name, str) or not display_name.strip():
            raise ValidationError("fresh realm identity is invalid")
        rid = str(realm_id or new_id())
        if not rid.strip():
            raise ValidationError("fresh realm identity is invalid")
        if root.exists():
            if root.is_symlink() or not root.is_dir():
                raise RealmAdmissionError("fresh realm root is not a directory")
            if any(root.iterdir()):
                raise RealmAdmissionError("fresh realm root must be absent or empty")
        else:
            root.parent.mkdir(parents=True, exist_ok=True)
        staged_root = Path(tempfile.mkdtemp(prefix=f".{root.name}.create-", dir=str(root.parent)))
        platform.owner_only(staged_root, directory=True)
        store = cls.__new__(cls)
        store.root = staged_root
        store.lock_path = staged_root / "owner.lock"
        store.db_path = staged_root / "realm.sqlite3"
        store.cas_root = staged_root / "cas" / "sha256"
        store.staging_root = staged_root / "staging"
        store._lock_file = None
        store._admission_lock_file = None
        store._mutex = threading.RLock()
        store._executor_seen = {}
        store._executor_seen_pending = None
        store.conn = None
        store._admission_active = False
        store._last_idempotency_prune = time.monotonic()
        store._idempotency_prune_clocks = {None: store._last_idempotency_prune}
        store.admission_timeout = REALM_ADMISSION_TIMEOUT_SECONDS
        parent_fd = -1
        published = False
        root_was_present = root.exists()
        try:
            if sys.platform == "win32":
                # This lock follows the directory identity across publication.
                # Openers take the same lock before touching any child files.
                store._acquire_admission_lock()
            store._acquire_owner()
            store._open(fresh=True)
            timestamp = now()
            with store._transaction():
                store.conn.execute(
                    "INSERT INTO realm(id, display_name, created_at, updated_at) VALUES (?, ?, ?, ?)",
                    (rid, display_name, timestamp, timestamp),
                )
                store.conn.execute(
                    "INSERT INTO realm_lifecycle(realm_id, state, version) VALUES (?, 'active', 1)",
                    (rid,),
                )
                from .history_guards import install_history_guards
                install_history_guards(store.conn)
                from .timeline_catalog import install_revision_page_index
                install_revision_page_index(store.conn)
            store.admission_report = store.integrity_report()
            if not store.admission_report.get("ok"):
                raise RealmAdmissionError("fresh realm failed canonical admission", details=store.admission_report)
            staged_fd = os.open(staged_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(staged_fd)
            finally:
                os.close(staged_fd)
            parent_fd = os.open(root.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            if sys.platform == "win32":
                # Windows cannot rename a directory with open descendants,
                # even when owner.lock was opened with delete sharing. Keep
                # the directory admission lock while closing both descendants.
                store.conn.close()
                store.conn = None
                store._release_owner()
            os.rename(staged_root.name, root.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            published = True
            os.fsync(parent_fd)
            # POSIX retains owner.lock across rename. Windows transfers custody
            # back from the directory admission lock before admitting openers.
            store.root = root
            store.lock_path = root / "owner.lock"
            store.db_path = root / "realm.sqlite3"
            store.cas_root = root / "cas" / "sha256"
            store.staging_root = root / "staging"
            if sys.platform == "win32":
                store._acquire_owner()
                store._open()
            store._begin_admission_session()
            store._release_admission_lock()
            return store
        except Exception:
            rollback_error = None
            if sys.platform == "win32":
                if store.conn is not None:
                    store.conn.close()
                    store.conn = None
                # Keep admission fenced through removal, but close every child
                # handle so Windows can remove either staged or published data.
                store._release_owner()
            if published and parent_fd >= 0:
                # The final name may already be visible when durability or
                # post-publication admission fails.  Remove it below the
                # retained parent descriptor so a retry cannot admit a
                # partially published tree or follow a swapped path.
                try:
                    remove_tree_at(parent_fd, root.name)
                    if root_was_present:
                        os.mkdir(root.name, 0o700, dir_fd=parent_fd)
                    os.fsync(parent_fd)
                except Exception as exc:
                    rollback_error = exc
            elif staged_root.exists():
                try:
                    shutil.rmtree(staged_root)
                except Exception as exc:
                    rollback_error = exc
            try:
                store.close()
            except Exception as exc:
                rollback_error = rollback_error or exc
            if rollback_error is not None:
                raise RealmAdmissionError(
                    "fresh realm publication rollback failed; manual recovery is required",
                    details={"root": str(root), "rollback_error": str(rollback_error)},
                ) from rollback_error
            raise
        finally:
            if parent_fd >= 0:
                os.close(parent_fd)

    def __init__(self, root: str | Path, *, create: bool = False, acquire_owner: bool = True, admission_timeout: float = REALM_ADMISSION_TIMEOUT_SECONDS, allow_deferred_history: bool = True, _admission_fd=None, _start_history_verification=True):
        self.root = _local_realm_root(root)
        self.admission_timeout = admission_timeout
        if create:
            raise ValidationError("implicit realm creation is disabled; use RealmStore.initialize")
        if self.root.is_symlink() or not self.root.exists() or not self.root.is_dir():
            raise RealmAdmissionError(
                "realm root is missing or is not a directory",
                details=self._integrity_failure("missing_root", "realm root does not exist or is not a directory"),
            )
        self.lock_path = self.root / "owner.lock"
        self.db_path = self.root / "realm.sqlite3"
        self.cas_root = self.root / "cas" / "sha256"
        # digest -> file_identity of the CAS file whose bytes were hashed. Shared
        # by service reads and commit-store confirms; never cleared by memo
        # resets, refusals or database writes (objects are immutable).
        self.verified_cas = {}
        self.staging_root = self.root / "staging"
        self._lock_file = None
        self._admission_lock_file = None
        self._mutex = threading.RLock()
        self._executor_seen = {}
        self._executor_seen_pending = None
        self.conn = None
        self._admission_active = False
        self._last_idempotency_prune = time.monotonic()
        self._idempotency_prune_clocks = {None: self._last_idempotency_prune}
        timing = current_timing()
        timing.begin("realm_admission")
        timing.begin("admission_lock")
        try:
            # Serialize the complete admission transition without creating a
            # persistent marker in the realm. This closes the gap between
            # discovering owner.lock and taking it: two fresh openers must not
            # both inspect/copy a database before either one becomes owner.
            if _admission_fd is None:
                self._acquire_admission_lock()
            # Internal replacement startup borrows its caller's fence. An
            # ordinary opener may also have waited while its root was moved:
            # neither may admit a different directory under the old lock.
            held = os.fstat(self._admission_lock_file if _admission_fd is None else _admission_fd)
            current = os.stat(self.root, follow_symlinks=False)
            if not stat.S_ISDIR(held.st_mode) or not stat.S_ISDIR(current.st_mode) or (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino):
                raise RealmAdmissionError("admission fence does not match realm root")
            sqlite_components = [
                self.db_path,
                *(Path(str(self.db_path) + suffix) for suffix in ("-wal", "-shm", "-journal")),
            ]
            if not any(path.exists() or path.is_symlink() for path in sqlite_components):
                self.admission_report = self._integrity_failure("missing_database", "realm.sqlite3 is missing")
                raise RealmAdmissionError("realm failed startup admission", details=self.admission_report)
            # If an owner marker already exists, take the owner lock before
            # inspecting so a live daemon cannot write while the snapshot is
            # copied. A malformed or unsupported root with no marker is still
            # inspected first, preserving the no-side-effect admission
            # contract; the directory lock serializes competing fresh opens.
            from .v33_lifecycle import check_startup
            check_startup(self.root)
            owner_marker_present = self.lock_path.exists() or self.lock_path.is_symlink()
            timing.end("admission_lock")
            if acquire_owner and owner_marker_present:
                timing.begin("owner_lock")
                self._acquire_owner()
                timing.end("owner_lock")
            timing.begin("realm_inspection")
            self.admission_report = self.inspect_realm(self.root, timeout_seconds=admission_timeout, allow_active_marker=False)
            timing.end("realm_inspection")
            from .history_verification import DeferredHistoryVerification, may_defer_history
            deferred = (allow_deferred_history and acquire_owner and _admission_fd is None
                        and may_defer_history(self.admission_report, self.root))
            if not self.admission_report.get("ok") and not deferred:
                issues = self.admission_report.get("issues", [])
                guard = self.admission_report.get("checks", {}).get("history_guards", {})
                checks = ", ".join(str(issue) for issue in issues)
                if guard.get("ok") is False:
                    checks = "history_guards"
                reason = checks or self.admission_report.get("message") or "verification not completed"
                recovery = self.admission_report.get("recovery_action", "")
                raise RealmAdmissionError(
                    f"realm failed startup admission: {reason}. {recovery}", details=self.admission_report,
                )
            if acquire_owner and not owner_marker_present:
                timing.begin("owner_lock")
                self._acquire_owner()
                timing.end("owner_lock")
            timing.begin("open_connection")
            self._open(fresh=False)
            timing.end("open_connection")
            timing.begin("history_guards")
            from .history_guards import (
                HISTORY_GUARD_RECOVERY, HistoryGuardManifestError, history_guard_manifest, install_history_guards,
            )
            try:
                # The detached doctor has already accepted the base schema and
                # existing history. Reclassify the live database under both
                # owner fences and a SQLite writer transaction before installing.
                if acquire_owner:
                    with self._transaction():
                        install_history_guards(self.conn)
                        layer = history_guard_manifest(self.conn)
                    self.admission_report["checks"]["history_guards"] = {"ok": True, **layer}
                elif history_guard_manifest(self.conn)["version"] != 1:
                    raise RealmAdmissionError(
                        "history guard layer 1 requires owning admission",
                        details={"issues": ["history_guards"], "checks": {"history_guards": {"ok": False, "reason": "owner_required"}},
                                 "recovery_action": "Open the realm with Runtime ownership to install history guard layer 1.",
                                 "next_action": "Open the realm with Runtime ownership to install history guard layer 1."},
                    )
            except HistoryGuardManifestError as exc:
                raise RealmAdmissionError(
                    "realm failed startup admission: history_guards",
                    details={"issues": ["history_guards"], "checks": {"history_guards": {"ok": False, "reason": str(exc)}},
                             "recovery_action": HISTORY_GUARD_RECOVERY, "next_action": HISTORY_GUARD_RECOVERY},
                ) from exc
            timing.end("history_guards")
            timing.begin("revision_page_index")
            from .timeline_catalog import (
                REVISION_PAGE_INDEX_RECOVERY, RevisionPageIndexManifestError,
                install_revision_page_index, revision_page_index_manifest,
            )
            try:
                # The same two owner fences and writer transaction as the guard
                # layer: the detached doctor already accepted the base schema,
                # and this additive index only changes how a page is read.
                if acquire_owner:
                    with self._transaction():
                        install_revision_page_index(self.conn)
                        index_layer = revision_page_index_manifest(self.conn)
                    self.admission_report["checks"]["revision_page_index"] = {"ok": True, **index_layer}
                elif revision_page_index_manifest(self.conn)["version"] != 1:
                    raise RealmAdmissionError(
                        "revision page index layer 1 requires owning admission",
                        details={"issues": ["revision_page_index"],
                                 "checks": {"revision_page_index": {"ok": False, "reason": "owner_required"}},
                                 "recovery_action": "Open the realm with Runtime ownership to install revision page index layer 1.",
                                 "next_action": "Open the realm with Runtime ownership to install revision page index layer 1."},
                    )
            except RevisionPageIndexManifestError as exc:
                raise RealmAdmissionError(
                    "realm failed startup admission: revision_page_index",
                    details={"issues": ["revision_page_index"],
                             "checks": {"revision_page_index": {"ok": False, "reason": str(exc)}},
                             "recovery_action": REVISION_PAGE_INDEX_RECOVERY, "next_action": REVISION_PAGE_INDEX_RECOVERY},
                ) from exc
            timing.end("revision_page_index")
            if deferred:
                timing.begin("deferred_history")
                # Keep the existing guard installation above under both owner
                # fences. Only the verified late-history timeout may reach here.
                self._history_verification = DeferredHistoryVerification(self)
                self.conn.execute("PRAGMA query_only=ON")
                timing.end("deferred_history")
            if acquire_owner:
                timing.begin("admission_state")
                self._begin_admission_session()
                timing.end("admission_state")
            self._release_admission_lock()
            if _start_history_verification:
                self.start_history_verification()
            timing.end("realm_admission")
        except Exception:
            self.close(orderly=False)
            raise

    def _acquire_admission_lock(self):
        """Serialize startup admission without mutating the realm tree.

        ``owner.lock`` cannot be used for the first inspection because
        malformed roots must fail without creating it. An advisory flock on
        the realm directory provides that short critical section while leaving
        no marker behind. Windows uses a named mutex keyed by directory file
        identity, so fresh creation can retain this lock across rename while
        closing all descendant handles. The daemon's owner.lock remains the
        lifetime lock.
        """
        try:
            descriptor = os.open(self.root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            platform.lock_file(descriptor)
        except BaseException as exc:
            if "descriptor" in locals():
                os.close(descriptor)
            if not isinstance(exc, OSError):
                raise
            raise RealmAdmissionError(
                "realm admission lock is unavailable",
                details=self._integrity_failure("unreadable", str(exc)),
            ) from exc
        self._admission_lock_file = descriptor

    def _release_admission_lock(self):
        descriptor = getattr(self, "_admission_lock_file", None)
        if descriptor is None:
            return
        self._admission_lock_file = None
        try:
            platform.unlock_file(descriptor)
        except OSError:
            pass
        finally:
            os.close(descriptor)

    @contextmanager
    def _read_snapshot(self, *, owner_only=True):
        """Read committed identity state without waiting on a busy writer."""
        primary = self.conn
        if primary is None:
            raise sqlite3.ProgrammingError("realm store is closed")
        # This metadata getter checks that the primary handle is still open;
        # executing a statement on it would wait behind BEGIN IMMEDIATE.
        _ = primary.in_transaction
        if self.root.is_symlink() or not self.root.is_dir():
            raise OSError("realm root is unavailable")
        if not stat.S_ISREG(self.db_path.lstat().st_mode):
            raise OSError("realm database must be an ordinary file")
        if owner_only and not platform.is_owner_only(self.db_path):
            raise PermissionError("realm database must retain owner-only permissions")
        connection = sqlite3.connect(sqlite_file_uri(self.db_path), uri=True, isolation_level=None,
                                     factory=_ReadSnapshotConnection)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            yield connection
        finally:
            connection.close()

    def history_verification_status(self):
        verification = getattr(self, "_history_verification", None)
        return verification.status if verification is not None else None

    def assert_history_write_admitted(self):
        verification = getattr(self, "_history_verification", None)
        if verification is not None:
            verification.assert_writable()

    def start_history_verification(self):
        verification = getattr(self, "_history_verification", None)
        if verification is not None:
            verification.start()

    @contextmanager
    def _verification_boot_writes(self):
        """Only startup's lifecycle/TEMP setup may write before verification."""
        verification = getattr(self, "_history_verification", None)
        if verification is None:
            yield
        else:
            with verification.boot_writes():
                yield

    def _counted_changes(self):
        """Rows changed on the live handle, net of the credited TEMP replay writes.

        The commit store's version fence samples this same quantity.
        """
        connection = self.conn
        owner, credited = getattr(self, "_session_replay_changes", (None, 0))
        return connection.total_changes - (credited if owner is connection else 0)

    def _attribute_changes(self, connection, before, after):
        """Record that every change in ``(before, after]`` was one known committed write."""
        if after > before:
            ledger = self.__dict__.get("_attributed_changes")
            if ledger is None:
                ledger = self.__dict__["_attributed_changes"] = deque(maxlen=_ATTRIBUTED_CHANGES)
            ledger.append((id(connection), before, after))

    def attributed_changes(self):
        """The recent attributed committed writes, oldest first (call under the mutex)."""
        return tuple(self.__dict__.get("_attributed_changes", ()))

    @contextmanager
    def _transaction(self, *, attributed=False):
        """One write transaction; ``attributed`` names it as a whole, known mutation.

        An attributed commit is recorded so a reader whose version fence saw
        exactly that movement can ask whether it touched anything the reader
        used. Nested transactions and failed or rolled-back ones record nothing,
        so their changes stay unaccounted and the fence stays conservative.
        """
        if not getattr(self, "_history_boot_writes", False):
            self.assert_history_write_admitted()
        # Service decorators and a few domain operations compose transactions
        # (for example a timeline mutation records its revision inside the
        # command transaction).  SQLite has no nested ``BEGIN``; use a
        # savepoint so an inner failure still rolls back with the outer
        # mutation while preserving the single commit boundary.
        if self.conn.in_transaction:
            savepoint = f"runtime_nested_{id(self)}_{threading.get_ident()}"
            pending = getattr(self, "_idempotency_prune_pending", None)
            previous = pending.copy() if pending is not None else {}
            seen_pending = self._executor_seen_pending
            previous_seen = seen_pending.copy() if seen_pending is not None else None
            self.conn.execute(f"SAVEPOINT {savepoint}")
            try:
                yield
                self.conn.execute(f"RELEASE SAVEPOINT {savepoint}")
            except BaseException:
                if pending is not None:
                    pending.clear()
                    pending.update(previous)
                if seen_pending is not None:
                    seen_pending.clear()
                    seen_pending.update(previous_seen)
                self.conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                self.conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                raise
            return
        self.conn.execute("BEGIN IMMEDIATE")
        connection = self.conn
        changes_before = self._counted_changes() if attributed else None
        self._idempotency_prune_pending = {}
        self._executor_seen_pending = {}
        try:
            yield
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        else:
            if attributed:
                self._attribute_changes(connection, changes_before, self._counted_changes())
            self._executor_seen.update(self._executor_seen_pending)
            if self._idempotency_prune_pending:
                self._idempotency_prune_clocks.update(self._idempotency_prune_pending)
                self._last_idempotency_prune = max(self._idempotency_prune_pending.values())
        finally:
            self._idempotency_prune_pending = None
            self._executor_seen_pending = None

    def _acquire_owner(self):
        if not self.root.exists() or not self.root.is_dir() or self.root.is_symlink():
            raise RealmAdmissionError("realm root is unavailable before owner admission")
        if self.lock_path.is_symlink():
            raise RealmAdmissionError("owner lock must not be a symlink")
        if sys.platform == "win32":
            descriptor = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            self._lock_file = os.fdopen(descriptor, "a+")
        else:
            self._lock_file = open(self.lock_path, "a+")
        platform.owner_only(self.lock_path)
        try:
            platform.lock_file(self._lock_file.fileno(), blocking=False)
        except (BlockingIOError, OSError) as exc:
            self._lock_file.close()
            self._lock_file = None
            raise OwnerBusyError("another runtime daemon owns this realm") from exc

    def _release_owner(self):
        if self._lock_file is not None:
            try:
                platform.unlock_file(self._lock_file.fileno())
            finally:
                self._lock_file.close()
                self._lock_file = None

    @staticmethod
    def _copy_admission_file(source: Path, destination: Path, deadline: float, *, _expected_identity=None) -> None:
        """Copy one stable SQLite component without following a sidecar link."""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        source_fd = os.open(source, flags)
        try:
            cancellation.check()
            metadata = os.fstat(source_fd)
            if not stat.S_ISREG(metadata.st_mode):
                raise OSError(f"realm SQLite component is not a regular file: {source.name}")

            def check_copy_identity():
                if _expected_identity is not None:
                    observed = os.fstat(source_fd)
                    actual = (observed.st_dev, observed.st_ino, observed.st_size,
                              observed.st_mtime_ns, observed.st_ctime_ns)
                    if len(_expected_identity) == 2:
                        # Deferred DB/WAL custody is inode-based. The owning
                        # coordinator brackets the copy and scan with SQLite
                        # commit/sequence/guard authority, including its final
                        # writer fence; a mere timestamp touch is not a move.
                        if actual[:2] != _expected_identity:
                            raise OSError(f"SQLite authority component identity changed during inspection: {source.name}")
                    elif actual != _expected_identity:
                        raise _AdmissionSnapshotMoved("SQLite snapshot moved during inspection; retry.")

            check_copy_identity()
            if sys.platform == "darwin":
                clone = getattr(ctypes.CDLL(None, use_errno=True), "fclonefileat", None)
                if clone is not None:
                    clone.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
                    clone.restype = ctypes.c_int
                    if clone(source_fd, getattr(os, "AT_FDCWD", -2), os.fsencode(destination), 0) == 0:
                        check_copy_identity()
                        return
                    error = ctypes.get_errno()
                    if error not in {errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.ENOSYS, errno.EINVAL}:
                        raise OSError(error, os.strerror(error), str(destination))
                    destination.unlink(missing_ok=True)
            with destination.open("wb") as target:
                while True:
                    cancellation.check()
                    if time.monotonic() >= deadline:
                        raise IntegrityDeadlineExceeded("realm inspection timed out")
                    block = os.read(source_fd, 1024 * 1024)
                    if not block:
                        break
                    target.write(block)
            check_copy_identity()
        finally:
            os.close(source_fd)

    @classmethod
    def inspect_realm(cls, root: str | Path, *, catalog_path=None, timeout_seconds: float = REALM_ADMISSION_TIMEOUT_SECONDS, deep: bool = False, allow_active_marker: bool = True, _history_progress=None):
        """Inspect a WAL-aware isolated snapshot without opening the source DB.

        Startup calls this only after acquiring the realm owner lock, so the
        main database and durable WAL/rollback journal are stable while copied.
        Offline doctor uses the same path and fails closed if a concurrent
        writer changes or removes a component.  SQLite may recover or create
        sidecars in the temporary directory; the realm itself remains byte-safe.

        The incident's physical corruption trigger is not proven.  Admission
        therefore diagnoses and stops; it never attempts automatic salvage.
        """
        cancellation.check()
        _remove_stale_realm_snapshot_dirs()
        root = Path(root).expanduser().resolve()
        db_path = root / "realm.sqlite3"
        if timeout_seconds <= 0:
            return cls._integrity_not_checked(timeout_seconds)
        deadline = time.monotonic() + timeout_seconds
        candidates = [db_path, *(Path(str(db_path) + suffix) for suffix in ("-wal", "-shm", "-journal"))]
        authority_paths = (db_path, candidates[1])
        if not db_path.exists() and not db_path.is_symlink():
            if any(path.exists() or path.is_symlink() for path in candidates[1:]):
                return cls._integrity_failure(
                    "unreadable", "realm.sqlite3 is missing while SQLite sidecars exist"
                )
            return {"status": "ok", "state": "uninitialized", "ok": True, "issues": [], "checks": {}}
        timing = current_timing()
        timing.begin("snapshot_copy")
        try:
            identities = {}
            background_identities = {}
            components = []
            for path in candidates:
                try:
                    metadata = path.lstat()
                except FileNotFoundError:
                    identities[path] = None
                    background_identities[path] = None
                    continue
                if not stat.S_ISREG(metadata.st_mode):
                    raise OSError(f"realm SQLite component is not a regular file: {path.name}")
                identities[path] = (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns)
                # Only the deferred, owner-fenced scan uses inode identity
                # for DB and WAL. Offline/initial inspection keeps the full
                # existing stability checks, and admission-state matching
                # continues to use its existing metadata format.
                background_identities[path] = (
                    identities[path][:2] if path in authority_paths
                    else (*identities[path], metadata.st_ctime_ns)
                )
                components.append(path)
            with _realm_snapshot_directory("astrid-runtime-realm-preflight-") as temporary:
                snapshot_root = Path(temporary)
                for source in components:
                    try:
                        cls._copy_admission_file(
                            source, snapshot_root / source.name, deadline,
                            **({"_expected_identity": background_identities[source]} if _history_progress is not None else {}),
                        )
                    except FileNotFoundError:
                        if _history_progress is None or source in authority_paths:
                            raise
                        return cls._integrity_not_checked(timeout_seconds, "SQLite snapshot moved during inspection; retry.")
                for path, expected in identities.items():
                    try:
                        metadata = path.lstat()
                        actual = (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns)
                    except FileNotFoundError:
                        actual = None
                    if _history_progress is not None:
                        expected = background_identities[path]
                        if actual is not None:
                            actual = (actual[:2] if path in authority_paths
                                      else (*actual, metadata.st_ctime_ns))
                        if actual != expected:
                            if path in authority_paths:
                                raise OSError(f"SQLite authority component identity changed during inspection: {path.name}")
                            # Retain the detached copy's existing stability
                            # checks for SHM and rollback journal.
                            return cls._integrity_not_checked(timeout_seconds, "SQLite snapshot moved during inspection; retry.")
                    elif actual != expected:
                        raise OSError(f"realm SQLite component changed during inspection: {path.name}")
                timing.count("database_bytes", identities[db_path][2])
                timing.end("snapshot_copy")
                connection = sqlite3.connect(snapshot_root / "realm.sqlite3", timeout=max(0.001, deadline - time.monotonic()))
                connection.row_factory = sqlite3.Row
                inspector = object.__new__(cls)
                inspector.root = root
                # Timeline verification must track the snapshot's SQLite files;
                # the source WAL may disappear when its last reader closes.
                inspector.db_path = snapshot_root / "realm.sqlite3"
                inspector.cas_root = root / "cas" / "sha256"
                inspector.conn = connection
                inspector._mutex = threading.RLock()
                admission_state = cls._read_admission_state(root, identities)
                if admission_state is not None and allow_active_marker:
                    admission_state["owner_active"] = cls._owner_is_locked(root)
                try:
                    connection.execute("PRAGMA query_only=ON")
                    if _history_progress is not None:
                        inspector._history_progress = _history_progress
                    timing.begin("integrity_report")
                    report = inspector.integrity_report(
                        catalog_path=catalog_path,
                        timeout_seconds=max(0.001, deadline - time.monotonic()),
                        deep=deep,
                        admission_state=admission_state,
                    )
                    timing.end("integrity_report")
                    if _history_progress is not None and report.get("ok"):
                        from .history_verification import history_boundary
                        # The immutable, query-only image just verified owns
                        # these facts; never sample the live DB for this value.
                        report["_snapshot_history_authority"] = history_boundary(connection)
                        report["_snapshot_history_source"] = tuple(background_identities[path] for path in authority_paths)
                    return report
                finally:
                    connection.close()
        except (IntegrityDeadlineExceeded, _AdmissionSnapshotMoved) as exc:
            cancellation.check()
            return cls._integrity_not_checked(timeout_seconds, str(exc))
        except (json.JSONDecodeError, ValidationError) as exc:
            return cls._integrity_failure("malformed", str(exc))
        except (OSError, sqlite3.DatabaseError, ValueError) as exc:
            return cls._integrity_failure("unreadable", str(exc))

    @staticmethod
    def _read_admission_state(root, identities):
        path = root / _ADMISSION_STATE
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                return None
            with path.open("r", encoding="utf-8") as source:
                state = json.load(source)
            expected = {component.name: list(identity) if identity else None for component, identity in identities.items()}
            return state if isinstance(state, dict) and state.get("sqlite_components") == expected else None
        except (FileNotFoundError, OSError, ValueError, UnicodeError):
            return None

    @staticmethod
    def _owner_is_locked(root):
        try:
            fd = os.open(root / "owner.lock", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            return False
        try:
            try:
                platform.lock_file(fd, blocking=False)
            except (BlockingIOError, OSError):
                return True
            platform.unlock_file(fd)
            return False
        finally:
            os.close(fd)

    def _write_admission_state(self, *, clean, realm_id=None):
        # The owner lock is held. A failed clean-close replacement leaves the
        # active marker, so the next startup must run the deep tier.
        report = getattr(self, "admission_report", {})
        verification = report.get("checks", {}).get("deep_verification", {})
        if realm_id is None:
            realm_id = self.conn.execute("SELECT id FROM realm").fetchone()[0]
        state = {
            "realm_id": realm_id,
            "clean_shutdown": clean,
            "active_verified": not clean and verification.get("result") == "ok",
            "deep_verified_at": verification.get("verified_at"),
            "deep_result": verification.get("result"),
            "sqlite_components": {},
        }
        for component in (self.db_path, *(Path(str(self.db_path) + suffix) for suffix in ("-wal", "-shm", "-journal"))):
            try:
                metadata = component.lstat()
                state["sqlite_components"][component.name] = [metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns]
            except FileNotFoundError:
                state["sqlite_components"][component.name] = None
        path = self.root / _ADMISSION_STATE
        fd, temporary = tempfile.mkstemp(prefix=".admission-state-", dir=self.root)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as target:
                platform.owner_only(target.fileno())
                json.dump(state, target, sort_keys=True)
                target.flush()
                os.fsync(target.fileno())
            platform.durable_replace(temporary, path)
        finally:
            Path(temporary).unlink(missing_ok=True)

    def _begin_admission_session(self):
        self._write_admission_state(clean=False)
        self._admission_active = True

    @staticmethod
    def _integrity_failure(reason: str, message: str) -> dict:
        issue = "sqlite_integrity"
        return {
            "status": "failed",
            "state": "unhealthy",
            "ok": False,
            "schema_version": SCHEMA_VERSION,
            "issues": [issue],
            "recovery_action": "Restore the realm from a verified backup, then re-run doctor.",
            "next_action": "Restore the realm from a verified backup, then re-run doctor.",
            "checks": {
                "sqlite_integrity": {"ok": False, "result": f"error: {message}", "reason": reason},
                "sqlite": {"ok": False, "result": f"error: {message}", "reason": reason},
                "foreign_keys": {"ok": False, "violations": [], "reason": "not_checked"},
                "schema": {"ok": False, "expected_version": SCHEMA_VERSION, "actual_version": None, "missing_tables": [], "missing_columns": {}, "reason": "not_checked"},
                "realm_identity": {"ok": False, "realm_id": None, "row_count": None, "reason": "not_checked"},
                "reachable_cas": {"ok": False, "missing": [], "corrupt": [], "orphaned": [], "reason": "not_checked"},
                "event_chain": {"ok": False, "errors": [], "reason": "not_checked"},
                "catalog": {"status": "not_checked", "ok": False, "issues": []},
                "activation": {"status": "not_checked", "ok": False, "issues": []},
            },
        }

    @staticmethod
    def _integrity_not_checked(timeout_seconds: float, message: str = "realm inspection timed out") -> dict:
        duration = max(0.0, float(timeout_seconds))
        result = f"not checked (timed out after {duration:g} s; rerun with --timeout S)"
        reason = message or "realm inspection timed out"
        unchecked = {"status": "not_checked", "ok": None, "reason": "timeout"}
        return {
            "status": "not_checked",
            "state": "not_checked",
            "ok": False,
            "timeout_seconds": duration,
            "issues": [],
            "message": result,
            "recovery_action": f"Rerun doctor with --timeout S (the inspection timed out after {duration:g} s).",
            "next_action": f"Rerun doctor with --timeout S (the inspection timed out after {duration:g} s).",
            "checks": {
                "deep_verification": {**unchecked, "performed": False, "verified_at": None, "result": result},
                "sqlite_integrity": {**unchecked, "result": result},
                "sqlite": {**unchecked, "result": result},
                "sqlite_quick_check": result,
                "foreign_keys": {**unchecked, "violations": []},
                "foreign_key": {**unchecked, "violations": []},
                "schema": {**unchecked},
                "realm_identity": {**unchecked},
                "reachable_cas": {**unchecked, "missing": [], "corrupt": [], "orphaned": []},
                "cas_missing": None,
                "event_chain": {**unchecked, "errors": None},
                "event_chain_errors": None,
                "relational": {**unchecked, "errors": None},
                "revisions": {**unchecked, "errors": None},
                "catalog": {"status": "not_checked", "ok": None, "issues": [], "reason": "timeout"},
                "activation": {"status": "not_checked", "ok": None, "issues": [], "reason": "timeout"},
                "catalog_activation": {**unchecked},
                "timeout": {"status": "not_checked", "reason": reason},
            },
        }

    def _open(self, *, fresh=False):
        if not self.root.exists() or not self.root.is_dir():
            raise RealmAdmissionError("realm root is unavailable")
        if any(path.is_symlink() for path in (self.cas_root.parent, self.cas_root, self.staging_root)):
            raise ValidationError("runtime storage roots must not be symlinks")
        if fresh:
            self.cas_root.parent.mkdir(parents=True, exist_ok=False)
            self.cas_root.mkdir(parents=True, exist_ok=False)
            platform.owner_only(self.cas_root.parent, directory=True)
            platform.owner_only(self.cas_root, directory=True)
            self.staging_root.mkdir(parents=True, exist_ok=False)
            platform.owner_only(self.staging_root, directory=True)
            self.conn = sqlite3.connect(self.db_path, timeout=10, isolation_level=None, check_same_thread=False)
        else:
            for path in (self.cas_root.parent, self.cas_root, self.staging_root):
                if not path.exists() or not path.is_dir():
                    raise RealmAdmissionError("realm storage roots are incomplete")
            self.conn = sqlite3.connect(
                sqlite_file_uri(self.db_path, mode="rw"), uri=True, timeout=10,
                isolation_level=None, check_same_thread=False,
            )
        platform.owner_only(self.db_path)
        self.conn.row_factory = sqlite3.Row
        journal_mode = self.conn.execute("PRAGMA journal_mode=WAL").fetchone()
        if journal_mode is None or str(journal_mode[0]).lower() != "wal":
            raise RealmAdmissionError("realm storage requires SQLite WAL journal mode")
        if fresh:
            self.conn.executescript(CANONICAL_SCHEMA_SQL)
            self.conn.execute(
                "INSERT INTO runtime_schema(id, format_id, version, created_at) VALUES (1, ?, ?, ?)",
                (CANONICAL_FORMAT_ID, SCHEMA_VERSION, now()),
            )
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=10000")

    def attempt_staging_dir(self, attempt_id):
        """Return the private staging directory for one persisted attempt."""
        if not isinstance(attempt_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", attempt_id):
            raise ValidationError("attempt_id is invalid")
        settlements_root = self.staging_root / "settlements"
        if settlements_root.is_symlink() or (settlements_root.exists() and not settlements_root.is_dir()):
            raise ValidationError("attempt staging root is invalid")
        settlements_root.mkdir(parents=True, exist_ok=True)
        platform.owner_only(settlements_root, directory=True)
        return settlements_root / attempt_id

    def begin_runtime_session(self, boot_id, *, epoch_floor: int | None = None):
        """Open a durable boot session and recover work owned by old boots.

        The monotonically increasing epoch lives in SQLite and is advanced
        atomically with recovery of every running task. Recovery returns
        interrupted tasks to the durable queue with their original task/run
        ids; old lease tokens and fences cannot settle after this commits.
        """
        if not boot_id:
            raise ValidationError("boot_id is required")
        with self._mutex:
            with self._transaction():
                row = self.conn.execute("SELECT * FROM runtime_lifecycle WHERE id=1").fetchone()
                previous_epoch = int(row["runtime_epoch"]) if row else 0
                previous_boot = row["boot_id"] if row else None
                if epoch_floor is not None:
                    try:
                        epoch_floor = int(epoch_floor)
                    except (TypeError, ValueError) as exc:
                        raise ValidationError("runtime epoch floor is invalid") from exc
                    if epoch_floor < 0:
                        raise ValidationError("runtime epoch floor must be non-negative")
                epoch = max(previous_epoch, int(epoch_floor or 0)) + 1
                started_at = now()
                self.conn.execute(
                    "INSERT INTO runtime_lifecycle(id, runtime_epoch, boot_id, previous_boot_id, started_at, recovered_task_count) VALUES (1, ?, ?, ?, ?, 0) ON CONFLICT(id) DO UPDATE SET runtime_epoch=excluded.runtime_epoch, boot_id=excluded.boot_id, previous_boot_id=excluded.previous_boot_id, started_at=excluded.started_at, recovered_task_count=0",
                    (epoch, boot_id, previous_boot, started_at),
                )
                # Prepared bindings belong to the current Runtime boot even
                # when their task has never been claimed.  Refreshing their
                # session/epoch here prevents a queued task admitted by a
                # previous boot from failing the final worker fence merely
                # because it waited in the durable queue.
                self.conn.execute(
                    "UPDATE execution_bindings SET session_id=?, runtime_epoch=?, updated_at=? WHERE status='prepared'",
                    (boot_id, epoch, started_at),
                )
                interrupted = self.conn.execute(
                    "SELECT id, run_id, status, lease_token, lease_fence, attempt, attempt_id "
                    "FROM tasks WHERE status IN ('running', 'cancel_requested') ORDER BY rowid"
                ).fetchall()
                for task in interrupted:
                    latest = self.conn.execute("SELECT status FROM tasks WHERE id=?", (task["id"],)).fetchone()
                    if latest["status"] not in {"running", "cancel_requested"}:
                        continue
                    self.contain_delegated_children(task["id"], attempt_id=task["attempt_id"], reason="parent_runtime_epoch_ended")
                    binding = self.execution_binding(task["id"])
                    unresolved_external = bool(
                        binding
                        and binding.get("status") in {"claimed", "stale"}
                        and binding.get("actual_target")
                        and (binding.get("verification") or {}).get("verified") is True
                    )
                    if unresolved_external:
                        # Restart fences the old Runtime lease but cannot prove
                        # that an external executor/provider stopped. Preserve
                        # the attempt, placement, fence, and reservation and
                        # require checkpoint-authorized reconciliation.
                        next_status = (
                            "cancel_requested"
                            if latest["status"] == "cancel_requested"
                            else "queued"
                        )
                        self.conn.execute(
                            "UPDATE tasks SET status=?, lease_expires_at=NULL, "
                            "waiting_reason='provider_state_unknown', updated_at=? WHERE id=?",
                            (next_status, started_at, task["id"]),
                        )
                        self.conn.execute(
                            "UPDATE runs SET status='queued', updated_at=? WHERE id=? AND status='running'",
                            (started_at, task["run_id"]),
                        )
                        self.release_execution_attempt(task["id"], status="stale")
                        self._append_event(
                            task["run_id"], task["id"], "task.runtime_recovered",
                            {
                                "previous_runtime_epoch": previous_epoch or None,
                                "runtime_epoch": epoch,
                                "previous_boot_id": previous_boot,
                                "boot_id": boot_id,
                                "stale_fence": int(task["lease_fence"] or 0),
                                "attempt": int(task["attempt"] or 0),
                                "attempt_id": task["attempt_id"],
                                "execution_binding": binding,
                                "recovery": "provider_state_unknown",
                            },
                        )
                        continue
                    reconciled_attempt_id = self._reconcile_runtime_attempt(
                        task["id"], task["attempt_id"]
                    )
                    if latest["status"] == "cancel_requested":
                        # A cancellation already requested by the owner is
                        # terminal once recovery has safely reconciled its
                        # attempt. Keep this in the boot transaction so the
                        # task cannot be stranded after custody is released.
                        self.conn.execute(
                            "UPDATE tasks SET status='cancelled', executor_id=NULL, lease_token=NULL, lease_expires_at=NULL, attempt_id=NULL, waiting_reason=NULL, updated_at=? WHERE id=? AND status='cancel_requested'",
                            (started_at, task["id"]),
                        )
                        self.conn.execute(
                            "UPDATE runs SET status='cancelled', updated_at=? WHERE id=?",
                            (started_at, task["run_id"]),
                        )
                        self._release_reservations(task["id"], task["lease_token"])
                        self._append_event(
                            task["run_id"], task["id"], "task.runtime_recovered",
                            {
                                "previous_runtime_epoch": previous_epoch or None,
                                "runtime_epoch": epoch,
                                "previous_boot_id": previous_boot,
                                "boot_id": boot_id,
                                "stale_fence": int(task["lease_fence"] or 0),
                                "attempt": int(task["attempt"] or 0),
                                "attempt_id": reconciled_attempt_id,
                                "recovery": "cancelled",
                                "recovery_disposition": "runtime_owned_attempt_reconciled",
                            },
                        )
                        self._append_event(
                            task["run_id"], task["id"], "task.cancelled",
                            {"reason": "runtime_recovery"},
                        )
                        self._append_event(
                            task["run_id"], None, "run.cancelled",
                            {"task_ids": [task["id"]], "cancel_requested_task_ids": []},
                        )
                        self._refresh_continuations_for_predecessor(task["id"])
                        continue
                    self.conn.execute(
                        "UPDATE tasks SET status='queued', executor_id=NULL, lease_token=NULL, lease_expires_at=NULL, attempt_id=NULL, waiting_reason='runtime_recovery', updated_at=? WHERE id=? AND status='running'",
                        (started_at, task["id"]),
                    )
                    self.conn.execute(
                        "UPDATE runs SET status='queued', updated_at=? WHERE id=? AND status='running'",
                        (started_at, task["run_id"]),
                    )
                    self._release_reservations(task["id"], task["lease_token"])
                    self.reset_execution_attempt(task["id"], runtime_epoch=epoch)
                    self._append_event(
                        task["run_id"], task["id"], "task.runtime_recovered",
                        {
                            "previous_runtime_epoch": previous_epoch or None,
                            "runtime_epoch": epoch,
                            "previous_boot_id": previous_boot,
                            "boot_id": boot_id,
                            "stale_fence": int(task["lease_fence"] or 0),
                            "attempt": int(task["attempt"] or 0),
                            "attempt_id": reconciled_attempt_id,
                            "recovery": "requeued",
                            "recovery_disposition": "runtime_owned_attempt_reconciled",
                        },
                    )
                # A checkpoint from an interrupted boot is now eligible for
                # the explicit resume command, but its old attempt identity
                # remains fenced and can never settle work itself.
                if previous_epoch:
                    self.conn.execute(
                        "UPDATE recovery_checkpoints SET state='recovered', updated_at=? WHERE runtime_epoch=? AND state IN ('durable', 'reboot_requested')",
                        (started_at, previous_epoch),
                    )
                self.conn.execute("UPDATE runtime_lifecycle SET recovered_task_count=? WHERE id=1", (len(interrupted),))
            value = dict(self.conn.execute("SELECT * FROM runtime_lifecycle WHERE id=1").fetchone())
            value["recovered_task_count"] = int(value["recovered_task_count"])
            value["runtime_epoch"] = int(value["runtime_epoch"])
            return value

    def runtime_lifecycle(self):
        with self._mutex:
            row = self.conn.execute("SELECT * FROM runtime_lifecycle WHERE id=1").fetchone()
            return dict(row) if row else None

    def _table_columns(self, table):
        return {row[1] for row in self.conn.execute(f"PRAGMA table_info({table})")}

    def close(self, *, orderly=True):
        verification = getattr(self, "_history_verification", None)
        if verification is not None:
            verification.stop()
        try:
            with self._mutex:
                try:
                    if self.conn is not None:
                        clean_realm_id = None
                        if (orderly and getattr(self, "_admission_active", False)
                                and (verification is None or verification.status["state"] == "complete")):
                            clean_realm_id = self.conn.execute("SELECT id FROM realm").fetchone()[0]
                        try:
                            self.conn.close()
                        finally:
                            self.conn = None
                        if clean_realm_id is not None:
                            self._write_admission_state(clean=True, realm_id=clean_realm_id)
                finally:
                    self._release_owner()
        finally:
            self._release_admission_lock()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @property
    def realm(self):
        row = self.conn.execute("SELECT * FROM realm LIMIT 1").fetchone()
        return dict(row) if row else None

    def ensure_realm(self, display_name: str = "Workspace", realm_id: str | None = None):
        with self._mutex:
            row = self.realm
            if row:
                if realm_id is not None and str(realm_id) != row["id"]:
                    raise ConflictError(
                        "requested realm identity does not match the admitted realm",
                        details={"expected": row["id"], "actual": str(realm_id)},
                    )
                return row
            raise RealmAdmissionError(
                "realm identity is missing; implicit identity creation is disabled",
                details={"reason": "realm_identity_missing"},
            )

    def realm_lifecycle(self):
        row = self.conn.execute("SELECT * FROM realm_lifecycle WHERE realm_id=?", (self.realm["id"],)).fetchone()
        return dict(row) if row else {"realm_id": self.realm["id"], "state": "active", "tombstoned_at": None, "reason": None, "version": 1}

    def tombstone_realm(self, *, reason=None, expected_version=None):
        with self._mutex:
            lifecycle = self.realm_lifecycle()
            if expected_version is not None and int(expected_version) != int(lifecycle["version"]):
                raise ConflictError("realm lifecycle version conflict", details={"expected": expected_version, "actual": lifecycle["version"]})
            if lifecycle["state"] == "tombstoned":
                return lifecycle
            timestamp = now()
            self.conn.execute("UPDATE realm_lifecycle SET state='tombstoned', tombstoned_at=?, reason=?, version=version+1 WHERE realm_id=?", (timestamp, reason, self.realm["id"]))
            return self.realm_lifecycle()

    def restore_tombstone(self, *, expected_version=None):
        with self._mutex:
            lifecycle = self.realm_lifecycle()
            if expected_version is not None and int(expected_version) != int(lifecycle["version"]):
                raise ConflictError("realm lifecycle version conflict", details={"expected": expected_version, "actual": lifecycle["version"]})
            self.conn.execute("UPDATE realm_lifecycle SET state='active', tombstoned_at=NULL, reason=NULL, version=version+1 WHERE realm_id=?", (self.realm["id"],))
            return self.realm_lifecycle()

    def _project(self, selector: str):
        row = self.conn.execute("SELECT * FROM projects WHERE id=? OR slug=?", (selector, selector)).fetchone()
        if not row:
            raise NotFoundError("project not found", details={"project": selector})
        result = dict(row)
        result["metadata"] = json.loads(result.pop("metadata_json"))
        return result

    def create_project(self, slug: str, name: str, metadata=None, *, idempotency_key=None):
        if not slug or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in slug):
            raise ValidationError("slug must contain only letters, numbers, '-' or '_'")
        if not name:
            raise ValidationError("name is required")
        with self._mutex:
            realm = self.ensure_realm()
            request_hash = hashlib.sha256(canonical_json({"slug": slug, "name": name, "metadata": metadata or {}}).encode()).hexdigest()
            with self._transaction():
                if idempotency_key:
                    receipt = self.conn.execute(
                        "SELECT result_json, request_hash, created_at FROM command_idempotency "
                        "WHERE command_kind='project.create' AND idempotency_key=?",
                        (idempotency_key,),
                    ).fetchone()
                    if receipt:
                        if receipt["request_hash"] != request_hash:
                            raise ConflictError("idempotency key was already used with different input")
                        return self._public_task_result(command_result(receipt["result_json"], kind="project.create", created_at=receipt["created_at"], connection=self.conn))
                    prior = self.conn.execute("SELECT * FROM projects WHERE realm_id=? AND idempotency_key=?", (realm["id"], idempotency_key)).fetchone()
                    if prior:
                        if prior["slug"] != slug or prior["name"] != name or json.loads(prior["metadata_json"]) != (metadata or {}):
                            raise ConflictError("idempotency key was already used with different input")
                        result = self._project(prior["id"])
                        self._record_command_receipt(
                            "project.create", prior["id"], idempotency_key, request_hash,
                            result, project_id=prior["id"], created_at=prior["created_at"],
                        )
                        return result
                try:
                    pid, timestamp = new_id(), now()
                    self.conn.execute("INSERT INTO projects(id, realm_id, slug, name, metadata_json, version, created_at, updated_at, idempotency_key) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)",
                                      (pid, realm["id"], slug, name, canonical_json(metadata or {}), timestamp, timestamp, idempotency_key))
                except sqlite3.IntegrityError as exc:
                    raise ConflictError("project slug already exists") from exc
                result = self._project(pid)
                if idempotency_key:
                    self._record_command_receipt(
                        "project.create", pid, idempotency_key, request_hash,
                        result, project_id=pid, created_at=result["created_at"],
                    )
                return result

    def get_project(self, selector: str):
        with self._mutex:
            return self._project(selector)

    def list_projects(self):
        return {"items": [self._project(row["id"]) for row in self.conn.execute("SELECT id FROM projects ORDER BY created_at")], "next_cursor": None}

    def select_project(self, actor_id: str, selector: str, scope: str = "workspace", *, idempotency_key=None):
        """Persist a project routing selection for one authenticated actor.

        Selection is runtime state, not a product-local preference file.  The
        actor and scope are part of the primary key, so two clients cannot
        overwrite one another's selection and reconnects read the same value.
        """
        if not actor_id:
            raise ValidationError("actor_id is required")
        if scope not in {"workspace", "user"}:
            raise ValidationError("selection scope must be 'workspace' or 'user'")
        with self._mutex:
            project = self._project(selector)
            timestamp = now()
            with self._transaction():
                request_hash = hashlib.sha256(canonical_json({"actor_id": actor_id, "scope": scope, "project_id": project["id"]}).encode()).hexdigest()
                aggregate_id = f"{actor_id}:{scope}"
                if idempotency_key:
                    prior = self.conn.execute(
                        "SELECT result_json, request_hash, created_at FROM command_idempotency WHERE command_kind='project.select' AND aggregate_id=? AND idempotency_key=?",
                        (aggregate_id, idempotency_key),
                    ).fetchone()
                    if prior:
                        if prior["request_hash"] != request_hash:
                            raise ConflictError("idempotency key was already used with different input")
                        return command_result(prior["result_json"], kind="project.select", created_at=prior["created_at"], connection=self.conn)
                self.conn.execute(
                    "INSERT INTO project_selections(actor_id, scope, project_id, updated_at) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(actor_id, scope) DO UPDATE SET project_id=excluded.project_id, updated_at=excluded.updated_at",
                    (actor_id, scope, project["id"], timestamp),
                )
                result = {"actor_id": actor_id, "scope": scope, "project": self._project(project["id"]), "updated_at": timestamp}
                if idempotency_key:
                    self._record_command_receipt(
                        "project.select", aggregate_id, idempotency_key, request_hash,
                        result, project_id=project["id"], created_at=timestamp,
                    )
                return result

    def clear_project_selection(self, actor_id: str):
        """Clear both selection scopes so no older user selection resurfaces."""
        if not actor_id:
            raise ValidationError("actor_id is required")
        with self._mutex, self._transaction():
            self.conn.execute("DELETE FROM project_selections WHERE actor_id=?", (actor_id,))

    def current_project(self, actor_id: str):
        """Return the actor's effective selection (workspace precedes user)."""
        if not actor_id:
            raise ValidationError("actor_id is required")
        with self._mutex:
            row = self.conn.execute(
                "SELECT actor_id, scope, project_id, updated_at FROM project_selections "
                "WHERE actor_id=? ORDER BY CASE scope WHEN 'workspace' THEN 0 ELSE 1 END LIMIT 1",
                (actor_id,),
            ).fetchone()
            if not row:
                raise NotFoundError("no project is selected", details={"next_action": "astrid projects select <project>"})
            return {"actor_id": row["actor_id"], "scope": row["scope"], "project": self._project(row["project_id"]), "updated_at": row["updated_at"]}

    def update_project(self, selector: str, *, name=None, metadata=None, expected_version=None, idempotency_key=None):
        with self._mutex:
            current = self._project(selector)
            request_hash = hashlib.sha256(canonical_json({"name": name, "metadata": metadata, "expected_version": expected_version}).encode()).hexdigest()
            if idempotency_key:
                prior = self.conn.execute("SELECT * FROM command_idempotency WHERE command_kind=? AND aggregate_id=? AND idempotency_key=?", ("project.update", current["id"], idempotency_key)).fetchone()
                if prior:
                    if prior["request_hash"] != request_hash:
                        raise ConflictError("idempotency key was already used with different input")
                    return command_result(prior["result_json"], kind="project.update", created_at=prior["created_at"], connection=self.conn)
            if expected_version is not None and expected_version != current["version"]:
                raise ConflictError("stale project version", details={"expected": expected_version, "actual": current["version"]})
            changed_name = current["name"] if name is None else name
            changed_meta = current["metadata"] if metadata is None else metadata
            timestamp = now()
            with self._transaction():
                self.conn.execute("UPDATE projects SET name=?, metadata_json=?, version=version+1, updated_at=? WHERE id=?",
                                  (changed_name, canonical_json(changed_meta), timestamp, current["id"]))
                result = self._project(current["id"])
                if idempotency_key:
                    self.conn.execute("INSERT INTO command_idempotency(command_kind, aggregate_id, idempotency_key, request_hash, result_json, created_at) VALUES (?, ?, ?, ?, ?, ?)", ("project.update", current["id"], idempotency_key, request_hash, canonical_json(result), timestamp))
            return result

    def add_object_ref(self, project: str, digest: str, relation="managed"):
        with self._mutex:
            p = self._project(project)
            if not self.conn.execute("SELECT 1 FROM objects WHERE digest=?", (digest,)).fetchone():
                raise NotFoundError("object not found")
            self.conn.execute("INSERT OR IGNORE INTO project_objects VALUES (?, ?, ?, ?)", (p["id"], digest, relation, now()))

    def list_project_objects(self, project: str):
        p = self._project(project)
        # The service cursor is keyed by ``(created_at, digest)``. Keep the
        # storage order identical so objects sharing a timestamp cannot move
        # between pages or be skipped when a cursor is resumed.
        rows = self.conn.execute("SELECT o.*, po.relation FROM objects o JOIN project_objects po ON po.digest=o.digest WHERE po.project_id=? ORDER BY o.created_at, o.digest", (p["id"],)).fetchall()
        return [dict(row) for row in rows]

    def promote_shot_items(self, shot_id, expected_version, updates, *, timestamp):
        """Apply candidate metadata and advance the shot head atomically."""
        for item_id, metadata in updates:
            self.conn.execute(
                "UPDATE shot_items SET metadata_json=? WHERE id=? AND shot_id=?",
                (canonical_json(metadata), str(item_id), str(shot_id)),
            )
        changed = self.conn.execute(
            "UPDATE project_shots SET version=?, updated_at=? WHERE id=? AND version=?",
            (int(expected_version) + 1, timestamp, str(shot_id), int(expected_version)),
        ).rowcount
        if changed != 1:
            raise ConflictError("shot head conflict", details={"expected": int(expected_version)})
        return int(expected_version) + 1

    def record_object(self, digest, size, media_type, original_name=None):
        with self._mutex:
            self.conn.execute("INSERT OR IGNORE INTO objects VALUES (?, ?, ?, ?, ?)", (digest, size, media_type, original_name, now()))
            return dict(self.conn.execute("SELECT * FROM objects WHERE digest=?", (digest,)).fetchone())

    def _validate_task_inputs(self, project_id, spec):
        """Validate and authorize immutable task input object references.

        Task inputs are content-addressed runtime objects, not arbitrary
        product-local identifiers.  A project task may consume only objects
        that are both present in the CAS index and associated with that
        project.  Keeping this check beside task creation makes admission
        atomic with the project lookup and prevents a client-side precheck
        from becoming an authorization gap.
        """
        if not isinstance(spec, dict):
            raise ValidationError("task spec must be an object")
        if "storage_estimate" in spec:
            if spec["storage_estimate"] is None:
                raise ValidationError("storage_estimate must be an object")
            self._validate_storage_estimate(spec["storage_estimate"])
        input_object_ids = spec.get("input_object_ids", [])
        if not isinstance(input_object_ids, list):
            raise ValidationError("input_object_ids must be a list")
        normalized = []
        for index, object_id in enumerate(input_object_ids):
            if not isinstance(object_id, str):
                raise ValidationError("input_object_ids must contain strings", details={"index": index})
            match = OBJECT_ID_RE.fullmatch(object_id)
            if not match:
                raise ValidationError("input_object_ids must contain sha256 object IDs", details={"index": index})
            digest = match.group(1)
            if digest in normalized:
                raise ValidationError("input_object_ids must be unique", details={"index": index, "object_id": object_id})
            normalized.append(digest)
        if normalized and project_id is None:
            raise ValidationError("project is required when input_object_ids are supplied")
        for object_id, digest in zip(input_object_ids, normalized):
            associated = self.conn.execute(
                "SELECT 1 FROM objects o JOIN project_objects po ON po.digest=o.digest "
                "WHERE po.project_id=? AND o.digest=?",
                (project_id, digest),
            ).fetchone()
            if not associated:
                raise ConflictError(
                    "task input object is not associated with the task project",
                    details={"project_id": project_id, "object_id": object_id},
                )

    def _task_admission_facts(self, spec, expected_effect, project_id):
        """Minimal classification from the authoritative admission envelope.

        Producer intent and the nested caller spec are deliberately opaque. An
        absent fact means unknown, never ordinary/root. In particular old
        create_with_variant admissions were not all validated until settlement;
        keep that compatibility without certifying an invalid declaration.
        """
        facts = {"version": 1}
        if not (isinstance(spec, dict)
                and {"input_object_ids", "schema_version", "capability_digest", "spec"} <= spec.keys()
                and isinstance(spec["spec"], dict)):
            return facts
        lineage = spec.get("delegated_parent")
        if lineage is None:
            facts["is_root"] = True
        elif (isinstance(lineage, dict)
              and all(isinstance(lineage.get(key), str) and lineage[key]
                      for key in ("parent_task_id", "parent_attempt_id"))):
            facts["is_root"] = False
        effects = [expected_effect] if expected_effect is not None else []
        policy = spec.get("child_delegation")
        if policy is not None:
            if not isinstance(policy, dict):
                return facts
            declarations = []
            if "final_publication" in policy:
                declarations.append(policy["final_publication"])
            if "publications" in policy:
                if not isinstance(policy["publications"], dict):
                    return facts
                declarations.extend(policy["publications"].values())
            for declaration in declarations:
                if not isinstance(declaration, dict) or not isinstance(declaration.get("effect"), dict):
                    return facts
                effects.append(declaration["effect"])
        generation = False
        for effect in effects:
            if not isinstance(effect, dict):
                return facts
            kind = effect.get("effect_type")
            if not isinstance(kind, str) or not kind:
                return facts
            if kind in {"generation.publish_v1", "generation.create_with_variant"}:
                try:
                    self._validate_settlement_effect(
                        effect, project_id=project_id,
                        input_object_ids=spec["input_object_ids"],
                    )
                except (ValidationError, ConflictError, NotFoundError):
                    return facts
                generation = True
        facts["is_generation"] = generation
        return facts

    def _managed_render_object_bytes(self, project_id, object_id, *, media_type, expected_size=None):
        """Read one reachable prepared-scene object under project/CAS integrity."""
        match = OBJECT_ID_RE.fullmatch(object_id) if isinstance(object_id, str) else None
        if match is None or object_id != "sha256:" + match.group(1):
            raise ValidationError("prepared scene requires canonical SHA-256 object identities")
        digest = match.group(1)
        row = self.conn.execute(
            "SELECT o.* FROM objects o JOIN project_objects po ON po.digest=o.digest "
            "WHERE po.project_id=? AND o.digest=? AND po.relation='managed'",
            (project_id, digest),
        ).fetchone()
        if row is None:
            raise ConflictError("prepared scene object is not associated with the task project", details={"object_id": object_id})
        if row["media_type"] != media_type or (expected_size is not None and row["size"] != expected_size):
            raise ConflictError("prepared scene object metadata does not match its package", details={"object_id": object_id})
        root_fd = prefix_fd = fd = None
        try:
            root_fd = os.open(self.cas_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            prefix_fd = os.open(digest[:2], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
            fd = os.open(digest[2:], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=prefix_fd)
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != row["size"] or metadata.st_size > 64 * 1024 * 1024:
                raise ConflictError("prepared scene object size or file integrity failed", details={"object_id": object_id})
            chunks = []
            while block := os.read(fd, 1024 * 1024):
                chunks.append(block)
            data = b"".join(chunks)
            if len(data) != row["size"] or hashlib.sha256(data).hexdigest() != digest:
                raise ConflictError("prepared scene object digest or size integrity failed", details={"object_id": object_id})
            return data
        except OSError as exc:
            raise ConflictError("prepared scene object bytes are missing or inaccessible", details={"object_id": object_id}) from exc
        finally:
            for value in (fd, prefix_fd, root_fd):
                if value is not None:
                    os.close(value)

    def _freeze_prepared_scene_objects(self, project_id, config, ordered_input_ids):
        """Derive only the current self-contained package/HTML scene closure."""
        def reject_json_constant(value):
            raise ValueError(f"invalid JSON constant {value}")

        scene_objects = []
        verified = {}
        for clip in config.get("clips", []):
            if not isinstance(clip, dict) or clip.get("clipType") != "haus.astrid.liveScene":
                continue
            app = clip.get("app")
            scene = app.get("liveScene") if isinstance(app, dict) else None
            source = scene.get("source") if isinstance(scene, dict) else None
            if not isinstance(source, dict) or not isinstance(scene.get("revision"), str) or source.get("objectId") != scene.get("revision") or source.get("revision") != scene.get("revision"):
                raise ValidationError("prepared scene source and package revision must match")
            package_id = source["objectId"]
            if package_id not in verified:
                package_bytes = self._managed_render_object_bytes(project_id, package_id, media_type="application/json")
                try:
                    package_body = package_bytes.decode("utf-8")
                    body = json.loads(package_body, parse_constant=reject_json_constant)
                except (UnicodeError, ValueError) as exc:
                    raise ValidationError("prepared scene package must contain valid UTF-8 JSON") from exc
                manifest = body.get("manifest") if isinstance(body, dict) else None
                entry = body.get("entry") if isinstance(body, dict) else None
                if not isinstance(manifest, dict) or type(manifest.get("formatVersion")) is not int or manifest["formatVersion"] != 1:
                    raise ValidationError("unsupported prepared scene manifest format")
                entry_name = manifest.get("entry")
                if not isinstance(entry_name, str) or not re.fullmatch(r"[\w./-]+\.html", entry_name) or ".." in entry_name.split("/"):
                    raise ValidationError("invalid prepared scene manifest entry")
                for key in ("duration", "authoredFps"):
                    value = manifest.get(key)
                    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                        raise ValidationError(f"invalid prepared scene manifest {key}")
                if body.get("assets") != []:
                    raise ValidationError("prepared scene assets must be an empty array")
                if not isinstance(entry, dict) or entry.get("object_id") != entry.get("digest") or entry.get("media_type") != "text/html" or type(entry.get("size")) is not int or entry["size"] < 1:
                    raise ValidationError("invalid prepared scene entry metadata")
                if entry.get("filename") is not None and (not isinstance(entry["filename"], str) or not entry["filename"]):
                    raise ValidationError("invalid prepared scene entry filename")
                entry_bytes = self._managed_render_object_bytes(project_id, entry["object_id"], media_type="text/html", expected_size=entry["size"])
                try:
                    html = entry_bytes.decode("utf-8")
                except UnicodeError as exc:
                    raise ValidationError("prepared scene entry must contain UTF-8 HTML") from exc
                if not html.strip():
                    raise ValidationError("prepared scene entry must not be empty")
                verified[package_id] = (package_body, html, entry, len(package_bytes))
            package_body, html, entry, package_size = verified[package_id]
            if scene.get("packageBody") != package_body or scene.get("html") != html:
                raise ConflictError("prepared scene inline envelope disagrees with immutable package or entry bytes")
            for object_id in (package_id, entry["object_id"]):
                if object_id not in ordered_input_ids:
                    ordered_input_ids.append(object_id)
            scene_objects.append({"clip_id": clip.get("id"), "package_object_id": package_id, "package_size": package_size, "entry_object_id": entry["object_id"], "entry_size": entry["size"]})
        return scene_objects

    @staticmethod
    def _project_output_timeline(config, registry):
        """Project authored source lanes away only at the immutable render boundary."""
        tracks = config.get("tracks", []) if isinstance(config, dict) else []
        source_track_ids = set()
        if isinstance(tracks, list):
            for track in tracks:
                if not isinstance(track, dict):
                    continue
                role = track.get("role")
                if "role" in track and role not in ("output", "source"):
                    raise ValidationError(
                        "timeline track role must be 'output' or 'source'",
                        details={"track_id": track.get("id"), "role": role},
                    )
                if role == "source" and isinstance(track.get("id"), str):
                    source_track_ids.add(track["id"])

        authored_clips = config.get("clips", []) if isinstance(config, dict) else []
        source_clips = []
        output_clips = []
        source_asset_ids = set()
        output_asset_ids = set()
        for clip in authored_clips:
            if isinstance(clip, dict) and isinstance(clip.get("track"), str) and clip["track"] in source_track_ids:
                source_clips.append(clip)
                if isinstance(clip.get("asset"), str) and clip["asset"]:
                    source_asset_ids.add(clip["asset"])
                continue
            output_clips.append(clip)
            if isinstance(clip, dict) and isinstance(clip.get("asset"), str) and clip["asset"]:
                output_asset_ids.add(clip["asset"])
        if source_clips and not output_clips:
            raise ValidationError("source-only timeline has no output clips to render")

        projected_config = copy.deepcopy(config)
        projected_registry = copy.deepcopy(registry)
        if isinstance(tracks, list):
            projected_config["tracks"] = [
                track for track in tracks
                if not (isinstance(track, dict) and track.get("role") == "source")
            ]
        if isinstance(authored_clips, list):
            projected_config["clips"] = output_clips
        assets = projected_registry.get("assets") if isinstance(projected_registry, dict) else None
        if isinstance(assets, dict):
            projected_registry["assets"] = {
                asset_id: asset
                for asset_id, asset in assets.items()
                if asset_id not in source_asset_ids or asset_id in output_asset_ids
            }
        return projected_config, projected_registry

    def freeze_clip_render_request(self, request):
        """Resolve the browser's closed selector under the admission write fence.

        The saved revision must still be the current head. Only Runtime may
        construct the snapshot/authority passed to the trusted clip provider.
        The HTTP route keeps this transaction through ordinary task admission.
        """
        required = {"project", "revision", "clip"}
        if (not isinstance(request, dict) or not required <= set(request)
                or set(request) - (required | {"quality"})
                or any(not isinstance(request[field], str) or not request[field].strip() for field in required)):
            raise ValidationError("clip render requires exactly project, revision and clip, with optional quality")
        if request.get("quality", "full") not in ("full", "preview"):
            raise ValidationError("clip render quality must be full or preview")
        project_id = self._project(request["project"])["id"]
        revision = self.conn.execute(
            "SELECT timeline_id FROM parent_composition_revisions WHERE id=? AND project_id=?",
            (request["revision"], project_id),
        ).fetchone()
        if revision is None:
            raise NotFoundError("clip render revision is not in the selected project")
        frozen, _, snapshot = self._freeze_managed_render_inputs(project_id, {"params": {
            "timeline_ref": revision["timeline_id"],
            "canonical_head_revision_id": request["revision"],
        }}, [])
        return snapshot, frozen["inputs"]["timeline_authority"]

    def _freeze_managed_render_inputs(self, project_id, spec, supplied_input_object_ids, replay_authority=None):
        """Freeze a managed ``rendering.render`` timeline at admission.

        Some consumers submit the reference shape directly instead of going
        through Astrid's managed-render helper.  Runtime is the authenticated
        project/timeline authority, so it may resolve that reference once and
        carry the resulting immutable snapshot into the claimed task. The
        generic host receives only the immutable snapshot; it never gets
        project or timeline read scope while processing that task.
        """
        if not isinstance(spec, dict):
            raise ValidationError("task spec must be an object")
        params = spec.get("params")
        if isinstance(params, dict) and "canonical_revision" in params and "timeline_ref" not in params:
            raise ValidationError("render canonical_revision requires timeline_ref")
        if not isinstance(params, dict) or "timeline_ref" not in params:
            return spec, supplied_input_object_ids, None
        frozen = json.loads(canonical_json(spec))
        params = frozen["params"]
        historical = params.get("canonical_revision")
        if "canonical_revision" in params:
            fields = {"project_id", "timeline_id", "revision_id", "publication_id", "content_digest"}
            if (not isinstance(historical, dict) or set(historical) != fields
                    or any(not isinstance(value, str) or not value.strip() for value in historical.values())
                    or re.fullmatch(r"sha256:[0-9a-f]{64}", historical["content_digest"]) is None):
                raise ValidationError("render canonical_revision must be a closed five-field revision selector")

        def revision_mismatch(field):
            raise ConflictError("render revision does not match the selected publication",
                                details={"reason": "render_revision_mismatch", "field": field})

        def revision_integrity(dependency_id):
            raise ConflictError("retained render revision input is missing or corrupt",
                                details={"reason": "render_revision_integrity", "dependency_id": dependency_id})

        timeline_ref = params.get("timeline_ref")
        if not isinstance(timeline_ref, str) or not timeline_ref.strip():
            raise ValidationError("rendering.render timeline_ref must be a non-empty project-scoped selector")
        timeline_ref = timeline_ref.strip()
        params["timeline_ref"] = timeline_ref
        if project_id is None:
            raise ValidationError("rendering.render timeline_ref requires a project")
        inputs = frozen.get("inputs")
        if inputs is None:
            inputs = {}
            frozen["inputs"] = inputs
        if not isinstance(inputs, dict):
            raise ValidationError("rendering.render inputs must be an object")
        if historical is not None:
            context = frozen.get("authority_context")
            if (any("timeline_snapshot_ref" in location for location in (frozen, params, inputs))
                    or isinstance(context, dict) and any(key in context for key in (
                        "filmstrip_snapshot", "input_snapshot", "capture_snapshot",
                        "filmstrip_snapshot_ref", "input_snapshot_ref", "capture_snapshot_ref"))):
                raise ValidationError("historical render snapshot provenance is Runtime-owned")
        for field, message in (
            ("timeline", "managed rendering does not accept a caller-supplied timeline path"),
            ("assets_registry", "managed rendering does not accept a caller-supplied assets registry path"),
            ("materialized_root", "managed rendering materialization is host-owned"),
            ("materialized_objects", "managed rendering materialization is host-owned"),
            ("timeline_snapshot", "managed rendering timeline_snapshot is Runtime-owned"),
            ("timeline_authority", "managed rendering timeline_authority is Runtime-owned"),
        ):
            if any(location.get(field) not in (None, "") for location in (inputs, params, frozen)):
                raise ValidationError(message)
        supplied_input_ref = inputs.get("timeline_ref")
        if supplied_input_ref not in (None, "", timeline_ref):
            raise ConflictError("render timeline_ref bindings conflict")
        supplied_version = params.get("expected_version")
        if supplied_version is not None and (
            isinstance(supplied_version, bool)
            or not isinstance(supplied_version, int)
            or supplied_version < 1
        ):
            raise ValidationError("render expected_version must be a positive integer")
        selector = params.get("selector")
        if selector is not None and (not isinstance(selector, str) or not selector.strip()):
            raise ValidationError("render selector must be a non-empty string")
        output_policy = params.get("output_policy")
        if output_policy is not None and not isinstance(output_policy, dict):
            raise ValidationError("render output_policy must be an object")

        if replay_authority is not None:
            row = {"id": replay_authority["timeline_id"]}
            document = {"version": replay_authority["config_version"]}
            content = {"slug": replay_authority["timeline_slug"]}
            head = {"revision_id": replay_authority.get("parent_revision_id")}
            if head["revision_id"] is None:
                raise ConflictError("persisted render revision identity is unavailable")
        else:
            rows = self.conn.execute(
                "SELECT id, archived_at, version FROM timelines WHERE project_id=? ORDER BY created_at, id",
                (project_id,),
            ).fetchall()
            matches = []
            for row in rows:
                document = self.conn.execute(
                    "SELECT content_json, version FROM project_documents WHERE id=? AND project_id=?",
                    (f"timeline:{row['id']}", project_id),
                ).fetchone()
                content = json.loads(document["content_json"]) if document else {}
                slug = content.get("slug") if isinstance(content, dict) else None
                if timeline_ref in {str(row["id"]), str(slug or "")}:
                    matches.append((row, document, content))
            if not matches:
                raise NotFoundError(
                    "timeline_ref is not in the selected project",
                    details={"project_id": project_id, "timeline_ref": timeline_ref},
                )
            if len(matches) != 1:
                raise ConflictError("timeline_ref is ambiguous within the selected project")
            row, document, content = matches[0]
            if row["archived_at"]:
                raise ConflictError(
                    "timeline_ref identifies an archived timeline",
                    details={"timeline_id": row["id"], "timeline_ref": timeline_ref},
                )
            head = self.conn.execute(
                "SELECT revision_id FROM parent_composition_heads WHERE project_id=? AND timeline_id=?",
                (project_id, row["id"]),
            ).fetchone()
        publication_id = None
        if historical is not None:
            from .errors import RuntimeErrorBase
            from .timeline_commit import CommitRejected
            from .timeline_commit_store import TimelineCommitStore
            from .timeline_commit_validation import validate_commit_value

            for field, actual in (("project_id", project_id), ("timeline_id", row["id"])):
                if historical[field] != actual:
                    revision_mismatch(field)
            # Mutable expectations still guard CURRENT state on first admission.
            # An exact retry retains the original admission's frozen expectations.
            if replay_authority is None:
                current = self.conn.execute(
                    "SELECT payload_json FROM parent_composition_revisions WHERE id=? AND project_id=? AND timeline_id=?",
                    (head["revision_id"] if head else None, project_id, row["id"]),
                ).fetchone() if "canonical_occurrence_ids" in params else None
                expectations = {
                    "canonical_project_id": project_id,
                    "canonical_parent_document_id": row["id"],
                    "canonical_head_revision_id": head["revision_id"] if head else None,
                    "canonical_occurrence_ids": [item.get("occurrence_id") for item in
                        json.loads(current["payload_json"])["occurrences"]] if current else [],
                }
                for key, actual in expectations.items():
                    if key in params and params[key] != actual:
                        raise ConflictError(f"render {key} does not match the canonical timeline",
                                            details={"expected": params[key], "actual": actual})
            commits = TimelineCommitStore(self, validate_prepared=lambda value: validate_commit_value(value, "PreparedCommit"))
            try:
                entry = commits.history_entry(
                    project_id, row["id"], historical["publication_id"], allow_archived=True,
                )
            except (CommitRejected, RuntimeErrorBase, KeyError, TypeError, ValueError):
                revision_mismatch("publication_id")
            if entry["revision_id"] != historical["revision_id"]:
                selected = self.conn.execute(
                    "SELECT content_digest FROM parent_composition_revisions WHERE id=? AND project_id=? AND timeline_id=?",
                    (historical["revision_id"], project_id, row["id"]),
                ).fetchone()
                if selected is not None and selected["content_digest"] == historical["content_digest"]:
                    revision_mismatch("publication_id")
                revision_mismatch("revision_id")
            accepted = entry["receipt"]["result"]
            if entry["intent"] != "recorded" and (
                    entry["receipt"]["command_kind"] != "parent_composition.publish"
                    or accepted.get("project_id") != project_id or accepted.get("timeline_id") != row["id"]
                    or accepted.get("parent_revision_id") != historical["revision_id"]
                    or entry["receipt"]["event_ids"] != [str(accepted.get("event_id"))]):
                revision_mismatch("publication_id")
            accepted_document = accepted.get("canonical_document")
            accepted_parent = accepted_document["parent_revision"] if accepted_document is not None else accepted
            if accepted_parent["content_digest"] != historical["content_digest"]:
                revision_mismatch("content_digest")
            # Check bytes and project custody before loading the closure, which
            # also verifies retained Document pins and all revision images.
            manifest = accepted_document["dependency_manifest"] if accepted_document is not None else accepted["dependency_manifest"]
            def verify_media(object_id):
                bare = object_id.removeprefix("sha256:")
                media = self.conn.execute(
                    "SELECT o.size FROM objects o JOIN project_objects p ON p.digest=o.digest "
                    "WHERE p.project_id=? AND p.relation='managed' AND o.digest=?", (project_id, bare),
                ).fetchone()
                try:
                    if (media is None or self._cas_size(bare) != media["size"] or self._cas_digest(bare) != bare):
                        revision_integrity(object_id)
                except (OSError, ValueError):
                    revision_integrity(object_id)

            for pin in manifest["media"]:
                if pin["content_digest"] != pin["media_id"]:
                    revision_integrity(pin["media_id"])
                verify_media(pin["media_id"])
            try:
                retained = commits.revision_closure(
                    project_id, row["id"], historical["revision_id"], allow_archived=True,
                )
                if (retained["parent_revision"]["content_digest"] != historical["content_digest"]
                        or (accepted_document is not None and retained != accepted_document)):
                    revision_integrity(historical["revision_id"])
            except (CommitRejected, RuntimeErrorBase, KeyError, TypeError, ValueError, OSError):
                revision_integrity(historical["revision_id"])
            from .timeline_commit_inputs import (
                PROJECT_PACK_KIND,
                pack_snapshot_objects,
                validate_pack_snapshot_objects,
            )
            for pin in retained["dependency_manifest"]["documents"]:
                source = self.conn.execute(
                    "SELECT c.content_json, b.kind FROM timeline_document_input_contents c "
                    "JOIN timeline_document_input_bindings b ON b.content_digest=c.content_digest "
                    "WHERE b.project_id=? AND b.document_id=? AND b.document_version=? AND b.content_digest=?",
                    (project_id, pin["document_id"], pin["version"], pin["content_digest"]),
                ).fetchone()
                try:
                    if source["kind"] == PROJECT_PACK_KIND:
                        pack_content = json.loads(source["content_json"])
                        validate_pack_snapshot_objects(self.conn, project_id, pack_content)
                        for descriptor in pack_snapshot_objects(pack_content):
                            verify_media(descriptor["object_id"])
                except (RuntimeErrorBase, KeyError, TypeError, ValueError):
                    revision_integrity(pin["document_id"])
            publication_id = historical["publication_id"]
            head = {"revision_id": historical["revision_id"]}
        parent = None
        seam_report = None
        seam_metadata = None
        dependency_digests = []
        occurrences = []
        if head is not None and head["revision_id"] is not None:
            parent = self.conn.execute(
                "SELECT * FROM parent_composition_revisions WHERE project_id=? AND timeline_id=? AND id=?",
                (project_id, row["id"], head["revision_id"]),
            ).fetchone()
            if parent is None:
                raise ConflictError("canonical parent head is outside its project/timeline or missing")
            payload = json.loads(parent["payload_json"])
            if "sha256:" + hashlib.sha256(canonical_json(payload).encode()).hexdigest() != parent["content_digest"]:
                raise ConflictError("canonical parent revision content integrity failed")
            if not isinstance(payload, dict):
                raise ValidationError("canonical parent payload must be an object")
            occurrences = payload.get("occurrences")
            if not isinstance(occurrences, list):
                raise ValidationError("canonical parent occurrences must be a list")
            closure_parent, closure_shots, closure_internal = load_closure(self.conn, project_id, row["id"], parent)
            # Keep the materialized closure even when seam diagnostics warn;
            # the report is returned in timeline_authority for app review.
            seam_report, seam_metadata = admit_closure(closure_parent, closure_shots, closure_internal, timeline_id=row["id"], materialize=True)
            content = {**content, "config": copy.deepcopy(payload.get("config")), "registry": copy.deepcopy(payload.get("registry"))}
            content["config"]["clips"] = copy.deepcopy(parent_clips(payload))
            dependency_digests = [dict(item) for item in self.conn.execute(
                "SELECT dependency_kind, dependency_id, content_digest FROM composition_revision_dependencies WHERE parent_revision_id=? ORDER BY ordinal, dependency_kind, dependency_id",
                (parent["id"],),
            )]
        expectations = {
            "canonical_project_id": project_id,
            "canonical_parent_document_id": row["id"],
            "canonical_head_revision_id": parent["id"] if parent is not None else None,
            "canonical_occurrence_ids": [item.get("occurrence_id") for item in occurrences],
        }
        for key, actual in expectations.items():
            if historical is None and key in params and params[key] != actual:
                raise ConflictError(f"render {key} does not match the canonical timeline", details={"expected": params[key], "actual": actual})
        if not isinstance(content, dict) or not isinstance(content.get("config"), dict) or not isinstance(content.get("registry"), dict):
            raise ValidationError("canonical timeline config and registry must be objects")
        config = content["config"]
        registry = content["registry"]
        assets = registry.get("assets", {})
        if not isinstance(assets, dict):
            raise ValidationError("canonical timeline registry assets must be an object")

        # The old render admission path expanded ``clipType: "shot"`` by
        # reopening mutable child documents.  Canonical composition publication
        # already freezes the parent/child closure; accepting the old shape here
        # would silently reintroduce a second timeline authority.  Keep the
        # authored legacy bytes available for offline migration/recovery, but
        # fail closed at the public render boundary.
        raw_clips = config.get("clips", [])
        if not isinstance(raw_clips, list):
            raise ValidationError("canonical timeline config clips must be a list")
        legacy_shots = [
            str(clip.get("id", index))
            for index, clip in enumerate(raw_clips)
            if isinstance(clip, dict) and clip.get("clipType") == "shot"
        ]
        if legacy_shots:
            raise ConflictError(
                "legacy clipType 'shot' render admission is retired; publish a canonical parent composition",
                details={"clip_ids": legacy_shots, "replacement": "publishParentComposition"},
            )
        source_config = config
        source_registry = registry
        if seam_metadata is not None and occurrences:
            source_config = seam_metadata["render_config"]
            source_registry = seam_metadata["render_registry"]
        expanded_config, expanded_registry = self._project_output_timeline(source_config, source_registry)

        expanded_assets = expanded_registry.get("assets", {})
        if not isinstance(expanded_assets, dict):
            raise ValidationError("expanded render registry assets must be an object")
        ordered_input_ids = []
        managed_media = {}
        for asset_name, asset in expanded_assets.items():
            if not isinstance(asset, dict):
                raise ValidationError("canonical timeline registry assets must contain objects")
            media_id = asset.get("media_id") or asset.get("object_id")
            if not isinstance(media_id, str) or not media_id.strip():
                raise ValidationError(
                    f"canonical timeline asset {asset_name!r} has no runtime media identity"
                )
            digest = next(
                (
                    value
                    # A content-addressed media_id is itself the immutable
                    # CAS digest; opaque media IDs still need a digest field.
                    for key in ("content_sha256", "object_id", "digest", "sha256", "hash", "media_id")
                    for value in (asset.get(key),)
                    if isinstance(value, str) and OBJECT_ID_RE.fullmatch(value)
                ),
                None,
            )
            if digest is None:
                raise ValidationError(
                    f"canonical timeline asset {asset_name!r} has no runtime content digest"
                )
            normalized = "sha256:" + OBJECT_ID_RE.fullmatch(digest).group(1)
            # Freeze object bindings, not browser presentation locators. Only
            # an exact same-origin Runtime object route for this content-
            # addressed media_id is redundant; real locators remain refused.
            asset = dict(asset)
            media_match = OBJECT_ID_RE.fullmatch(asset["media_id"]) if isinstance(asset.get("media_id"), str) else None
            for field in ("url", "uri", "sourceUrl", "remoteUrl", "path", "source_path", "locator", "realm", "file"):
                if field not in asset:
                    continue
                locator = asset[field]
                route = re.fullmatch(r"/(?:api/runtime/)?v1/objects/([^/?#]+)", locator) if isinstance(locator, str) else None
                target = OBJECT_ID_RE.fullmatch(unquote(route.group(1))) if route else None
                if (field == "realm" or media_match is None or target is None
                        or target.group(1) != media_match.group(1)
                        or normalized != "sha256:" + media_match.group(1)):
                    raise ValidationError(f"canonical timeline asset {asset_name!r} contains an unmanaged locator")
                del asset[field]
            # Worker inputs are managed render bindings, not editor/gallery
            # records. Keep media characteristics used by the composition;
            # presentation URLs and generation/provenance metadata stay only
            # in the immutable authored revision. Check real locators above
            # before projecting so they can never disappear into this step.
            asset = {key: asset[key] for key in ("type", "duration", "resolution", "fps") if key in asset}
            asset.update(media_id=media_id, content_sha256=normalized.removeprefix("sha256:"))
            expanded_assets[asset_name] = asset
            if normalized not in ordered_input_ids:
                ordered_input_ids.append(normalized)
            previous = managed_media.get(media_id)
            if previous is not None and previous != normalized:
                raise ConflictError(
                    f"canonical render registry contains conflicting digests for media_id {media_id!r}"
                )
            managed_media[media_id] = normalized
        try:
            scene_objects = self._freeze_prepared_scene_objects(project_id, expanded_config, ordered_input_ids)
        except ConflictError as exc:
            if historical is None:
                raise
            revision_integrity((exc.details or {}).get("object_id", historical["revision_id"]))
        if historical is not None:
            for object_id in ordered_input_ids:
                verify_media(object_id)
        supplied = list(supplied_input_object_ids or [])
        if supplied:
            normalized_supplied = []
            for value in supplied:
                match = OBJECT_ID_RE.fullmatch(value) if isinstance(value, str) else None
                if match is None:
                    raise ValidationError("input_object_ids must contain sha256 object IDs")
                normalized_supplied.append("sha256:" + match.group(1))
            if normalized_supplied != ordered_input_ids:
                raise ConflictError(
                    "render input_object_ids do not match the canonical timeline registry",
                    details={"expected": ordered_input_ids, "actual": normalized_supplied},
                )

        config_version = int(document["version"] if document else row["version"])
        if supplied_version is not None and supplied_version != config_version:
            raise ConflictError(
                "render expected_version does not match the canonical timeline",
                details={"expected": supplied_version, "actual": config_version},
            )
        config_hash = hashlib.sha256(canonical_json(config).encode()).hexdigest()
        registry_hash = hashlib.sha256(canonical_json(registry).encode()).hexdigest()
        materialized_registry_hash = hashlib.sha256(canonical_json(expanded_registry).encode()).hexdigest()
        event = self.conn.execute(
            "SELECT id, event_hash FROM timeline_events WHERE timeline_id=? AND id=?",
            (row["id"], entry["receipt"]["event_ids"][-1]),
        ).fetchone() if historical is not None else self.conn.execute(
            "SELECT id, event_hash FROM timeline_events WHERE timeline_id=? ORDER BY id DESC LIMIT 1",
            (row["id"],),
        ).fetchone()
        authority = {
            "authority": "kernel",
            "project_id": project_id,
            "project_slug": self._project(project_id)["slug"],
            "timeline_id": row["id"],
            "timeline_ulid": row["id"],
            "timeline_slug": content.get("slug", row["id"]),
            "config_version": config_version,
            "head_event_id": str(event["id"] if event else f"timeline:{row['id']}:{config_version}"),
            "head_hash": event["event_hash"] if event else config_hash,
            "config_hash": config_hash,
            "registry_hash": registry_hash,
            "materialized_registry_hash": materialized_registry_hash,
            "managed_media_admissions": managed_media,
        }
        if parent is not None:
            authority.update({
                "parent_revision_id": parent["id"],
                "parent_content_digest": parent["content_digest"],
                "dependency_digests": dependency_digests,
                "snapshot_digest": "sha256:" + hashlib.sha256(canonical_json({"config": expanded_config, "registry": expanded_registry}).encode()).hexdigest(),
                "input_object_ids": list(ordered_input_ids),
                "scene_objects": scene_objects,
                "visual_seam_report": seam_report,
            })
        if publication_id is not None:
            authority["publication_id"] = publication_id
        if replay_authority is not None:
            authority = copy.deepcopy(replay_authority)
            authority.pop("storage_estimate", None)
        inputs["timeline_ref"] = timeline_ref
        inputs["timeline_authority"] = authority
        for field in ("selector", "profile", "output_name"):
            if field in params:
                if field in inputs and inputs[field] != params[field]:
                    raise ConflictError(f"render {field} bindings conflict")
                inputs[field] = params[field]
        return frozen, ordered_input_ids, {"config": expanded_config, "registry": expanded_registry}

    def _derive_managed_render_storage_estimate(self, config, registry, ordered_input_ids, profile=None):
        """Derive expected whole-task usage from Runtime-owned inputs.

        Runtime owns exact CAS object sizes and immutable snapshot bytes.
        Profile validation remains a host concern, while this admission
        budget also covers the current Remotion default fallback's encoded
        frame sequence (JPEG95 for opaque output, PNG for alpha output),
        consistent with Astrid's storage estimate.
        """
        if profile is not None and not isinstance(profile, dict):
            raise ValidationError("render profile must be an object")
        profile = profile or {}
        if profile:
            required_profile = {
                "width", "height", "fps_rational", "time_base", "container",
                "video_codec", "video_profile", "video_level", "pixel_format",
                "duration_tolerance",
            }
            optional_profile = {"audio_codec", "audio_sample_rate", "audio_channel_layout"}
            unknown = set(profile) - required_profile - optional_profile
            missing = required_profile - set(profile)
            if unknown or missing:
                raise ValidationError(
                    "render profile has invalid fields",
                    details={"missing": sorted(missing), "unknown": sorted(unknown)},
                )
            audio_fields = optional_profile.intersection(profile)
            if audio_fields and audio_fields != optional_profile:
                raise ValidationError("render profile audio fields must be supplied together")
            for field in ("container", "video_codec", "pixel_format"):
                if not isinstance(profile[field], str) or not profile[field]:
                    raise ValidationError(f"render profile {field} must be a non-empty string")
            if isinstance(profile["duration_tolerance"], bool) or not isinstance(profile["duration_tolerance"], int) or profile["duration_tolerance"] < 0:
                raise ValidationError("render profile duration_tolerance must be a non-negative integer")
        width = profile.get("width", 1920)
        height = profile.get("height", 1080)
        if isinstance(width, bool) or not isinstance(width, int) or width < 1:
            raise ValidationError("render profile width must be a positive integer")
        if isinstance(height, bool) or not isinstance(height, int) or height < 1:
            raise ValidationError("render profile height must be a positive integer")
        fps_rational = profile.get("fps_rational", [30, 1])
        if (
            not isinstance(fps_rational, list)
            or len(fps_rational) != 2
            or any(isinstance(value, bool) or not isinstance(value, int) or value < 1 for value in fps_rational)
        ):
            raise ValidationError("render profile fps_rational must be [positive numerator, positive denominator]")
        if profile:
            time_base = profile.get("time_base")
            if (
                not isinstance(time_base, list)
                or len(time_base) != 2
                or any(isinstance(value, bool) or not isinstance(value, int) or value < 1 for value in time_base)
            ):
                raise ValidationError("render profile time_base must be [positive numerator, positive denominator]")
        fps = fps_rational[0] / fps_rational[1]
        canvas = ((config.get("theme_overrides") or {}).get("visual") or {}).get("canvas", {})
        if not profile:
            if isinstance(canvas, dict):
                width = canvas.get("width", width)
                height = canvas.get("height", height)
                raw_fps = canvas.get("fps", fps)
                if isinstance(width, bool) or not isinstance(width, int) or width < 1:
                    raise ValidationError("canonical timeline canvas width must be a positive integer")
                if isinstance(height, bool) or not isinstance(height, int) or height < 1:
                    raise ValidationError("canonical timeline canvas height must be a positive integer")
                if isinstance(raw_fps, (int, float)) and raw_fps > 0:
                    fps = float(raw_fps)

        object_sizes = {}
        for object_id in ordered_input_ids:
            digest = OBJECT_ID_RE.fullmatch(object_id).group(1)
            row = self.conn.execute("SELECT size FROM objects WHERE digest=?", (digest,)).fetchone()
            if not row:
                raise ConflictError(
                    "canonical timeline media object is not available in Runtime CAS",
                    details={"object_id": object_id},
                )
            object_sizes[digest] = int(row["size"])
        managed_input_bytes = sum(object_sizes.values())
        assets = registry.get("assets", {}) if isinstance(registry, dict) else {}
        managed_entry_bytes = 0
        for asset in assets.values() if isinstance(assets, dict) else ():
            if not isinstance(asset, dict):
                continue
            digest = next((value for key in ("content_sha256", "object_id", "digest", "sha256", "hash") if isinstance((value := asset.get(key)), str) and OBJECT_ID_RE.fullmatch(value)), None)
            if digest is not None:
                managed_entry_bytes += object_sizes[OBJECT_ID_RE.fullmatch(digest).group(1)]
        snapshot_bytes = len(canonical_json(config).encode()) + len(canonical_json(registry).encode())
        render_frames = 1
        clips = config.get("clips", []) if isinstance(config, dict) else []
        if isinstance(clips, list):
            for clip in clips:
                if not isinstance(clip, dict):
                    continue
                # Match the composition clock: all projected clips contribute
                # rounded start + rounded duration, including held media.
                at = _visual_seconds(clip, "at", _visual_finite(clip.get("start"), 0))
                duration = _visual_clip_seconds(clip)
                start_frame = _visual_js_round(at * fps)
                duration_frames = max(1, _visual_js_round(duration * fps))
                render_frames = max(render_frames, start_frame + duration_frames)
        duration_seconds = render_frames / fps
        video_bitrate = max(4_000_000, math.ceil(width * height * fps / 4 / 1000) * 1000)
        encoded_payload = math.ceil(duration_seconds * (video_bitrate + 320_000) / 8)
        output_bytes = max(1024 * 1024, math.ceil(encoded_payload * 1.03) + 1024 * 1024)
        # Remotion's default opaque fallback uses JPEG quality 95; alpha output
        # uses a transparent PNG sequence. Keep admission aligned with the
        # renderer's current output mode rather than charging PNG for every job.
        if _managed_render_uses_alpha(config, profile):
            png_raw_frame_bytes = (4 * width + 1) * height
            frame_sequence_bytes = ((png_raw_frame_bytes * 101 + 99) // 100) * render_frames
        else:
            # Nine 1080p JPEG95 samples from the 5879-frame film used
            # 0.040-0.162 bytes/pixel (mean 0.089). Plan at 0.25; actual
            # volume space, rather than this estimate, guards the render.
            jpeg_frame_bytes = (width * height + 3) // 4
            frame_sequence_bytes = jpeg_frame_bytes * render_frames
        materialization_bytes = (
            managed_input_bytes
            + snapshot_bytes
        )
        # The support probe briefly stages assets, then removes them. The
        # actual render reuses the invocation-owned materialized paths.
        # Its JPEG sequence and a parallel encoder's working file are
        # alternatives; settlement can need one additional CAS output copy.
        scratch_bytes = math.ceil((
            materialization_bytes
            + max(managed_entry_bytes, frame_sequence_bytes, output_bytes)
            + 2 * 1024 * 1024
            + _REMOTION_RUNTIME_WORKSPACE_BYTES
        ) * _MANAGED_RENDER_STORAGE_SAFETY_FACTOR)
        return {"scratch_bytes": int(scratch_bytes), "output_bytes": int(output_bytes)}

    @staticmethod
    def _validate_storage_estimate(storage_estimate):
        """Validate an optional immutable, request-specific disk estimate.

        The estimate is stored in the referenced task spec so admission, claim, and
        replay all use the exact value supplied with the admitted task.  A
        missing estimate deliberately retains the capability-wide fallback.
        """
        if storage_estimate is None:
            return None
        if not isinstance(storage_estimate, dict):
            raise ValidationError("storage_estimate must be an object")
        if any(not isinstance(key, str) for key in storage_estimate):
            raise ValidationError("storage_estimate keys must be strings")
        expected = {"scratch_bytes", "output_bytes"}
        actual = set(storage_estimate)
        if actual != expected:
            raise ValidationError(
                "storage_estimate must contain exactly scratch_bytes and output_bytes",
                details={"missing": sorted(expected - actual), "unexpected": sorted(actual - expected)},
            )
        normalized = {}
        for key in ("scratch_bytes", "output_bytes"):
            value = storage_estimate[key]
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(f"storage_estimate.{key} must be an integer")
            if value < 0 or value > MAX_STORAGE_ESTIMATE_BYTES:
                raise ValidationError(
                    f"storage_estimate.{key} is out of range",
                    details={"minimum": 0, "maximum": MAX_STORAGE_ESTIMATE_BYTES},
                )
            normalized[key] = value
        if normalized["scratch_bytes"] + normalized["output_bytes"] > MAX_STORAGE_ESTIMATE_BYTES:
            raise ValidationError(
                "storage_estimate total is out of range",
                details={"maximum": MAX_STORAGE_ESTIMATE_BYTES},
            )
        return normalized

    @staticmethod
    def _executor_toolchain_digest(row):
        if not row["source_epoch"] or not row["source_digest"]:
            return None
        identity = (row["source_epoch"], row["source_digest"], row["dependency_digest"])
        return hashlib.sha256(canonical_json(identity).encode()).hexdigest()

    def _render_toolchain_digest(self, capability, capability_digest, required_facts):
        """Use the live, Runtime-registered host identity for render reuse."""
        identities = {
            self._executor_toolchain_digest(row)
            for row in self.conn.execute("SELECT * FROM executors")
            if row["source_epoch"] and row["source_digest"]
            and self._executor_can_run(row, capability, capability_digest,
                                       include_storage=False, required_facts=required_facts)
        }
        if len(identities) != 1:
            return None
        return next(iter(identities))

    def _reusable_render_output(self, task_id, render_spec):
        outputs = self.conn.execute(
            "SELECT a.object_digest, a.size, a.filename, a.media_type, l.state FROM managed_output_associations a "
            "JOIN managed_output_lifecycle l ON l.association_id=a.association_id "
            "WHERE a.task_id=? AND a.role!='recoverable_snapshot'", (task_id,),
        ).fetchall()
        if not outputs:
            return False
        params = render_spec.get("params") if isinstance(render_spec.get("params"), dict) else {}
        inputs = render_spec.get("inputs") if isinstance(render_spec.get("inputs"), dict) else {}
        output_name = params.get("output_name") or inputs.get("output_name")
        if not any(output["media_type"].startswith("video/") and (not output_name or output["filename"] == output_name)
                   for output in outputs):
            return False
        for output in outputs:
            if output["state"] in {"expired", "reclaimed"}:
                return False
            try:
                if (self._cas_size(output["object_digest"]) != int(output["size"])
                        or self._cas_digest(output["object_digest"]) != output["object_digest"]):
                    return False
            except (OSError, ValueError):
                return False
        return True

    def create_task(self, capability, spec, project=None, idempotency_key=None, expected_effect=None, capability_digest=None, *, enforce_readiness=False, execution_request=None, capture_validator=None):
        if not capability:
            raise ValidationError("capability is required")
        if not isinstance(spec, dict):
            raise ValidationError("task spec must be an object")
        if "_runtime_render_admission" in spec:
            raise ValidationError("render admission identity is Runtime-owned")
        if "execution_binding" in spec or (
            isinstance(spec.get("spec"), dict)
            and "execution_binding" in spec["spec"]
        ):
            raise ValidationError("caller-supplied execution_binding is not accepted")
        nested_execution_request = "execution_request" in spec or (
            isinstance(spec.get("spec"), dict)
            and "execution_request" in spec["spec"]
        )
        if execution_request is not None:
            execution_request = _normalize_execution_request(
                execution_request, spec.get("input_object_ids", [])
            )
            if nested_execution_request:
                raise ValidationError(
                    "execution_request must be supplied through the first-class admission field"
                )
        elif nested_execution_request:
            raise ValidationError(
                "execution_request must be supplied through the first-class admission field"
            )
        if isinstance(spec, dict) and "required_facts" in spec:
            spec = dict(spec)
            spec["required_facts"] = normalize_execution_facts(spec["required_facts"], field="required_facts")
        with self._mutex, (self._transaction() if capability == "rendering.render" else nullcontext()):
            project_id = self._project(project)["id"] if project else None
            from .timeline_commit_producer_checkpoint import complete_pending_render, validate_pending_render
            checkpoint = validate_pending_render(self, project_id, capability, spec, idempotency_key,
                                                 expected_effect, capability_digest, execution_request)

            def finish(value):
                return complete_pending_render(self, checkpoint, value, idempotency_key)

            if expected_effect is not None and expected_effect != {}:
                # Key existence permits only read-only preparation. Persisted
                # identity below must prove replay before any publication or
                # exemption from new-admission kind validation.
                replay = idempotency_key and self.conn.execute(
                    "SELECT 1 FROM runs WHERE project_id IS ? AND idempotency_key=? "
                    "UNION ALL SELECT 1 FROM command_idempotency "
                    "WHERE command_kind='task.create' AND aggregate_id=? AND idempotency_key=? LIMIT 1",
                    (project_id, idempotency_key, project_id or "unscoped", idempotency_key),
                ).fetchone()
                if not replay:
                    self._settlement_effect_kind(expected_effect)
            replay_spec = None
            if capability == "rendering.render" and idempotency_key:
                prior = self.conn.execute(
                    "SELECT r.* FROM runs r WHERE r.project_id IS ? AND r.idempotency_key=? "
                    "UNION ALL SELECT r.* FROM command_idempotency c JOIN runs r ON r.id=c.primary_stream_id "
                    "WHERE c.command_kind='task.create' AND c.aggregate_id=? AND c.idempotency_key=? "
                    "AND r.project_id IS ? LIMIT 1",
                    (project_id, idempotency_key, project_id or "unscoped", idempotency_key, project_id),
                ).fetchone()
                if prior is not None and prior["spec_digest"] is not None:
                    saved = self._spec(prior)
                    if saved.get("_runtime_render_admission") is not None:
                        replay_spec = saved
                    # Older admissions must still prove full normalized equality
                    # through ordinary freezing; never infer a missing derived floor.

            render_admission = None
            historical_admission = False
            if capability == "rendering.render":
                admitted_spec = spec.get("spec") if isinstance(spec, dict) else None
                params = admitted_spec.get("params") if isinstance(admitted_spec, dict) else None
                historical_admission = isinstance(params, dict) and "canonical_revision" in params
                if historical_admission and not idempotency_key:
                    raise ValidationError("historical render admission requires an idempotency key")
                admitted_spec, frozen_inputs, frozen_snapshot = self._freeze_managed_render_inputs(
                    project_id, admitted_spec, spec.get("input_object_ids", []) if isinstance(spec, dict) else [],
                    replay_spec["spec"]["inputs"]["timeline_authority"] if replay_spec is not None else None,
                )
                spec = dict(spec)
                spec["spec"] = admitted_spec
                spec["input_object_ids"] = frozen_inputs
                if frozen_snapshot is not None:
                    admitted_inputs = admitted_spec.get("inputs", {})
                    profile = admitted_inputs.get("profile") if isinstance(admitted_inputs, dict) else None
                    derived_storage = self._derive_managed_render_storage_estimate(
                        frozen_snapshot["config"],
                        frozen_snapshot["registry"],
                        frozen_inputs,
                        profile=profile,
                    )
                    if replay_spec is not None:
                        derived_storage = replay_spec["_runtime_render_admission"]["storage_estimate"]
                    render_admission = {"storage_estimate": dict(derived_storage)}
                    supplied_storage = spec.get("storage_estimate")
                    if supplied_storage is not None:
                        supplied_storage = self._validate_storage_estimate(supplied_storage)
                        if supplied_storage["scratch_bytes"] or supplied_storage["output_bytes"]:
                            if any(supplied_storage[key] < derived_storage[key] for key in ("scratch_bytes", "output_bytes")):
                                raise ConflictError(
                                    "render storage_estimate understates the Runtime-owned canonical render budget",
                                    details={"required": derived_storage, "actual": supplied_storage},
                                )
                            derived_storage = supplied_storage
                    admitted_spec["inputs"]["timeline_authority"]["storage_estimate"] = derived_storage
                    spec["storage_estimate"] = derived_storage
                    authority = admitted_spec["inputs"]["timeline_authority"]
                    admitted_spec["timeline_snapshot"] = frozen_snapshot
            publications = []
            prepared = {}

            def preflight(snapshot, provenance):
                ref = prepare_snapshot(self.conn, snapshot, provenance, project_id)
                publications.append((snapshot, ref))
                prepared[ref["digest"]] = snapshot
                return ref

            spec, _ = rewrite_spec_snapshots(spec, preflight)
            captures = []
            try:
                snapshot_ids = self._validate_spec_snapshot_refs(
                    spec, project_id, prepared=prepared,
                    capture_validator=lambda snapshot, ref: captures.append((snapshot, ref)),
                )
            except NotFoundError as exc:
                if not (
                    historical_admission
                    and replay_spec is not None
                    and exc.message == "timeline snapshot reference object is missing or corrupt"
                ):
                    raise
                raise ConflictError("retained render snapshot is missing or corrupt", details={
                    "reason": "render_revision_integrity",
                    "dependency_id": spec["spec"]["timeline_snapshot_ref"]["digest"],
                }) from exc
            if snapshot_ids:
                # Only specs that reference snapshots change shape; any other spec keeps its exact
                # bytes, so its admission identity (and legacy replay) is unchanged.
                spec["input_object_ids"] = list(dict.fromkeys([*spec.get("input_object_ids", []), *snapshot_ids]))
            # An exact retry returns its original admission; only a new one is checked for capture authority.
            if capture_validator is not None and not self._admitted_spec_replay(project_id, idempotency_key, spec):
                for snapshot, ref in captures:
                    capture_validator(snapshot, ref)
            predecessors = self._continuation_predecessors(spec)
            with self._transaction():
                request_hash = hashlib.sha256(canonical_json({"capability": capability, "spec": task_spec_for_request_hash(spec), "execution_request": execution_request, "project_id": project_id, "expected_effect": expected_effect, "capability_digest": capability_digest}).encode()).hexdigest()
                aggregate_id = project_id or "unscoped"
                old = None
                old_task = None
                receipt = None
                if idempotency_key:
                    old = self.conn.execute(
                        "SELECT * FROM runs WHERE project_id IS ? AND idempotency_key=?",
                        (project_id, idempotency_key),
                    ).fetchone()
                    if old:
                        old_task = self.conn.execute(
                            "SELECT * FROM tasks WHERE run_id=?", (old["id"],)
                        ).fetchone()
                        if old_task is None:
                            raise ConflictError("persisted task admission identity is unavailable")
                        if old["spec_digest"] is None or old_task["spec_digest"] is None:
                            raise IdempotencyWindowExpired(
                                "task admission is outside its replay and spec retention windows; the command was not executed again"
                            )
                        old_spec = self._spec(old)
                        old_request = self._execution_request_from_row(old_task)
                        # Receipt refresh/reconstruction is permitted only
                        # when persisted admission evidence proves replay
                        # equivalence. The catalog is current readiness, not
                        # the digest authority for an already admitted task.
                        stored_digest = old_task["capability_digest"]
                        spec_digest = old_spec.get("capability_digest")
                        digest_conflict = (
                            any(value is not None and (not isinstance(value, str) or not value)
                                for value in (stored_digest, spec_digest))
                            or (stored_digest is not None and spec_digest is not None
                                and stored_digest != spec_digest)
                        )
                        admitted_digest = stored_digest if stored_digest is not None else spec_digest
                        if capability_digest is not None:
                            digest_conflict = digest_conflict or (
                                not isinstance(admitted_digest, str) or not admitted_digest
                                or capability_digest != admitted_digest
                            )
                        stored_effect = json.loads(old_task["expected_effect_json"]) if old_task["expected_effect_json"] else None
                        if (
                            canonical_json(canonical_task_spec_for_compare(old_spec))
                            != canonical_json(canonical_task_spec_for_compare(spec))
                            or old["capability"] != capability
                            or old_task["capability"] != capability
                            or canonical_json(old_request) != canonical_json(execution_request)
                            or canonical_json(stored_effect or None) != canonical_json(expected_effect or None)
                            or digest_conflict
                        ):
                            raise ConflictError("idempotency key was already used with different input")
                if idempotency_key:
                    receipt = self.conn.execute(
                        "SELECT result_json, request_hash, txn_id, created_at, primary_stream_id FROM command_idempotency WHERE command_kind='task.create' AND aggregate_id=? AND idempotency_key=?",
                        (aggregate_id, idempotency_key),
                    ).fetchone()
                if receipt and old is None:
                    if receipt["txn_id"] is None:
                        raise ConflictError("persisted task admission identity is unavailable")
                    if receipt["request_hash"] != request_hash:
                        raise ConflictError("idempotency key was already used with different input")
                if old is None and receipt is None:
                    if expected_effect is not None and expected_effect != {}:
                        self._settlement_effect_kind(expected_effect)
                if not historical_admission:
                    for snapshot, ref in publications:
                        self._publish_spec_snapshot(snapshot, ref, project_id)
                    self._validate_spec_snapshot_refs(spec, project_id)
                if isinstance(expected_effect, dict) and expected_effect.get("effect_type") == "generation.publish_v1":
                    # The typed GEN publication plan is admitted against the task
                    # project before any durable task/run rows are created. Its
                    # output/member semantics are rechecked against staged bytes
                    # inside the fenced settlement transaction.
                    self._validate_settlement_effect(expected_effect, project_id=project_id)
                    if project_id is None:
                        raise ConflictError("generation.publish_v1 requires a project-scoped task")
                if isinstance(expected_effect, dict) and expected_effect.get("effect_type") == "generation.thumbnail.attach":
                    self._validate_settlement_effect(
                        expected_effect,
                        project_id=project_id,
                        input_object_ids=spec.get("input_object_ids", []) if isinstance(spec, dict) else [],
                    )
                if historical_admission:
                    # The Runtime-built snapshot is not published until every
                    # admission check has passed. Its retained inputs already exist.
                    input_spec = {**spec, "input_object_ids": frozen_inputs}
                    self._validate_task_inputs(project_id, input_spec)
                    if replay_spec is not None:
                        try:
                            self._validate_spec_snapshot_refs(spec, project_id)
                        except NotFoundError as exc:
                            if exc.message != "timeline snapshot reference object is missing or corrupt":
                                raise
                            raise ConflictError("retained render snapshot is missing or corrupt", details={
                                "reason": "render_revision_integrity",
                                "dependency_id": spec["spec"]["timeline_snapshot_ref"]["digest"],
                            }) from exc
                else:
                    self._validate_task_inputs(project_id, spec)
                if idempotency_key:
                    if receipt and receipt["txn_id"] is not None:
                        if receipt["request_hash"] == request_hash:
                            if old_task is not None and (
                                old_task["status"] in {"queued", "running", "cancel_requested"}
                                or (replay_spec is not None and old_task["status"] == "cancelled")
                            ):
                                return finish(self._task_result(old, old_task))
                            if old is None and receipt["primary_stream_id"]:
                                attached_run = self.conn.execute("SELECT * FROM runs WHERE id=?", (receipt["primary_stream_id"],)).fetchone()
                                attached_task = self.conn.execute("SELECT * FROM tasks WHERE run_id=?", (receipt["primary_stream_id"],)).fetchone()
                                if attached_run is not None and attached_task is not None and (
                                    attached_task["status"] in {"queued", "running", "cancel_requested"}
                                    or (replay_spec is not None and attached_task["status"] == "cancelled")
                                ):
                                    return finish(self._task_result(attached_run, attached_task))
                            return finish(command_result(receipt["result_json"], kind="task.create", created_at=receipt["created_at"], connection=self.conn))
                        if old is None:
                            raise ConflictError("idempotency key was already used with different input")
                        # A pre-correction receipt hashed the nested legacy
                        # request as part of spec.  Once the inventoried row
                        # matches the normalized first-class request, refresh
                        # only that receipt's canonical hash/result.
                        result = self._task_result(old, old_task)
                        self.conn.execute(
                            "UPDATE command_idempotency SET request_hash=?, result_json=? WHERE command_kind='task.create' AND aggregate_id=? AND idempotency_key=?",
                            (request_hash, canonical_json(result), aggregate_id, idempotency_key),
                        )
                        return finish(result)
                if old:
                    result = self._task_result(old, old_task)
                    # An absent or legacy partial receipt needs the complete
                    # existing command contract for generated HTTP readback.
                    # Identity was proven above; recording this receipt emits
                    # no new task event and changes no admitted task evidence.
                    if receipt:
                        self.conn.execute(
                            "DELETE FROM command_idempotency WHERE command_kind='task.create' AND aggregate_id=? AND idempotency_key=?",
                            (aggregate_id, idempotency_key),
                        )
                    stream_seq = self.conn.execute(
                        "SELECT COUNT(*) FROM events WHERE run_id=?", (old["id"],)
                    ).fetchone()[0]
                    self._record_command_receipt(
                        "task.create", aggregate_id, idempotency_key, request_hash,
                        result, project_id=project_id or "unscoped", event_ids=(),
                        primary_stream_id=old["id"], resulting_stream_seq=stream_seq,
                    )
                    return finish(result)
                if receipt:
                    raise ConflictError("persisted task admission identity is unavailable")
                toolchain = None
                if idempotency_key:
                    toolchain = (self._render_toolchain_digest(capability, capability_digest, spec.get("required_facts"))
                                 if capability == "rendering.render" else None)
                    render_spec = spec.get("spec") if isinstance(spec.get("spec"), dict) else {}
                    context = render_spec.get("authority_context") if isinstance(render_spec.get("authority_context"), dict) else {}
                    source_digest = context.get("render_toolchain_digest")
                    if not isinstance(source_digest, str) or not source_digest.startswith("sha256:") or not OBJECT_ID_RE.fullmatch(source_digest):
                        toolchain = None
                    candidates = self.conn.execute(
                        "SELECT r.*, t.id AS task_id, t.status AS task_status, t.spec_digest AS task_spec_digest, "
                        "t.capability_digest AS task_digest, t.expected_effect_json AS task_effect_json, "
                        "t.execution_request_json AS task_request_json, t.waiting_reason AS task_waiting_reason "
                        "FROM runs r JOIN tasks t ON t.run_id=r.id "
                        "WHERE r.project_id IS ? AND r.capability=? "
                        "AND t.status IN ('queued','running','cancel_requested','completed') "
                        "ORDER BY r.created_at DESC",
                        (project_id, capability),
                    ).fetchall()
                    for candidate in candidates:
                        prior_spec = self._load_spec(candidate["task_spec_digest"])  # v28: specs live once, by digest
                        if (candidate["task_digest"] != capability_digest
                                or canonical_json(canonical_task_spec_for_compare(prior_spec))
                                   != canonical_json(canonical_task_spec_for_compare(spec))
                                or canonical_json(json.loads(candidate["task_effect_json"]) if candidate["task_effect_json"] else None)
                                   != canonical_json(expected_effect or None)
                                or canonical_json(json.loads(candidate["task_request_json"]) if candidate["task_request_json"] else None)
                                   != canonical_json(execution_request)):
                            continue
                        if candidate["task_waiting_reason"] == "provider_state_unknown":
                            raise ConflictError(
                                "provider/executor state must be reconciled by authorized checkpoint resume before retry",
                                details={"task_id": candidate["task_id"], "run_id": candidate["id"],
                                         "next_action": "resume the original SDK invocation with recovery_path=<original-receipt> and resume=True",
                                         "inspect_command": f"astrid-tools tasks show {candidate['task_id']} --json"},
                            )
                        # Equal payloads do not merge ordinary distinct operations.
                        # Cross-operation semantic reuse is the canonical renderer's
                        # contract; explicit-key retransmission above remains general.
                        active = (capability == "rendering.render"
                                  and candidate["task_status"] in {"queued", "running"})
                        reusable = (candidate["task_status"] == "completed" and capability == "rendering.render"
                                    and toolchain is not None and prior_spec.get("_runtime_reuse_toolchain") == toolchain
                                    and self._reusable_render_output(candidate["task_id"], render_spec))
                        if active or reusable:
                            prior_task = self.conn.execute("SELECT * FROM tasks WHERE id=?", (candidate["task_id"],)).fetchone()
                            prior_run = self.conn.execute("SELECT * FROM runs WHERE id=?", (candidate["id"],)).fetchone()
                            result = self._task_result(prior_run, prior_task)
                            stream_seq = self.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=?", (candidate["id"],)).fetchone()[0]
                            self._record_command_receipt(
                                "task.create", aggregate_id, idempotency_key, request_hash, result,
                                project_id=project_id or "unscoped", event_ids=(),
                                primary_stream_id=candidate["id"], resulting_stream_seq=stream_seq,
                            )
                            return finish(result)
                registered = self.conn.execute("SELECT * FROM capabilities WHERE id=?", (capability,)).fetchone()
                if registered:
                    registered_digest = registered["definition_digest"]
                    if capability_digest is not None and capability_digest != registered_digest:
                        raise ConflictError("capability definition digest does not match registered capability", details={"expected": registered_digest, "actual": capability_digest})
                    capability_digest = registered_digest
                    if registered["status"] != "ready":
                        if enforce_readiness:
                            reason = registered["unavailable_reason"] or f"capability_status_{registered['status']}"
                            fix = str(reason).strip() or "capability is not ready"
                            raise CapabilityUnavailableError(
                                "capability is not ready for admission",
                                details={
                                    "capability_id": capability,
                                    "status": registered["status"],
                                    "reason": reason,
                                    "next_action": f"fix: {fix}; run `astrid doctor --json`, then retry",
                                },
                            )
                        waiting_reason = "capability_unavailable"
                    else:
                        waiting_reason = None
                else:
                    # Keep task admission durable for clients that submit work
                    # before a worker host comes online, but mark it blocked.
                    # The task cannot be claimed until a matching capability
                    # and live executor registration is present.
                    waiting_reason = "capability_unavailable" if capability_digest is not None else None
                storage_estimate = spec.get("storage_estimate")
                if enforce_readiness and waiting_reason is None and not self.matching_live_executor(capability, capability_digest, include_storage=False, required_facts=spec.get("required_facts")):
                    # Queue the durable task while making the unavailable
                    # readiness explicit. Claiming remains impossible until a
                    # matching live executor appears.
                    if spec.get("required_facts") and self.matching_live_executor(capability, capability_digest, include_storage=False):
                        waiting_reason = "waiting_for_executor_facts"
                    else:
                        waiting_reason = "capability_unavailable"
                storage_preflight = self.storage_preflight(capability, storage_estimate=storage_estimate)
                if not storage_preflight["ok"]:
                    message = (
                        f"task admission refused: needs {storage_preflight['required_bytes'] / 1e9:.2f} GB "
                        f"plus {storage_preflight['floor_bytes'] / 1e9:.2f} GB free-space reserve; "
                        f"{storage_preflight['available_bytes'] / 1e9:.2f} GB free. "
                        "Free disk space and try again."
                    )
                    # The Agent command that lists, and with --yes removes,
                    # scratch kept by failed or cancelled attempts. The Runtime
                    # does not inspect or delete that scratch itself.
                    details = dict(storage_preflight)
                    if self.conn.execute(
                        "SELECT 1 FROM tasks WHERE status IN ('failed','cancelled') LIMIT 1"
                    ).fetchone():
                        details["reclaim_command"] = FAILED_ATTEMPT_RECLAIM_COMMAND
                        message += (
                            " Earlier failed or cancelled tasks may have left attempt scratch: "
                            f"`{FAILED_ATTEMPT_RECLAIM_COMMAND}` lists it and "
                            f"`{FAILED_ATTEMPT_RECLAIM_COMMAND} --yes` removes it."
                        )
                    raise ConflictError(message, details=details)
                if predecessors:
                    self._validate_continuation_predecessors(predecessors, project_id)
                    waiting_reason = "waiting_for_dependencies"
                if historical_admission:
                    for snapshot, ref in publications:
                        self._publish_spec_snapshot(snapshot, ref, project_id)
                    self._validate_spec_snapshot_refs(spec, project_id)
                retention_days = configured_spec_retention_days()
                retention_cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat(timespec="milliseconds")
                if self.conn.execute(
                    "SELECT 1 FROM tasks WHERE spec_digest IS NOT NULL "
                    "AND status IN ('completed','failed','cancelled') AND updated_at < ? LIMIT 1",
                    (retention_cutoff,),
                ).fetchone():
                    retire_terminal_specs(self.conn, retention_days=retention_days)
                if capability == "rendering.render":
                    spec = dict(spec)
                    spec["_runtime_reuse_toolchain"] = toolchain
                    if render_admission is not None and authority.get("parent_revision_id") is not None:
                        # The spec already pins the immutable revision and normalized
                        # request. Retain the derived floor before a caller override,
                        # so replay can distinguish zero/default from an oversized budget.
                        spec["_runtime_render_admission"] = render_admission
                timestamp, run_id, task_id = now(), new_id(), new_id()
                digest = self._store_spec(spec)
                self.conn.execute("INSERT INTO runs(id, project_id, capability, spec_digest, status, idempotency_key, created_at, updated_at) VALUES (?, ?, ?, ?, 'queued', ?, ?, ?)", (run_id, project_id, capability, digest, idempotency_key, timestamp, timestamp))
                self.conn.execute("INSERT INTO tasks(id, run_id, capability, spec_digest, status, capability_digest, waiting_reason, expected_effect_json, created_at, updated_at, execution_request_json) VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?)", (task_id, run_id, capability, digest, capability_digest, waiting_reason, canonical_json(expected_effect) if expected_effect else None, timestamp, timestamp, canonical_json(execution_request) if execution_request is not None else None))
                if execution_request is not None:
                    target = execution_request["target"]
                    target_id = target.get("id") or target.get("profile_alias") or target.get("machine_id") or target.get("pod_id")
                    session_id = str(self.conn.execute("SELECT boot_id FROM runtime_lifecycle WHERE id=1").fetchone()[0])
                    self.conn.execute(
                        "INSERT INTO execution_bindings(binding_id, task_id, run_id, attempt_id, lease_id, fence, executor_id, session_id, runtime_epoch, capability_id, profile_revision, profile_digest, release_digest, target_kind, target_id, provider_account_ref, pod_id, storage_json, mounts_json, resolved_target_json, status, created_at, updated_at) VALUES (?, ?, ?, NULL, NULL, 0, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'prepared', ?, ?)",
                        (
                            new_id(), task_id, run_id, session_id,
                            self._current_runtime_epoch(), capability,
                            target.get("profile_revision"), target.get("profile_digest"),
                            target.get("release_digest"), target["kind"], target_id,
                            target.get("provider_account_ref"), target.get("pod_id"),
                            canonical_json(target["storage"]) if target.get("storage") is not None else None,
                            canonical_json(target["mounts"]) if target.get("mounts") is not None else None,
                            canonical_json({"selected": target}), timestamp, timestamp,
                        ),
                    )
                admitted_event_id = self._append_event(run_id, task_id, "task.admitted", {
                    "capability": capability,
                    "classification": self._task_admission_facts(spec, expected_effect, project_id),
                })
                event_ids = [admitted_event_id]
                if predecessors:
                    for ordinal, predecessor_task_id in enumerate(predecessors):
                        self.conn.execute(
                            "INSERT INTO task_dependencies(continuation_task_id, predecessor_task_id, ordinal) VALUES (?, ?, ?)",
                            (task_id, predecessor_task_id, ordinal),
                        )
                    continuation_event = self._admit_continuation(task_id)
                    if continuation_event is not None:
                        event_ids.append(continuation_event)
                run = dict(self.conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone())
                task = dict(self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone())
                result = self._task_result(run, task)
                if idempotency_key:
                    self._record_command_receipt(
                        "task.create", aggregate_id, idempotency_key, request_hash,
                        result, project_id=project_id or "unscoped", event_ids=event_ids,
                        primary_stream_id=run_id, resulting_stream_seq=len(event_ids), created_at=timestamp,
                    )
                return finish(result)

    @staticmethod
    def _continuation_predecessors(spec):
        """Return the ordered predecessor ids for the bounded continuation form."""
        public_spec = spec.get("spec") if isinstance(spec, dict) else None
        dependencies = public_spec.get("runtime_dependencies") if isinstance(public_spec, dict) else None
        if dependencies is None:
            return ()
        if not isinstance(dependencies, dict):
            raise ValidationError("runtime_dependencies must be an object")
        edges = dependencies.get("edges")
        if (
            "edges" not in dependencies
            and set(dependencies) == {"publication"}
            and isinstance(dependencies["publication"], dict)
            and set(dependencies["publication"]) == {"admitted_target"}
        ):
            # A normal producer can retain the original publication target
            # alongside explicit CAS inputs.  Only the edge-bearing shape is
            # the bounded two-predecessor continuation form below.
            return ()
        if not isinstance(edges, list) or len(edges) != 2:
            raise ValidationError("runtime continuation requires exactly two ordered dependency edges")
        aggregation = dependencies.get("aggregation")
        if not isinstance(aggregation, dict) or aggregation.get("kind") != "ordered_cas_inputs":
            raise ValidationError("runtime continuation requires ordered_cas_inputs aggregation")
        if spec.get("input_object_ids"):
            raise ValidationError("runtime continuation inputs are derived from predecessor outputs")
        predecessors = []
        for edge in edges:
            if not isinstance(edge, dict):
                raise ValidationError("runtime dependency edges must be objects")
            predecessor = edge.get("from_task_id")
            if not isinstance(predecessor, str) or not predecessor:
                raise ValidationError("runtime dependency edge requires from_task_id")
            if edge.get("to") != "self" or edge.get("requires_event") != "task.succeeded" or edge.get("fence") != "runtime_task":
                raise ValidationError("runtime dependency edge must require fenced task.succeeded for self")
            predecessors.append(predecessor)
        if len(set(predecessors)) != 2:
            raise ValidationError("runtime continuation predecessor task ids must be unique")
        return tuple(predecessors)

    def _validate_continuation_predecessors(self, predecessors, project_id):
        for predecessor_task_id in predecessors:
            row = self.conn.execute(
                "SELECT runs.project_id FROM tasks JOIN runs ON runs.id=tasks.run_id WHERE tasks.id=?",
                (predecessor_task_id,),
            ).fetchone()
            if not row:
                raise NotFoundError("runtime continuation predecessor task not found", details={"task_id": predecessor_task_id})
            if row["project_id"] != project_id:
                raise ConflictError("runtime continuation predecessor is outside the task project", details={"task_id": predecessor_task_id})

    def _continuation_rows(self, task_id):
        return self.conn.execute(
            "SELECT dependency.ordinal, predecessor.id AS task_id, predecessor.status, predecessor.result_json "
            "FROM task_dependencies AS dependency "
            "JOIN tasks AS predecessor ON predecessor.id=dependency.predecessor_task_id "
            "WHERE dependency.continuation_task_id=? ORDER BY dependency.ordinal",
            (task_id,),
        ).fetchall()

    def _continuation_waiting_reason(self, rows):
        statuses = [row["status"] for row in rows]
        if "cancelled" in statuses:
            return "dependency_cancelled"
        if "failed" in statuses:
            return "dependency_failed"
        if any(status != "completed" for status in statuses):
            return "waiting_for_dependencies"
        return None

    def _admit_continuation(self, task_id):
        """Materialize ordered inputs once, inside the caller's transaction."""
        rows = self._continuation_rows(task_id)
        if not rows:
            return None
        task = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if not task or task["status"] != "queued":
            return None
        if self.conn.execute("SELECT 1 FROM continuation_admissions WHERE continuation_task_id=?", (task_id,)).fetchone():
            return None
        reason = self._continuation_waiting_reason(rows)
        if reason is not None:
            self._set_waiting_reason(task_id, reason)
            return None

        resolved_children = []
        ordered_inputs = []
        for row in rows:
            result = json.loads(row["result_json"] or "{}")
            outputs = result.get("outputs")
            if not isinstance(outputs, list):
                raise ValidationError("runtime continuation predecessor result has no outputs", details={"task_id": row["task_id"]})
            child_outputs = []
            for output in outputs:
                digest = output.get("digest") if isinstance(output, dict) else None
                if not isinstance(digest, str) or not OBJECT_ID_RE.fullmatch(digest):
                    raise ValidationError("runtime continuation predecessor output is invalid", details={"task_id": row["task_id"]})
                # Keep the complete already-validated settlement identity
                # (including role/ordinal/primary fields when present) while
                # deriving the claim's unique CAS input list from its digest.
                child_outputs.append(dict(output))
                if digest not in ordered_inputs:
                    ordered_inputs.append(digest)
            resolved_children.append({"task_id": row["task_id"], "ordinal": int(row["ordinal"]), "outputs": child_outputs})

        spec = self._spec(task)
        spec["input_object_ids"] = ordered_inputs
        spec["spec"]["runtime_dependencies"]["resolved_children"] = resolved_children
        run = self.conn.execute("SELECT project_id FROM runs WHERE id=?", (task["run_id"],)).fetchone()
        self._validate_task_inputs(run["project_id"], spec)
        snapshot = {"children": resolved_children, "input_object_ids": ordered_inputs}
        timestamp = now()
        self.conn.execute(
            "INSERT INTO continuation_admissions(continuation_task_id, dependency_snapshot_json, admitted_at) VALUES (?, ?, ?)",
            (task_id, canonical_json(snapshot), timestamp),
        )
        self.conn.execute(
            "UPDATE tasks SET spec_digest=?, waiting_reason=NULL, updated_at=? WHERE id=? AND status='queued'",
            (self._store_spec(spec), timestamp, task_id),
        )
        return self._append_event(task["run_id"], task_id, "task.continuation_admitted", snapshot)

    def _refresh_continuations_for_predecessor(self, predecessor_task_id):
        rows = self.conn.execute(
            "SELECT continuation_task_id FROM task_dependencies WHERE predecessor_task_id=? ORDER BY continuation_task_id",
            (predecessor_task_id,),
        ).fetchall()
        event_ids = []
        for row in rows:
            event_id = self._admit_continuation(row["continuation_task_id"])
            if event_id is not None:
                event_ids.append(event_id)
            if not self.conn.execute("SELECT 1 FROM continuation_admissions WHERE continuation_task_id=?", (row["continuation_task_id"],)).fetchone():
                dependencies = self._continuation_rows(row["continuation_task_id"])
                self._set_waiting_reason(row["continuation_task_id"], self._continuation_waiting_reason(dependencies))
        return event_ids

    def timeline_render_publication(self, authoring_task_id):
        row = self.conn.execute(
            "SELECT * FROM timeline_render_publications WHERE authoring_task_id=?",
            (authoring_task_id,),
        ).fetchone()
        if row is None:
            return None
        value = dict(row)
        value["prepared"] = json.loads(value.pop("prepared_json"))
        value["result"] = json.loads(value.pop("result_json")) if value.get("result_json") else None
        return value

    def prepare_timeline_render_publication(
        self, authoring_task_id, attempt_id, fence, runtime_epoch, request_hash, prepared
    ):
        """Freeze one publication request before either downstream mutation."""
        with self._transaction():
            current = self.timeline_render_publication(authoring_task_id)
            if current is not None:
                if current["request_hash"] != request_hash:
                    raise ConflictError("authoring task publication payload changed")
                return current
            timestamp = now()
            self.conn.execute(
                "INSERT INTO timeline_render_publications("
                "authoring_task_id, attempt_id, fence, runtime_epoch, request_hash, prepared_json, state, created_at, updated_at"
                ") VALUES (?, ?, ?, ?, ?, ?, 'prepared', ?, ?)",
                (
                    authoring_task_id, attempt_id, int(fence), int(runtime_epoch), request_hash,
                    canonical_json(prepared), timestamp, timestamp,
                ),
            )
            return self.timeline_render_publication(authoring_task_id)

    def complete_timeline_render_publication(
        self, authoring_task_id, *, attempt_id, fence, runtime_epoch,
        timeline_id, timeline_version, render_task_id, render_run_id, result,
    ):
        """Record the link in the caller's timeline-save/task-admission transaction."""
        updated = self.conn.execute(
            "UPDATE timeline_render_publications SET attempt_id=?, fence=?, runtime_epoch=?, state='published', "
            "timeline_id=?, timeline_version=?, render_task_id=?, render_run_id=?, result_json=?, updated_at=? "
            "WHERE authoring_task_id=? AND state='prepared'",
            (
                attempt_id, int(fence), int(runtime_epoch), timeline_id, int(timeline_version),
                render_task_id, render_run_id, canonical_json(result), now(), authoring_task_id,
            ),
        )
        if updated.rowcount != 1:
            raise ConflictError("timeline render publication checkpoint is no longer prepared")
        return self.timeline_render_publication(authoring_task_id)

    def execution_binding(self, task_id):
        row = self.conn.execute(
            "SELECT * FROM execution_bindings WHERE task_id=?", (str(task_id),)
        ).fetchone()
        return self._execution_binding_from_row(row, task_id=task_id)

    def _execution_binding_from_row(self, row, *, task_id, task=None, stored_spec=None, recovery=None, recovery_loaded=False):
        if not row:
            return None
        value = dict(row)
        for field in ("storage_json", "mounts_json"):
            encoded = value.pop(field, None)
            if encoded is not None:
                value[field.removesuffix("_json")] = json.loads(encoded)
        resolved = json.loads(value.pop("resolved_target_json"))
        # v26 stores the one authoritative binding projection in this row.
        # Prepared rows carry only the immutable selector; claimed/released/
        # stale rows additionally carry credential-verified actual placement.
        if isinstance(resolved, dict) and "selected" in resolved:
            value["resolved_target"] = resolved["selected"]
            if isinstance(resolved.get("actual"), dict):
                value["actual_target"] = resolved["actual"]
            if isinstance(resolved.get("verification"), dict):
                value["verification"] = resolved["verification"]
            if resolved.get("executor_incarnation") is not None:
                value["executor_incarnation"] = resolved["executor_incarnation"]
        else:
            # Read compatibility for bindings stored before the v26 projection.
            value["resolved_target"] = resolved
        value["effective_target"] = value["resolved_target"]
        value["placement_version"] = 0
        value["recovery_decision_digest"] = None
        if task is None:
            task = self.conn.execute(
                "SELECT execution_request_json, spec_digest FROM tasks WHERE id=?", (str(task_id),)
            ).fetchone()
        request = self._execution_request_from_row(task, stored_spec=stored_spec) if task else None
        if request is not None:
            value["original_target"] = request["target"]
        if not recovery_loaded:
            recovery = self.placement_recovery(task_id)
        if recovery is not None:
            value["effective_target"] = recovery["replacement_target"]
            value["placement_recovery"] = recovery
            value["placement_version"] = int(recovery["placement_version"])
            value["recovery_decision_digest"] = recovery["decision_digest"]
        return value

    def placement_recovery(self, task_id):
        """Return the latest append-only placement recovery decision.

        Recovery authority is recorded in the task event stream rather than
        smuggled into the immutable task request or represented by a mutable
        binding alone.  The command receipt provides exact replay semantics;
        this event is the durable, versioned decision consumed by retry,
        claim, and delegated child admission.
        """
        row = self.conn.execute(
            "SELECT payload_json FROM events WHERE task_id=? "
            "AND kind='task.placement_recovered' ORDER BY id DESC LIMIT 1",
            (str(task_id),),
        ).fetchone()
        if row is None:
            return None
        value = json.loads(row["payload_json"])
        return value if isinstance(value, dict) else None

    def effective_execution_target(self, task_id):
        recovery = self.placement_recovery(task_id)
        if recovery is not None:
            return recovery["replacement_target"]
        task = self.conn.execute(
            "SELECT execution_request_json, spec_digest FROM tasks WHERE id=?", (str(task_id),)
        ).fetchone()
        request = self._execution_request_from_row(task) if task else None
        return request["target"] if request is not None else None

    def bind_execution_attempt(
        self, task_id, *, attempt_id, lease_id, fence, executor_id,
        runtime_epoch, placement,
    ):
        binding = self.conn.execute(
            "SELECT * FROM execution_bindings WHERE task_id=?", (str(task_id),)
        ).fetchone()
        if not binding:
            return None
        current = self.execution_binding(task_id)
        selected = current["resolved_target"]
        if not execution_placement_matches(selected, placement):
            raise ConflictError("verified actual placement does not match execution selector")
        envelope = {
            "selected": selected,
            "actual": placement["actual"],
            "verification": placement["verification"],
            "executor_incarnation": placement["executor_incarnation"],
        }
        updated = self.conn.execute(
            "UPDATE execution_bindings SET attempt_id=?, lease_id=?, fence=?, executor_id=?, runtime_epoch=?, resolved_target_json=?, status='claimed', updated_at=? WHERE task_id=? AND status='prepared'",
            (
                str(attempt_id), str(lease_id), int(fence), str(executor_id),
                int(runtime_epoch), canonical_json(envelope), now(), str(task_id),
            ),
        )
        if updated.rowcount != 1:
            raise ConflictError("execution binding is no longer claimable")
        return self.execution_binding(task_id)

    def reset_execution_attempt(self, task_id, *, runtime_epoch=None, status="prepared"):
        if runtime_epoch is None:
            runtime_epoch = self._current_runtime_epoch()
        selected = self.effective_execution_target(task_id)
        self.conn.execute(
            "UPDATE execution_bindings SET attempt_id=NULL, lease_id=NULL, fence=0, executor_id=NULL, session_id=(SELECT boot_id FROM runtime_lifecycle WHERE id=1), runtime_epoch=?, resolved_target_json=COALESCE(?, resolved_target_json), status=?, updated_at=? WHERE task_id=? AND status IN ('claimed', 'released', 'stale')",
            (
                int(runtime_epoch),
                canonical_json({"selected": selected}) if selected is not None else None,
                status, now(), str(task_id),
            ),
        )

    def release_execution_attempt(self, task_id, *, status="released"):
        """Close the current projection without deleting its placement facts."""
        if status not in {"released", "stale"}:
            raise ValidationError("execution binding terminal status is invalid")
        self.conn.execute(
            "UPDATE execution_bindings SET status=?, updated_at=? WHERE task_id=? AND status='claimed'",
            (status, now(), str(task_id)),
        )

    def _reconcile_runtime_attempt(self, task_id, attempt_id):
        """Terminally reconcile a Runtime-owned attempt being superseded.

        The attempt row and its original lease/fence identity are retained so
        late settlement remains fenced.  The caller owns the surrounding
        recovery/terminal transaction and records the durable disposition
        event after this update.
        """
        if not attempt_id:
            return None
        self.contain_delegated_children(task_id, attempt_id=attempt_id, reason="parent_attempt_reconciled")
        updated = self.conn.execute(
            "UPDATE attempts SET settled=1 WHERE id=? AND task_id=? AND settled=0",
            (str(attempt_id), str(task_id)),
        )
        if updated.rowcount == 1:
            return str(attempt_id)
        row = self.conn.execute(
            "SELECT id FROM attempts WHERE id=? AND task_id=?", (str(attempt_id), str(task_id))
        ).fetchone()
        return str(row["id"]) if row else None

    def _execution_request_from_row(self, row, *, stored_spec=None):
        """Return the canonical request, with one bounded legacy read path."""
        if row is None:
            return None
        encoded = row["execution_request_json"] if "execution_request_json" in row.keys() else None
        spec = stored_spec if stored_spec is not None else self._spec(row)
        if encoded:
            request = json.loads(encoded)
            return _normalize_execution_request(
                request, spec.get("input_object_ids", [])
            )
        legacy = legacy_execution_request_from_spec(spec)
        if legacy is None:
            return None
        return _normalize_execution_request(legacy, spec.get("input_object_ids", []))

    def _task_result(self, run, task, *, stored_spec=None, binding=None, binding_loaded=False):
        result = dict(task)
        retired = result["spec_digest"] is None
        digest = result.pop("spec_digest")
        if stored_spec is None:
            stored_spec = self._load_spec(digest)
        if retired:
            result["spec_retired"] = True
        result.pop("execution_request_json", None)
        execution_request = self._execution_request_from_row(task, stored_spec=stored_spec)
        if execution_request is not None:
            result["execution_request"] = execution_request
        result["spec"], generation_intent = public_task_spec(stored_spec)
        if generation_intent is not None:
            # The producer intent is part of the immutable admission payload;
            # expose the same opaque value on canonical task readback.
            result["generation_intent"] = generation_intent
        if "required_facts" in result["spec"]:
            result["required_facts"] = dict(result["spec"]["required_facts"])
        if result.get("expected_effect_json"):
            result["expected_effect"] = json.loads(result.pop("expected_effect_json"))
        else:
            result.pop("expected_effect_json", None)
        if result.get("result_json") is not None:
            result["result"] = json.loads(result["result_json"])
        if result.get("waiting_reason"):
            result["blocked_reason"] = result["waiting_reason"]
        value = {"run": dict(run), "task": result}
        if not binding_loaded:
            binding = self.execution_binding(result["id"])
        if binding is not None:
            value["execution_binding"] = binding
        return self._public_task_result(value)

    def _public_task_result(self, value):
        """Remove internal/legacy intent keys from a stored task result."""
        result = dict(value)
        task = result.get("task")
        if isinstance(task, dict):
            task = dict(task)
            task["spec"], generation_intent = public_task_spec(task.get("spec") or {})
            if generation_intent is None and task.get("generation_intent") is not None:
                generation_intent = task["generation_intent"]
            if generation_intent is None:
                task.pop("generation_intent", None)
            else:
                task["generation_intent"] = generation_intent
            result["task"] = task
        return result

    def get_task(self, task_id):
        # The reaper shares this connection. Hold its reentrant mutex through
        # the full read so other threads cannot see a partial settlement.
        with self._mutex:
            row = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if not row:
                raise NotFoundError("task not found")
            run = self.conn.execute("SELECT * FROM runs WHERE id=?", (row["run_id"],)).fetchone()
            return self._task_result(run, row)

    def _task_page(self, task_ids):
        """Load one task page with shared specs and latest task events in bulk."""
        if not task_ids:
            return {}, {}
        placeholders = ",".join("?" for _ in task_ids)
        tasks = {row["id"]: row for row in self.conn.execute(
            f"SELECT * FROM tasks WHERE id IN ({placeholders})", task_ids,
        )}
        run_ids = tuple({row["run_id"] for row in tasks.values()})
        run_placeholders = ",".join("?" for _ in run_ids)
        runs = {row["id"]: row for row in self.conn.execute(
            f"SELECT * FROM runs WHERE id IN ({run_placeholders})", run_ids,
        )}
        digests = tuple({row["spec_digest"] for row in tasks.values() if row["spec_digest"] is not None})
        specs = {None: {}}
        if digests:
            digest_placeholders = ",".join("?" for _ in digests)
            for row in self.conn.execute(
                f"SELECT digest, body_json FROM task_specs WHERE digest IN ({digest_placeholders})", digests,
            ):
                if hashlib.sha256(row["body_json"].encode("utf-8")).hexdigest() != row["digest"]:
                    raise ValidationError("task spec reference is missing or corrupt")
                specs[row["digest"]] = json.loads(row["body_json"])
            if len(specs) != len(digests) + 1:
                raise ValidationError("task spec reference is missing or corrupt")
        bindings = {row["task_id"]: row for row in self.conn.execute(
            f"SELECT * FROM execution_bindings WHERE task_id IN ({placeholders})", task_ids,
        )}
        latest = {}
        for row in self.conn.execute(
            "SELECT e.task_id, e.kind, e.payload_json FROM events e JOIN ("
            "SELECT task_id, kind, MAX(id) AS id FROM events "
            f"WHERE task_id IN ({placeholders}) AND kind IN ('task.progress', 'task.placement_recovered') "
            "GROUP BY task_id, kind) selected ON e.id=selected.id", task_ids,
        ):
            latest[(row["task_id"], row["kind"])] = row["payload_json"]
        values = {}
        progress = {}
        for task_id in task_ids:
            task = tasks[task_id]
            spec = specs[task["spec_digest"]]
            encoded_recovery = latest.get((task_id, "task.placement_recovered"))
            recovery = json.loads(encoded_recovery) if encoded_recovery is not None else None
            if not isinstance(recovery, dict):
                recovery = None
            binding = self._execution_binding_from_row(
                bindings.get(task_id), task_id=task_id, task=task,
                stored_spec=spec, recovery=recovery, recovery_loaded=True,
            )
            values[task_id] = self._task_result(
                runs[task["run_id"]], task, stored_spec=spec,
                binding=binding, binding_loaded=True,
            )
            encoded_progress = latest.get((task_id, "task.progress"))
            if encoded_progress is not None:
                payload = json.loads(encoded_progress)
                if isinstance(payload, dict):
                    progress[task_id] = payload
        return values, progress

    def list_events(self, run_id):
        rows = self.conn.execute("SELECT * FROM events WHERE run_id=? ORDER BY id", (run_id,)).fetchall()
        return [dict(row) | {"payload": json.loads(row["payload_json"])} for row in rows]

    def _append_event(self, run_id, task_id, kind, payload, *, created_at=None):
        previous = self.conn.execute("SELECT event_hash FROM events WHERE run_id=? ORDER BY id DESC LIMIT 1", (run_id,)).fetchone()
        previous_hash = previous[0] if previous else ""
        timestamp = created_at or now()
        event_hash = hashlib.sha256(canonical_json({"run_id":run_id,"task_id":task_id,"kind":kind,"payload":payload,"previous_hash":previous_hash,"created_at":timestamp}).encode()).hexdigest()
        self.conn.execute("INSERT INTO events(run_id, task_id, kind, payload_json, previous_hash, event_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", (run_id, task_id, kind, canonical_json(payload), previous_hash, event_hash, timestamp))
        # Event IDs are the committed event-table identities, never a ledger
        # identity or a process-local surrogate.
        event = self.conn.execute(
            "SELECT id FROM events WHERE run_id=? AND event_hash=? AND created_at=? LIMIT 1",
            (run_id, event_hash, timestamp),
        ).fetchone()
        return str(event[0])

    def _append_timeline_event(self, timeline_id, kind, payload):
        """Append a timeline event in the caller's transaction."""
        previous = self.conn.execute(
            "SELECT event_hash FROM timeline_events WHERE timeline_id=? ORDER BY id DESC LIMIT 1",
            (timeline_id,),
        ).fetchone()
        timestamp = now()
        previous_hash = previous[0] if previous else ""
        event_hash = hashlib.sha256(canonical_json({
            "timeline_id": timeline_id, "kind": kind, "payload": payload,
            "previous_hash": previous_hash, "created_at": timestamp,
        }).encode()).hexdigest()
        self.conn.execute(
            "INSERT INTO timeline_events(timeline_id, kind, payload_json, previous_hash, event_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (timeline_id, kind, canonical_json(payload), previous_hash, event_hash, timestamp),
        )
        return str(self.conn.execute("SELECT last_insert_rowid()").fetchone()[0])

    def _allocate_project_seq(self, project_id):
        """Allocate the next canonical project transaction sequence."""
        self.conn.execute(
            "INSERT INTO project_sequences(project_id, next_seq) VALUES (?, 2) "
            "ON CONFLICT(project_id) DO UPDATE SET next_seq=next_seq+1",
            (str(project_id),),
        )
        return int(self.conn.execute(
            "SELECT next_seq - 1 FROM project_sequences WHERE project_id=?",
            (str(project_id),),
        ).fetchone()[0])

    def _record_command_receipt(
        self, command_kind, aggregate_id, idempotency_key, request_hash, result,
        *, project_id, event_ids=(), primary_stream_id=None,
        resulting_stream_seq=None, created_at=None,
    ):
        """Persist complete receipt facts in the active mutation transaction."""
        # One bounded sweep per quarter hour keeps replay bodies inside
        # their retry horizon. SQLite reuses freed overflow pages on later
        # writes; offline compaction returns those pages to the filesystem.
        clock = time.monotonic()
        scope = project_id if command_kind == "timeline.commit" and project_id != "unscoped" else None
        clocks = self._idempotency_prune_clocks
        pending = getattr(self, "_idempotency_prune_pending", None)
        # A global sweep covers every owner; one owner's sweep covers only it.
        last_prune = min(self._last_idempotency_prune, max(clocks.get(scope, 0), clocks[None]))
        if pending:
            last_prune = max(last_prune, pending.get(scope, 0), pending.get(None, 0))
        prune_complete = False
        if clock - last_prune >= 15 * 60:
            cutoff = (datetime.now(timezone.utc) - timedelta(seconds=IDEMPOTENCY_RESULT_WINDOW_SECONDS)).isoformat(timespec="milliseconds")
            ownership_sql, ownership_params = (
                _scoped_expirable_result_sql(project_id)
                if command_kind == "timeline.commit" and project_id != "unscoped"
                else ("", ())
            )
            rows = self.conn.execute(
                "SELECT c.rowid, c.command_kind, c.result_json FROM command_idempotency c "
                "WHERE c.created_at < ? AND substr(c.result_json, 1, ?) <> ? "
                "AND " + EXPIRABLE_RESULT_SQL + ownership_sql +
                "LIMIT 100", (cutoff, len(IDEMPOTENCY_RESULT_MARKER_PREFIX), IDEMPOTENCY_RESULT_MARKER_PREFIX,
                                *ownership_params),
            ).fetchall()
            for old in rows:
                self.conn.execute(
                    "UPDATE command_idempotency SET result_json=? WHERE rowid=?",
                    ((expired_publication_result(old["result_json"])
                      if old["command_kind"] == "parent_composition.publish"
                      else expired_command_result(old["result_json"])), old["rowid"]),
                )
            prune_complete = len(rows) < 100
        project_seq = self._allocate_project_seq(project_id)
        txn_id = "txn-" + new_id()
        timestamp = created_at or now()
        self.conn.execute(
            "INSERT INTO command_idempotency("
            "command_kind, aggregate_id, idempotency_key, request_hash, result_json, created_at, "
            "txn_id, primary_stream_id, resulting_stream_seq, first_project_seq, last_project_seq, event_ids_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                command_kind, aggregate_id, idempotency_key, request_hash,
                compact_result(command_kind, result), timestamp, txn_id, primary_stream_id,
                resulting_stream_seq, project_seq, project_seq,
                canonical_json([str(event_id) for event_id in event_ids]),
            ),
        )
        if prune_complete:
            # A savepoint release is not a commit. Publish maintenance clocks
            # only with the outer transaction, just like the compacted bodies.
            if pending is not None:
                pending[scope] = clock
            elif self.conn is not None and not self.conn.in_transaction:
                clocks[scope] = clock
                self._last_idempotency_prune = clock
        return txn_id

    @staticmethod
    def _waiting_for_resource(resource_key):
        safe = "".join(ch if ch.isalnum() else "_" for ch in str(resource_key)).strip("_").lower()
        return f"waiting_for_{safe or 'resource'}"

    def _set_waiting_reason(self, task_id, reason):
        self.conn.execute("UPDATE tasks SET waiting_reason=?, updated_at=? WHERE id=? AND status='queued'", (reason, now(), task_id))

    def _release_reservations(self, task_id, lease_token=None, *, released_at=None):
        timestamp = released_at or now()
        if lease_token is None:
            self.conn.execute("UPDATE reservations SET released_at=? WHERE task_id=? AND released_at IS NULL", (timestamp, task_id))
        else:
            self.conn.execute("UPDATE reservations SET released_at=? WHERE task_id=? AND lease_token=? AND released_at IS NULL", (timestamp, task_id, lease_token))

    def delegated_children(self, parent_task_id, parent_attempt_id=None):
        query = ("SELECT t.*, r.idempotency_key FROM tasks t JOIN runs r ON r.id=t.run_id "
                 "JOIN task_specs s ON s.digest=t.spec_digest "
                 "WHERE json_extract(s.body_json, '$.delegated_parent.parent_task_id')=?")
        params = [str(parent_task_id)]
        if parent_attempt_id is not None:
            query += " AND json_extract(s.body_json, '$.delegated_parent.parent_attempt_id')=?"
            params.append(str(parent_attempt_id))
        return self.conn.execute(query + " ORDER BY t.created_at, t.id", params).fetchall()

    def delegated_child_accounting(self, parent_task_id, parent_attempt_id, *, idempotency_key=None):
        row = self.conn.execute(
            "SELECT COUNT(*) AS lifetime, "
            "COALESCE(SUM(CASE WHEN t.status NOT IN ('completed', 'failed', 'cancelled') "
            "OR t.waiting_reason='provider_state_unknown' THEN 1 ELSE 0 END), 0) AS active, "
            "COALESCE(MAX(CASE WHEN r.idempotency_key=? THEN 1 ELSE 0 END), 0) AS replay "
            "FROM tasks t JOIN runs r ON r.id=t.run_id JOIN task_specs s ON s.digest=t.spec_digest "
            "WHERE json_extract(s.body_json, '$.delegated_parent.parent_task_id')=? "
            "AND json_extract(s.body_json, '$.delegated_parent.parent_attempt_id')=?",
            (idempotency_key, str(parent_task_id), str(parent_attempt_id)),
        ).fetchone()
        return {"lifetime": int(row["lifetime"]), "active": int(row["active"]), "replay": bool(row["replay"])}

    def assert_delegated_retry_capacity(self, task_id):
        """A same-task retry reuses lifetime identity but must regain active capacity."""
        task = self.conn.execute("SELECT spec_digest FROM tasks WHERE id=?", (str(task_id),)).fetchone()
        lineage = self._spec(task).get("delegated_parent") if task else None
        if lineage is None:
            return
        parent = self.conn.execute("SELECT * FROM tasks WHERE id=?", (lineage["parent_task_id"],)).fetchone()
        spec = self._spec(parent) if parent else {}
        if (not parent or parent["status"] != "running" or parent["attempt_id"] != lineage["parent_attempt_id"]
                or parent["lease_token"] != lineage["parent_lease_id"] or int(parent["lease_fence"] or 0) != lineage["parent_fence"]
                or int(parent["runtime_epoch"] or 0) != self._current_runtime_epoch()
                or spec.get("delegation_closed_attempt_id") == lineage["parent_attempt_id"]):
            raise LeaseError("delegated child parent authority has ended")
        try:
            if not parent["lease_expires_at"] or datetime.fromisoformat(parent["lease_expires_at"]) <= datetime.now(timezone.utc):
                raise LeaseError("delegated child parent lease has expired")
        except (TypeError, ValueError) as exc:
            raise LeaseError("delegated child parent lease is invalid") from exc
        limit = spec["child_delegation"].get("limits", {}).get("max_active_children", 64)
        accounting = self.delegated_child_accounting(parent["id"], parent["attempt_id"])
        if accounting["active"] >= limit:
            raise ValidationError("parent active child count limit exceeded")

    def contain_delegated_children(self, parent_task_id, *, attempt_id=None, reason):
        """Fence descendants with the existing cancellation/unknown-provider semantics."""
        parent = self.conn.execute("SELECT attempt_id, spec_digest FROM tasks WHERE id=?", (str(parent_task_id),)).fetchone()
        if parent:
            spec = self._spec(parent)
            if "child_delegation" in spec and (attempt_id is None or parent["attempt_id"] == attempt_id):
                spec["delegation_closed_attempt_id"] = attempt_id or parent["attempt_id"]
                self.conn.execute("UPDATE tasks SET spec_digest=? WHERE id=?", (self._store_spec(spec), str(parent_task_id)))
        for child in self.delegated_children(parent_task_id, attempt_id):
            if child["status"] not in {"completed", "failed", "cancelled", "cancel_requested"}:
                value = self.cancel_task(child["id"])
                self._append_event(child["run_id"], child["id"], "task.parent_contained", {
                    "parent_task_id": str(parent_task_id), "parent_attempt_id": attempt_id,
                    "reason": reason, "status": value["task"]["status"],
                    "remote_stop_confirmed": False, "billing_stop_confirmed": False,
                })

    def _contain_orphaned_delegations(self):
        rows = self.conn.execute("SELECT t.id, t.spec_digest FROM tasks t JOIN task_specs s ON s.digest=t.spec_digest WHERE t.status NOT IN ('completed', 'failed', 'cancelled') AND json_extract(s.body_json, '$.delegated_parent') IS NOT NULL").fetchall()
        for child in rows:
            lineage = self._spec(child)["delegated_parent"]
            parent = self.conn.execute("SELECT * FROM tasks WHERE id=?", (lineage["parent_task_id"],)).fetchone()
            parent_spec = self._spec(parent) if parent else {}
            parent_attempt = self.conn.execute("SELECT * FROM attempts WHERE id=?", (lineage["parent_attempt_id"],)).fetchone()
            parent_project = self.conn.execute("SELECT project_id FROM runs WHERE id=?", (parent["run_id"],)).fetchone()[0] if parent else None
            live = bool(parent and parent["status"] == "running"
                        and parent["attempt_id"] == lineage["parent_attempt_id"]
                        and parent["lease_token"] == lineage["parent_lease_id"]
                        and int(parent["lease_fence"] or 0) == lineage["parent_fence"]
                        and int(parent["runtime_epoch"] or 0) == self._current_runtime_epoch() == lineage["runtime_epoch"]
                        and parent_spec.get("delegation_closed_attempt_id") != lineage["parent_attempt_id"]
                        and parent_project == lineage["project_id"]
                        and parent["executor_id"] == lineage["executor_id"]
                        and parent_attempt and not parent_attempt["settled"]
                        and parent_attempt["lease_id"] == lineage["parent_lease_id"]
                        and int(parent_attempt["fence"]) == lineage["parent_fence"]
                        and int(parent_attempt["runtime_epoch"]) == lineage["runtime_epoch"]
                        and parent_attempt["executor_id"] == lineage["executor_id"]
                        and ("policy_digest" not in lineage or hashlib.sha256(canonical_json(parent_spec.get("child_delegation")).encode()).hexdigest() == lineage["policy_digest"]))
            try:
                live = live and bool(parent["lease_expires_at"]) and datetime.fromisoformat(parent["lease_expires_at"]) > datetime.now(timezone.utc)
            except (TypeError, ValueError):
                live = False
            if not live:
                self.contain_delegated_children(lineage["parent_task_id"], attempt_id=lineage["parent_attempt_id"], reason="parent_authority_ended")

    def assert_delegated_children_completed(self, task_id, attempt_id):
        for child in self.delegated_children(task_id, attempt_id):
            if child["status"] != "completed":
                raise ConflictError("parent success requires every accepted child to complete", details={"child_task_id": child["id"], "status": child["status"]})
            settled_attempt = self.conn.execute("SELECT settled FROM attempts WHERE id=? AND task_id=?", (child["attempt_id"], child["id"])).fetchone()
            if settled_attempt is None or not settled_attempt["settled"]:
                raise ConflictError("accepted child attempt is not settled")
            outputs = json.loads(child["result_json"] or "{}").get("outputs", [])
            associations = [a for a in self.list_managed_outputs(child["id"]) if a["role"] != "recoverable_snapshot"]
            for output in outputs:
                if output.get("kind", "object") != "object":
                    continue
                matches = [a for a in associations if a["object_id"] == output["digest"] and a["output_port"] == output.get("output_port", output.get("name", "output")) and a["attempt_id"] == child["attempt_id"]]
                if not matches or any(a["durability"] != "durable" or a["lifecycle"]["state"] not in {"available", "promoted"} or a["size"] != output["size"] or a["media_type"] != output["media_type"] for a in matches):
                    raise ConflictError("accepted child output is not a verified durable managed output")

    def _task_absolute_deadline(self, task):
        # Task.created_at is the existing retry queue-age anchor and resets on
        # explicit retry. Run.created_at retains the original admission time.
        admission = self.conn.execute("SELECT created_at FROM runs WHERE id=?", (task["run_id"],)).fetchone()
        admitted = datetime.fromisoformat(admission["created_at"])
        if admitted.tzinfo is None:
            raise ValueError("task admission timestamp has no timezone")
        return admitted + timedelta(seconds=TASK_DEADLINE_SECONDS)

    def _attempt_runtime_deadline(self, task, *, claimed_at=None):
        request = self._execution_request_from_row(task)
        limits = request.get("limits", {}) if request is not None else {}
        if not isinstance(limits, dict):
            raise ValueError("attempt limits must be an object")
        seconds = limits.get("max_runtime_seconds")
        if seconds is None:
            return None
        if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds <= 0:
            raise ValueError("attempt runtime must be a positive integer")
        if claimed_at is None:
            # Attempts have no creation timestamp. The immutable claim event
            # already records the exact task/fence and survives lease renewal.
            claim = self.conn.execute(
                "SELECT created_at FROM events WHERE task_id=? AND kind='task.claimed' "
                "AND json_extract(payload_json, '$.fence')=? ORDER BY id DESC LIMIT 1",
                (task["id"], int(task["lease_fence"] or 0)),
            ).fetchone()
            if claim is None:
                raise ValueError("current attempt claim origin is missing")
            claimed_at = claim["created_at"]
        started = datetime.fromisoformat(claimed_at)
        if started.tzinfo is None or started > datetime.now(timezone.utc):
            raise ValueError("current attempt claim origin is invalid")
        return started + timedelta(seconds=seconds)

    def _task_lease_deadline(self, task, seconds, *, claimed_at=None):
        deadline = min(datetime.now(timezone.utc) + timedelta(seconds=seconds), self._task_absolute_deadline(task))
        attempt_deadline = self._attempt_runtime_deadline(task, claimed_at=claimed_at)
        return min(deadline, attempt_deadline) if attempt_deadline is not None else deadline

    def _task_lifetime_failure(self, task, current):
        try:
            deadline = self._task_absolute_deadline(task)
            admitted = deadline - timedelta(seconds=TASK_DEADLINE_SECONDS)
            if admitted > current:
                raise ValueError("task admission timestamp is in the future")
        except (TypeError, ValueError, OverflowError):
            return {"code": "invalid_task_deadline"}
        if deadline <= current:
            return {"code": "task_deadline_exceeded"}
        if task["status"] in {"running", "cancel_requested"}:
            try:
                attempt_deadline = self._attempt_runtime_deadline(task)
            except (TypeError, ValueError, OverflowError):
                return {"code": "invalid_task_deadline"}
            if attempt_deadline is not None and attempt_deadline <= current:
                return {"code": "timeout"}
        if task["status"] == "queued" and int(task["attempt"] or 0) >= MAX_TASK_ATTEMPTS:
            return {"code": "attempt_limit_exceeded"}
        return None

    def _overdue_lease_rows(self):
        current = datetime.now(timezone.utc)
        overdue = []
        for row in self.conn.execute(
            "SELECT * FROM tasks "
            "INDEXED BY idx_tasks_executor_status "
            "WHERE status IN ('queued', 'running', 'cancel_requested')"
        ).fetchall():
            if self._task_lifetime_failure(row, current):
                overdue.append(row)
                continue
            if row["status"] == "queued" or not row["lease_expires_at"]:
                continue
            try:
                expired = datetime.fromisoformat(row["lease_expires_at"]) <= current
            except (TypeError, ValueError):
                expired = True
            if expired:
                overdue.append(row)
        return overdue

    def _due_temporary_output_rows(self):
        """Temporary outputs whose retention deadline has passed and are unprotected."""
        current = datetime.now(timezone.utc)
        rows = self.conn.execute(
            "SELECT association_id, version, expires_at, pinned_at, lease_id, lease_expires_at "
            "FROM managed_output_lifecycle WHERE state='temporary' AND expires_at IS NOT NULL"
        ).fetchall()
        due = []
        for row in rows:
            if row["pinned_at"]:
                continue
            if row["lease_id"] and row["lease_expires_at"]:
                try:
                    if datetime.fromisoformat(str(row["lease_expires_at"]).replace("Z", "+00:00")) > current:
                        continue
                except (TypeError, ValueError):
                    pass
            try:
                expires = datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00"))
            except (TypeError, ValueError):
                continue
            if expires <= current:
                due.append(row)
        return due

    def _sweep_expired_temporary_outputs(self):
        """Expire due temporary outputs, mirroring the manual expire operation.

        Pinned or actively leased outputs stay temporary; the CAS object is
        retained and reclaim remains a separate lifecycle transition.
        """
        timestamp = now()
        for row in self._due_temporary_output_rows():
            self.conn.execute(
                "UPDATE managed_output_lifecycle SET state='expired', version=version+1, updated_at=? "
                "WHERE association_id=? AND version=? AND state='temporary'",
                (timestamp, row["association_id"], int(row["version"])),
            )

    def reap_overdue_leases(self):
        """Apply the claim path's lifetime checks outside a claim.

        Reads and the server's poll hook share the claim path's reaper.
        Ordinary expiry revokes worker authority, but is not stop evidence.
        The same reaper sweeps temporary outputs past their retention.
        """
        with self._mutex:
            verification = self.history_verification_status()
            if verification is not None and verification["state"] != "complete":
                # Task reads must remain reads while the integrity gate is held.
                return
            if self.conn.in_transaction:
                return
            if not self._overdue_lease_rows() and not self._due_temporary_output_rows():
                return
            with self._transaction():
                self._sweep_expired_temporary_outputs()
                self._reap_expired_leases()

    def _reap_expired_leases(self):
        """Contain expired authority and enforce absolute task bounds.

        Called inside the caller's transaction. Ordinary expired executors
        retain their task, attempt and reservation blockers until an explicit
        settlement/reconciliation path closes them. Hard bounds still apply
        before any worker has claimed and take precedence over lease expiry.
        """
        self._contain_orphaned_delegations()
        for row in self._overdue_lease_rows():
            latest = self.conn.execute("SELECT * FROM tasks WHERE id=?", (row["id"],)).fetchone()
            if latest["status"] not in {"queued", "running", "cancel_requested"}:
                continue
            failure = self._task_lifetime_failure(latest, datetime.now(timezone.utc))
            if failure is None and int(latest["attempt"] or 0) >= MAX_TASK_ATTEMPTS:
                failure = {"code": "attempt_limit_exceeded"}
            if failure is not None:
                binding = self.execution_binding(row["id"])
                if binding is not None:
                    failure["execution_binding"] = binding
                    failure["remote_stop_confirmed"] = False
                self._fail_task_in_transaction(latest, failure, attempt_id=latest["attempt_id"])
                continue
            self.contain_delegated_children(row["id"], attempt_id=row["attempt_id"], reason="parent_lease_expired")
            timestamp = now()
            binding = self.execution_binding(row["id"])
            unresolved_external = bool(
                binding
                and binding.get("status") in {"claimed", "stale"}
                and binding.get("actual_target")
                and (binding.get("verification") or {}).get("verified") is True
            )
            if unresolved_external:
                self.conn.execute(
                    "UPDATE tasks SET waiting_reason='provider_state_unknown', updated_at=? WHERE id=?",
                    (timestamp, row["id"]),
                )
                self._append_event(
                    row["run_id"], row["id"], "task.provider_state_unknown",
                    {
                        "reason": "attempt_lease_expired",
                        "attempt_id": row["attempt_id"],
                        "execution_binding": binding,
                    },
                )
                continue
            # Expiry fences renewal/publication, but cannot prove the executor
            # stopped. Preserve its exact custody and lifecycle blockers;
            # fail/cancel and explicit maintenance own reconciliation.

    def register_capability(self, capability_id, definition_digest, *, required_resource_keys=None, status="ready", unavailable_reason=None, estimated_scratch_bytes=0, estimated_output_bytes=0):
        if not capability_id or not definition_digest:
            raise ValidationError("capability_id and definition_digest are required")
        if status not in {"ready", "unavailable", "unsupported", "retired"}:
            raise ValidationError("invalid capability readiness status")
        keys = list(dict.fromkeys(required_resource_keys or []))
        if any(not isinstance(key, str) or not key for key in keys):
            raise ValidationError("resource keys must be non-empty strings")
        if int(estimated_scratch_bytes) < 0 or int(estimated_output_bytes) < 0:
            raise ValidationError("estimated resource bytes must be non-negative")
        with self._mutex:
            timestamp = now()
            self.conn.execute("INSERT INTO capabilities(id, definition_digest, status, required_resource_keys_json, estimated_scratch_bytes, estimated_output_bytes, unavailable_reason, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET definition_digest=excluded.definition_digest, status=excluded.status, required_resource_keys_json=excluded.required_resource_keys_json, estimated_scratch_bytes=excluded.estimated_scratch_bytes, estimated_output_bytes=excluded.estimated_output_bytes, unavailable_reason=excluded.unavailable_reason, updated_at=excluded.updated_at", (capability_id, definition_digest, status, canonical_json(keys), int(estimated_scratch_bytes), int(estimated_output_bytes), unavailable_reason, timestamp, timestamp))
            row = self.conn.execute("SELECT * FROM capabilities WHERE id=?", (capability_id,)).fetchone()
            return self._capability_result(row)

    def _capability_result(self, row):
        result = dict(row)
        result["required_resource_keys"] = json.loads(result.pop("required_resource_keys_json"))
        return result

    def list_capabilities(self):
        with self._mutex:
            return [self._capability_result(row) for row in self.conn.execute("SELECT * FROM capabilities ORDER BY id")]

    def _current_runtime_epoch(self):
        row = self.conn.execute("SELECT runtime_epoch FROM runtime_lifecycle WHERE id=1").fetchone()
        return int(row[0]) if row else 1

    def _validate_runtime_epoch(self, supplied, *, identity, identity_id=None, required=False):
        current = self._current_runtime_epoch()
        if required and supplied is None:
            raise LeaseError(f"{identity} runtime epoch is required", details={"expected": current})
        # Bootstrap callers may omit the epoch when establishing a brand-new
        # identity.  An identity which survived a reboot is different: an
        # omitted epoch is ambiguous and is rejected rather than allowing a
        # stale client to mutate the new session.
        if supplied is None and identity_id:
            row = self.conn.execute("SELECT runtime_epoch FROM executors WHERE id=?", (identity_id,)).fetchone()
            if row and int(row[0]) != current:
                raise LeaseError(f"{identity} runtime epoch is required after restart", details={"expected": current})
        # For a supplied epoch, always apply the identity fence.
        if supplied is not None:
            try:
                supplied = int(supplied)
            except (TypeError, ValueError) as exc:
                raise LeaseError(f"{identity} runtime epoch is invalid") from exc
            if supplied != current:
                raise LeaseError(f"{identity} belongs to a stale runtime epoch", details={"expected": current, "actual": supplied})
        return current

    def set_executor_readiness(self, executor_id, *, ready, reason=None, runtime_epoch=None):
        if not executor_id:
            raise ValidationError("executor_id is required")
        if not isinstance(ready, bool):
            raise ValidationError("ready must be a boolean")
        with self._mutex:
            epoch = self._validate_runtime_epoch(runtime_epoch, identity="executor", identity_id=executor_id, required=True)
            if not self.conn.execute("SELECT 1 FROM executors WHERE id=?", (executor_id,)).fetchone():
                raise NotFoundError("executor not found")
            timestamp = now()
            self.conn.execute("UPDATE executors SET readiness=?, readiness_reason=?, last_seen_at=?, runtime_epoch=? WHERE id=?", ("ready" if ready else "not_ready", None if ready else (reason or "executor_not_ready"), timestamp, epoch, executor_id))
            self._record_executor_seen(executor_id, timestamp, epoch)
            row = self.conn.execute("SELECT * FROM executors WHERE id=?", (executor_id,)).fetchone()
            return self._executor_result(row)

    def heartbeat_executor(self, executor_id, *, ready=None, reason=None, runtime_epoch=None):
        if not executor_id:
            raise ValidationError("executor_id is required")
        with self._mutex:
            epoch = self._validate_runtime_epoch(runtime_epoch, identity="executor", identity_id=executor_id, required=True)
            row = self.conn.execute("SELECT * FROM executors WHERE id=?", (executor_id,)).fetchone()
            if not row:
                raise NotFoundError("executor not found")
            if ready is not None:
                if not isinstance(ready, bool):
                    raise ValidationError("ready must be a boolean")
                self.conn.execute("UPDATE executors SET readiness=?, readiness_reason=? WHERE id=?", ("ready" if ready else "not_ready", None if ready else (reason or "executor_not_ready"), executor_id))
            timestamp = now()
            self.conn.execute("UPDATE executors SET last_seen_at=?, runtime_epoch=? WHERE id=?", (timestamp, epoch, executor_id))
            self._record_executor_seen(executor_id, timestamp, epoch)
            return self._executor_result(self.conn.execute("SELECT * FROM executors WHERE id=?", (executor_id,)).fetchone())

    def _executor_result(self, row):
        result = dict(row)
        result["last_seen_at"] = self._executor_last_seen(row)
        stored_capabilities = json.loads(result.pop("capabilities_json"))
        verified_facts = None
        capabilities = []
        for value in stored_capabilities:
            if isinstance(value, dict) and "verified_facts" in value:
                candidate = value["verified_facts"]
                if verified_facts is None:
                    verified_facts = candidate
                elif verified_facts != candidate:
                    raise ValidationError("executor capability facts are inconsistent")
                value = {key: fact for key, fact in value.items() if key != "verified_facts"}
            capability_id = value if isinstance(value, str) else value.get("capability_id", value.get("id"))
            if not isinstance(capability_id, str) or not capability_id:
                raise ValidationError("executor capability must identify a capability")
            capability = self.conn.execute(
                "SELECT id, definition_digest, status, required_resource_keys_json, "
                "estimated_scratch_bytes, estimated_output_bytes, unavailable_reason "
                "FROM capabilities WHERE id=?",
                (capability_id,),
            ).fetchone()
            if not capability:
                raise ValidationError("executor capability is not registered")
            capabilities.append({
                "capability_id": capability["id"],
                "definition_digest": capability["definition_digest"],
                "status": capability["status"],
                "required_resource_keys": json.loads(capability["required_resource_keys_json"]),
                "estimated_scratch_bytes": capability["estimated_scratch_bytes"],
                "estimated_output_bytes": capability["estimated_output_bytes"],
                "unavailable_reason": capability["unavailable_reason"],
            })
        result["capabilities"] = capabilities
        result["resource_keys"] = json.loads(result.pop("resource_keys_json"))
        result.setdefault("readiness", "ready")
        if verified_facts is not None:
            result["verified_facts"] = verified_facts
        return result

    def _executor_capability_ids(self, row):
        values = json.loads(row["capabilities_json"])
        return {item if isinstance(item, str) else item.get("capability_id", item.get("id")) for item in values}

    def _executor_capability(self, row, capability_id):
        """Return the exact descriptor advertised by an executor."""
        for value in json.loads(row["capabilities_json"]):
            if isinstance(value, str) and value == capability_id:
                return {"capability_id": value}
            if isinstance(value, dict) and (value.get("capability_id") or value.get("id")) == capability_id:
                return value
        return None

    def _record_executor_seen(self, executor_id, timestamp, epoch, *, persisted=None, registration=False):
        # Only publish a refresh after its enclosing transaction commits.
        if not registration:
            pending = self._executor_seen_pending if self.conn.in_transaction else None
            previous = (pending or {}).get(executor_id, self._executor_seen.get(executor_id))
            if not previous or previous[1] != epoch:
                return
        value = (timestamp, epoch, timestamp if persisted is None else persisted)
        if self.conn.in_transaction:
            if self._executor_seen_pending is not None:
                self._executor_seen_pending[executor_id] = value
        else:
            self._executor_seen[executor_id] = value

    def _executor_last_seen(self, row):
        if not row:
            return None
        pending = self._executor_seen_pending if self.conn.in_transaction else None
        value = (pending or {}).get(row["id"], self._executor_seen.get(row["id"]))
        if not value or value[1] != row["runtime_epoch"] or value[1] != self._current_runtime_epoch():
            return row["last_seen_at"]
        # An independent durable change invalidates the overlay. This also
        # handles a genuine write in an open transaction without publishing
        # that transaction's pending timestamp before commit.
        return value[0] if value[2] == row["last_seen_at"] else row["last_seen_at"]

    def _executor_live(self, row):
        try:
            seen = datetime.fromisoformat(self._executor_last_seen(row))
        except (TypeError, ValueError):
            return False
        return seen > datetime.now(timezone.utc) - timedelta(seconds=EXECUTOR_LIVENESS_SECONDS)

    def _executor_can_run(self, executor, capability_id, capability_digest=None, *, include_storage=True, required_facts=None):
        if not executor or executor["readiness"] != "ready" or not self._executor_live(executor):
            return False
        descriptor = self._executor_capability(executor, capability_id)
        if not descriptor or descriptor.get("status", "ready") != "ready":
            return False
        capability = self.conn.execute("SELECT * FROM capabilities WHERE id=?", (capability_id,)).fetchone()
        if not capability or capability["status"] != "ready":
            return False
        if capability_digest is not None and capability["definition_digest"] != capability_digest:
            return False
        advertised_digest = descriptor.get("definition_digest")
        if advertised_digest and advertised_digest != capability["definition_digest"]:
            return False
        if required_facts is not None:
            verified_facts = descriptor.get("verified_facts", {"exact": {}, "minimum": {}})
            if not execution_facts_match(required_facts, verified_facts):
                return False
        available = set(json.loads(executor["resource_keys_json"]))
        for key in self._required_resource_keys(capability_id):
            if key not in available:
                return False
        return not include_storage or self.storage_preflight(capability_id)["ok"]

    def matching_live_executor(self, capability_id, capability_digest=None, *, include_storage=True, required_facts=None):
        with self._mutex:
            return any(self._executor_can_run(row, capability_id, capability_digest, include_storage=include_storage, required_facts=required_facts) for row in self.conn.execute("SELECT * FROM executors"))

    def _required_resource_keys(self, capability):
        row = self.conn.execute("SELECT required_resource_keys_json FROM capabilities WHERE id=?", (capability,)).fetchone()
        return json.loads(row[0]) if row else []

    def storage_preflight(self, capability, *, storage_estimate=None):
        estimate = self._validate_storage_estimate(storage_estimate)
        if estimate is None:
            row = self.conn.execute("SELECT estimated_scratch_bytes, estimated_output_bytes FROM capabilities WHERE id=?", (capability,)).fetchone()
            scratch_bytes, output_bytes = (int(row[0]), int(row[1])) if row else (0, 0)
            source = "capability"
        else:
            scratch_bytes = estimate["scratch_bytes"]
            output_bytes = estimate["output_bytes"]
            source = "task"
        required = scratch_bytes + output_bytes
        available = int(shutil.disk_usage(self.root).free)
        floor = free_disk_floor_bytes()
        ok = available - required >= floor
        return {"ok": ok, "required_bytes": required, "available_bytes": available, "floor_bytes": floor, "scratch_bytes": scratch_bytes, "output_bytes": output_bytes, "estimate_source": source, "reason": None if ok else "insufficient_storage"}

    def _claim_task(
        self, task_id, executor_id, lease_token, *, runtime_epoch=None,
        _transactional=True, allow_provider_recovery=False,
    ):
        """Claim one exact task, optionally as part of a larger mutation.

        ``claim_next`` must persist task claim, attempt fence, and its
        idempotency record in one transaction.  The private switch keeps the
        original exact-task API atomic while allowing that enclosing command
        to reuse the same claim checks without a nested ``BEGIN``.
        """
        with self._mutex:
            if not executor_id or not lease_token:
                raise ValidationError("executor_id and lease_token are required")
            epoch = self._validate_runtime_epoch(runtime_epoch, identity="executor", identity_id=executor_id, required=True)
            transaction = self._transaction() if _transactional else nullcontext()
            with transaction:
                self._reap_expired_leases()
                task = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                if not task:
                    raise NotFoundError("task not found")
                provider_recovery_claim = (
                    allow_provider_recovery
                    and task["waiting_reason"] == "provider_state_unknown"
                    and task["status"] in {"queued", "cancel_requested"}
                )
                if task["status"] != "queued" and not provider_recovery_claim:
                    raise ConflictError("task is not claimable", details={"status": task["status"]})
                if task["waiting_reason"] == "provider_state_unknown" and not allow_provider_recovery:
                    return self.get_task(task_id)
                dependency_rows = self._continuation_rows(task_id)
                if dependency_rows and not self.conn.execute(
                    "SELECT 1 FROM continuation_admissions WHERE continuation_task_id=?", (task_id,)
                ).fetchone():
                    self._admit_continuation(task_id)
                    if not self.conn.execute(
                        "SELECT 1 FROM continuation_admissions WHERE continuation_task_id=?", (task_id,)
                    ).fetchone():
                        return self.get_task(task_id)
                    task = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                executor = self.conn.execute("SELECT * FROM executors WHERE id=?", (executor_id,)).fetchone()
                capability = self.conn.execute("SELECT * FROM capabilities WHERE id=?", (task["capability"],)).fetchone()
                task_spec = self._spec(task)
                task_project = self.conn.execute(
                    "SELECT project_id FROM runs WHERE id=?", (task["run_id"],)
                ).fetchone()[0]
                self._validate_spec_snapshot_refs(task_spec, task_project)
                waiting_reason = None
                if not executor:
                    waiting_reason = "waiting_for_worker"
                elif executor["readiness"] != "ready":
                    waiting_reason = "waiting_for_worker"
                elif not capability and task["capability_digest"] is not None:
                    # A task admitted before its executor advertises the
                    # capability remains queued, never claimable, until a
                    # matching registration arrives.
                    waiting_reason = "capability_unavailable"
                elif capability and capability["status"] != "ready":
                    waiting_reason = "capability_unavailable"
                elif not self.storage_preflight(task["capability"], storage_estimate=task_spec.get("storage_estimate"))["ok"]:
                    waiting_reason = "insufficient_storage"
                elif task["capability"] not in self._executor_capability_ids(executor):
                    waiting_reason = "waiting_for_worker"
                elif not self._executor_live(executor):
                    waiting_reason = "waiting_for_worker"
                elif task["capability_digest"] is not None and (not capability or capability["definition_digest"] != task["capability_digest"]):
                    waiting_reason = "capability_unavailable"
                elif (self._executor_capability(executor, task["capability"]) or {}).get("status", "ready") != "ready":
                    waiting_reason = "waiting_for_worker"
                elif not execution_facts_match(
                    task_spec.get("required_facts", {"exact": {}, "minimum": {}}),
                    (self._executor_capability(executor, task["capability"]) or {}).get(
                        "verified_facts", {"exact": {}, "minimum": {}
                    }),
                ):
                    waiting_reason = "waiting_for_executor_facts"
                else:
                    active = self.conn.execute("SELECT COUNT(*) FROM tasks WHERE executor_id=? AND status='running'", (executor_id,)).fetchone()[0]
                    if active >= executor["max_concurrency"]:
                        waiting_reason = "waiting_for_worker"
                    else:
                        available = set(json.loads(executor["resource_keys_json"]))
                        for key in self._required_resource_keys(task["capability"]):
                            if key not in available:
                                waiting_reason = self._waiting_for_resource(key)
                                break
                            occupied = self.conn.execute("SELECT 1 FROM reservations WHERE executor_id=? AND resource_key=? AND released_at IS NULL LIMIT 1", (executor_id, key)).fetchone()
                            if occupied:
                                waiting_reason = self._waiting_for_resource(key)
                                break
                # Preflight may read snapshots or storage before authority is
                # granted. Recheck the existing hard bounds after that work so
                # a task cannot acquire a fresh attempt past its deadline.
                failure = self._task_lifetime_failure(task, datetime.now(timezone.utc))
                if failure is not None:
                    return self._fail_task_in_transaction(task, failure, attempt_id=task["attempt_id"])
                if waiting_reason:
                    self._set_waiting_reason(task_id, waiting_reason)
                    return self.get_task(task_id)
                timestamp = now()
                fence = int(task["lease_fence"] or 0) + 1
                deadline = self._task_lease_deadline(task, LEASE_SECONDS, claimed_at=timestamp).isoformat(timespec="milliseconds")
                claimable_status = task["status"] if provider_recovery_claim else "queued"
                updated = self.conn.execute(
                    "UPDATE tasks SET status='running', executor_id=?, lease_token=?, lease_fence=?, lease_expires_at=?, waiting_reason=NULL, attempt=attempt+1, runtime_epoch=?, updated_at=? WHERE id=? AND status=?",
                    (
                        executor_id, lease_token, fence, deadline, epoch,
                        timestamp, task_id, claimable_status,
                    ),
                )
                if updated.rowcount != 1:
                    raise ConflictError("task is no longer claimable")
                if task["capability"] == "rendering.render":
                    task_spec["_runtime_reuse_toolchain"] = self._executor_toolchain_digest(executor)
                    # v28: a changed spec is a new content-addressed record; point the task and run at it.
                    stamped = self._store_spec(task_spec)
                    self.conn.execute("UPDATE tasks SET spec_digest=? WHERE id=?", (stamped, task_id))
                    self.conn.execute("UPDATE runs SET spec_digest=? WHERE id=?", (stamped, task["run_id"]))
                self.conn.execute("UPDATE runs SET status='running', updated_at=? WHERE id=?", (timestamp, task["run_id"]))
                self.conn.execute("UPDATE executors SET runtime_epoch=?, last_seen_at=? WHERE id=?", (epoch, timestamp, executor_id))
                self._record_executor_seen(executor_id, timestamp, epoch)
                for key in self._required_resource_keys(task["capability"]):
                    self.conn.execute("INSERT INTO reservations(task_id, resource_key, lease_token, created_at, released_at, executor_id, fence, lease_expires_at, runtime_epoch) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?) ON CONFLICT(task_id, resource_key) DO UPDATE SET lease_token=excluded.lease_token, created_at=excluded.created_at, released_at=NULL, executor_id=excluded.executor_id, fence=excluded.fence, lease_expires_at=excluded.lease_expires_at, runtime_epoch=excluded.runtime_epoch", (task_id, key, lease_token, timestamp, executor_id, fence, deadline, epoch))
                self._append_event(task["run_id"], task_id, "task.claimed", {"executor_id": executor_id, "attempt": task["attempt"] + 1, "fence": fence, "resource_keys": self._required_resource_keys(task["capability"])})
                return self.get_task(task_id)

    def upsert_executor(self, executor_id, capabilities, max_concurrency=1, resource_keys=None, *, protocol="workspace.v1", readiness="ready", readiness_reason=None, runtime_epoch=None, source_digest=None, dependency_digest=None, source_epoch=None, verified_facts=None):
        if not executor_id or max_concurrency < 1:
            raise ValidationError("executor_id and positive max_concurrency are required")
        if readiness not in {"ready", "not_ready"}:
            raise ValidationError("readiness must be ready or not_ready")
        with self._mutex:
            # Epoch fencing is deliberately the first operation under the
            # owner lock. A stale executor must have zero capability or
            # registration side effects.
            epoch = self._validate_runtime_epoch(runtime_epoch, identity="executor", identity_id=executor_id)
            capability_values = list(capabilities or [])
            normalized_facts = normalize_execution_facts(verified_facts, field="verified_facts") if verified_facts is not None else None
            capability_ids = []
            descriptors = []
            for value in capability_values:
                if isinstance(value, str):
                    capability_ids.append(value)
                elif isinstance(value, dict) and (value.get("capability_id") or value.get("id")):
                    capability_id = value.get("capability_id") or value.get("id")
                    capability_ids.append(capability_id)
                    if value.get("definition_digest"):
                        descriptors.append((capability_id, value))
                else:
                    raise ValidationError("capabilities must contain ids or capability descriptors")
            keys = list(dict.fromkeys(resource_keys or []))
            if any(not isinstance(key, str) or not key for key in keys):
                raise ValidationError("resource keys must be non-empty strings")
            stored_capabilities = capability_values
            if normalized_facts is not None:
                stored_capabilities = []
                for value in capability_values:
                    if isinstance(value, str):
                        stored_capabilities.append({"capability_id": value, "verified_facts": normalized_facts})
                    else:
                        stored_capabilities.append({**value, "verified_facts": normalized_facts})
            reason = None if readiness == "ready" else (readiness_reason or "executor_not_ready")
            row = self.conn.execute("SELECT * FROM executors WHERE id=?", (executor_id,)).fetchone()
            expected = {
                "max_concurrency": max_concurrency, "resource_keys_json": canonical_json(keys),
                "capabilities_json": canonical_json(stored_capabilities), "protocol": protocol,
                "readiness": readiness, "readiness_reason": reason, "runtime_epoch": epoch,
                "source_digest": source_digest, "dependency_digest": dependency_digest,
                "source_epoch": source_epoch,
            }
            pending = self._executor_seen_pending if self.conn.in_transaction else None
            owned = (pending or {}).get(executor_id, self._executor_seen.get(executor_id))
            if (row and owned and owned[1] == epoch and owned[2] == row["last_seen_at"]
                    and all(row[key] == value for key, value in expected.items())
                    and self._executor_capabilities_unchanged(capability_ids, descriptors)):
                self._record_executor_seen(executor_id, now(), epoch, persisted=row["last_seen_at"], registration=True)
                return self._executor_result(row)
            # All input validation follows the epoch check, and descriptor
            # registration only happens after the complete request shape is
            # known to be valid.
            for capability_id, value in descriptors:
                # Upsert every descriptor inside executor.register's outer
                # transaction. A later executor failure rolls back capability
                # visibility as one command. A changed digest deliberately
                # supersedes the old descriptor; tasks pinned to the old
                # digest remain unclaimable rather than blocking bootstrap.
                self.register_capability(capability_id, value["definition_digest"], required_resource_keys=value.get("required_resource_keys"), status=value.get("status", "ready"), unavailable_reason=value.get("unavailable_reason"), estimated_scratch_bytes=value.get("estimated_scratch_bytes", 0), estimated_output_bytes=value.get("estimated_output_bytes", 0))
            # Preserve the historical convenience of string capability ids,
            # but make the registration explicit and digest-pinned.  This is
            # no longer a boot-time default: a fresh runtime has no ready
            # capability until an executor actually advertises one.
            for capability_id in capability_ids:
                if not self.conn.execute("SELECT 1 FROM capabilities WHERE id=?", (capability_id,)).fetchone():
                    self.register_capability(capability_id, "sha256:" + hashlib.sha256(str(capability_id).encode()).hexdigest(), required_resource_keys=[])
            timestamp = now()
            self.conn.execute("INSERT INTO executors(id, max_concurrency, resource_keys_json, capabilities_json, protocol, created_at, runtime_epoch, readiness, readiness_reason, last_seen_at, source_digest, dependency_digest, source_epoch) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET capabilities_json=excluded.capabilities_json, max_concurrency=excluded.max_concurrency, resource_keys_json=excluded.resource_keys_json, protocol=excluded.protocol, readiness=excluded.readiness, readiness_reason=excluded.readiness_reason, last_seen_at=excluded.last_seen_at, runtime_epoch=excluded.runtime_epoch, source_digest=excluded.source_digest, dependency_digest=excluded.dependency_digest, source_epoch=excluded.source_epoch", (executor_id, max_concurrency, canonical_json(keys), canonical_json(stored_capabilities), protocol, timestamp, epoch, readiness, None if readiness == "ready" else (readiness_reason or "executor_not_ready"), timestamp, source_digest, dependency_digest, source_epoch))
            row = self.conn.execute("SELECT * FROM executors WHERE id=?", (executor_id,)).fetchone()
            self._record_executor_seen(executor_id, timestamp, epoch, registration=True)
            return self._executor_result(row)

    def _executor_capabilities_unchanged(self, capability_ids, descriptors):
        # Capability rows are shared by executors and may have changed since
        # this executor registered. Check every advertised ID and every
        # descriptor, including duplicates, before skipping any upsert.
        for capability_id in capability_ids:
            if not isinstance(capability_id, str) or not capability_id:
                return False
            if not self.conn.execute("SELECT 1 FROM capabilities WHERE id=?", (capability_id,)).fetchone():
                return False
        for capability_id, value in descriptors:
            try:
                status = value.get("status", "ready")
                keys = list(dict.fromkeys(value.get("required_resource_keys") or []))
                scratch = int(value.get("estimated_scratch_bytes", 0))
                output = int(value.get("estimated_output_bytes", 0))
                if (status not in {"ready", "unavailable", "unsupported", "retired"}
                        or any(not isinstance(key, str) or not key for key in keys)
                        or scratch < 0 or output < 0):
                    return False
                expected = (value["definition_digest"], status, canonical_json(keys),
                            scratch, output, value.get("unavailable_reason"))
            except (TypeError, ValueError, KeyError):
                return False
            row = self.conn.execute(
                "SELECT definition_digest, status, required_resource_keys_json, "
                "estimated_scratch_bytes, estimated_output_bytes, unavailable_reason "
                "FROM capabilities WHERE id=?", (capability_id,),
            ).fetchone()
            if row is None or tuple(row) != expected:
                return False
        return True

    @staticmethod
    def _settlement_effect_kind(effect):
        if not isinstance(effect, dict):
            raise ValidationError("settlement effect must be an object")
        kind = effect.get("effect_type")
        if kind not in (
            "generation.publish_v1", "generation.create_with_variant",
            "generation.variant.append", "generation.thumbnail.attach", "project.update",
        ):
            raise ValidationError("unsupported settlement effect_type")
        return kind

    def _validate_settlement_effect(self, effect, *, project_id=None, result=None, input_object_ids=None):
        kind = self._settlement_effect_kind(effect)
        if kind == "generation.publish_v1":
            return self._validate_generation_publish_v1_effect(
                effect,
                project_id=project_id,
                result=result,
            )
        if kind == "generation.create_with_variant":
            return self._validate_generation_create_with_variant_effect(
                effect,
                project_id=project_id,
                result=result,
                input_object_ids=input_object_ids,
            )
        target = effect.get("target_id")
        expected = effect.get("expected_version")
        try:
            expected_version = int(expected)
        except (TypeError, ValueError) as exc:
            raise ValidationError("settlement effect expected_version must be a positive integer") from exc
        if not target or expected is None or expected_version < 1:
            raise ValidationError("settlement effect requires target_id and positive expected_version")
        if kind == "generation.variant.append":
            return self._validate_generation_variant_append_effect(
                effect,
                project_id=project_id,
                result=result,
                input_object_ids=input_object_ids,
            )
        if kind == "generation.thumbnail.attach":
            return self._validate_generation_thumbnail_attach_effect(
                effect,
                project_id=project_id,
                result=result,
                input_object_ids=input_object_ids,
            )
        try:
            current = self._project(str(target))
        except NotFoundError as exc:
            raise NotFoundError("settlement effect target project not found", details={"target_id": target}) from exc
        if current is not None and int(current["version"]) != expected_version:
            raise ConflictError("stale settlement effect target version", details={"target": target, "expected": expected_version, "actual": int(current["version"])})

    @staticmethod
    def _generation_publish_output_key(output):
        ordinal = output.get("ordinal", 0)
        return (
            output.get("output_port", output.get("name", "output")),
            output.get("group_key", "default"),
            output.get("variant_key", str(ordinal)),
            int(ordinal),
        )

    @staticmethod
    def _validate_generation_metadata_input(metadata, *, effect_type):
        if not isinstance(metadata, dict):
            raise ValidationError(f"{effect_type} metadata must be an object")
        if "thumbnail" in metadata:
            raise ValidationError(
                f"{effect_type} metadata.thumbnail is Runtime-owned",
                details={"field": "metadata.thumbnail"},
            )

    @staticmethod
    def _thumbnail_output_descriptor(output, *, effect_type):
        if not isinstance(output, dict) or output.get("role") != "thumbnail":
            return None
        if output.get("kind") != "object":
            raise ValidationError(f"{effect_type} thumbnail output must be an object")
        if output.get("output_port") != "thumbnail":
            raise ValidationError(f"{effect_type} thumbnail output_port must be thumbnail")
        if output.get("media_type") != "image/jpeg":
            raise ValidationError(f"{effect_type} thumbnail output must use image/jpeg")
        if output.get("durability", "durable") != "durable":
            raise ValidationError(f"{effect_type} thumbnail output must be durable")
        if "is_primary" in output:
            raise ValidationError(f"{effect_type} thumbnail output must not declare is_primary")
        provenance = output.get("provenance")
        if not isinstance(provenance, dict):
            raise ValidationError(f"{effect_type} thumbnail output provenance must be an object")
        thumbnail = provenance.get("thumbnail")
        if not isinstance(thumbnail, dict) or set(thumbnail) != {"source_object_ids", "recipe_version"}:
            raise ValidationError(
                f"{effect_type} thumbnail provenance requires source_object_ids and recipe_version"
            )
        sources = thumbnail["source_object_ids"]
        if not isinstance(sources, list) or not sources:
            raise ValidationError(f"{effect_type} thumbnail source_object_ids must be a non-empty list")
        if len(set(sources)) != len(sources):
            raise ValidationError(f"{effect_type} thumbnail source_object_ids must be unique")
        if any(not isinstance(source, str) or not source.startswith("sha256:") or not OBJECT_ID_RE.fullmatch(source) for source in sources):
            raise ValidationError(f"{effect_type} thumbnail source_object_ids must be canonical sha256 object ids")
        recipe_version = thumbnail["recipe_version"]
        if isinstance(recipe_version, bool) or recipe_version != THUMBNAIL_RECIPE_VERSION:
            raise ValidationError(
                f"{effect_type} thumbnail recipe_version is unsupported",
                details={"supported": [THUMBNAIL_RECIPE_VERSION]},
            )
        return {
            "output": output,
            "source_object_ids": list(sources),
            "recipe_version": recipe_version,
        }

    def _validate_thumbnail_outputs(self, outputs, *, allowed_source_object_ids, effect_type):
        allowed = set(allowed_source_object_ids)
        by_source = {}
        for output in outputs:
            descriptor = self._thumbnail_output_descriptor(output, effect_type=effect_type)
            if descriptor is None:
                continue
            unknown = sorted(set(descriptor["source_object_ids"]) - allowed)
            if unknown:
                raise ConflictError(
                    f"{effect_type} thumbnail source is not an admitted creative object",
                    details={"source_object_ids": unknown},
                )
            for source_object_id in descriptor["source_object_ids"]:
                if source_object_id in by_source:
                    raise ValidationError(
                        f"{effect_type} has ambiguous thumbnail outputs for one source",
                        details={"source_object_id": source_object_id},
                    )
                by_source[source_object_id] = descriptor
        return by_source

    @staticmethod
    def _thumbnail_metadata_descriptor(descriptor, source_object_id):
        return {
            "object_id": descriptor["output"]["digest"],
            "source_object_id": source_object_id,
            "recipe_version": descriptor["recipe_version"],
        }

    @staticmethod
    def _variant_thumbnail_columns(descriptor):
        """Return the durable variant poster columns for a validated descriptor."""
        if descriptor is None:
            return (None, None, None)
        return (
            descriptor["object_id"].removeprefix("sha256:"),
            descriptor["source_object_id"].removeprefix("sha256:"),
            descriptor["recipe_version"],
        )

    @staticmethod
    def _validate_existing_generation_thumbnail(value, *, generation_id):
        if value is None:
            return
        if (
            not isinstance(value, dict)
            or set(value) != {"object_id", "source_object_id", "recipe_version"}
            or not isinstance(value.get("object_id"), str)
            or not value["object_id"].startswith("sha256:")
            or not OBJECT_ID_RE.fullmatch(value["object_id"])
            or not isinstance(value.get("source_object_id"), str)
            or not value["source_object_id"].startswith("sha256:")
            or not OBJECT_ID_RE.fullmatch(value["source_object_id"])
            or value.get("recipe_version") != THUMBNAIL_RECIPE_VERSION
        ):
            raise ConflictError(
                "generation metadata.thumbnail conflicts with the reserved Runtime descriptor",
                details={"generation_id": generation_id},
            )

    @staticmethod
    def _selected_primary_publish_output(selected, *, effect_type):
        explicit = [entry for entry in selected if entry[2].get("is_primary") is True]
        if len(explicit) > 1:
            raise ValidationError(f"{effect_type} group has multiple primary outputs")
        if explicit:
            return explicit[0][2]
        originals = [entry for entry in selected if entry[1]["variant_key"] == "original"]
        if originals:
            return originals[0][2]
        return selected[0][2]

    def _generation_primary_variant(self, generation_id):
        rows = self.conn.execute(
            "SELECT * FROM generation_variants WHERE generation_id=? ORDER BY created_at, id",
            (str(generation_id),),
        ).fetchall()
        if not rows:
            raise ConflictError(
                "generation has no primary media variant",
                details={"generation_id": generation_id},
            )
        explicit = []
        for row in rows:
            metadata = json.loads(row["metadata_json"])
            if metadata.get("is_primary") is True:
                explicit.append(row)
        if len(explicit) > 1:
            raise ConflictError(
                "generation has multiple explicit primary variants",
                details={"generation_id": generation_id},
            )
        if explicit:
            return explicit[0]
        for row in rows:
            if row["variant_type"] == "original":
                return row
        return rows[0]

    @staticmethod
    def _media_family(media_type):
        """Return the supported media family for a MIME type.

        Generation variants are intentionally checked using the object/output
        metadata already present at settlement.  Do not infer a family from a
        generation type or from a filename: unknown media types fail closed.
        """
        if not isinstance(media_type, str) or "/" not in media_type:
            return None
        family = media_type.split("/", 1)[0].strip().lower()
        return family if family in {"image", "video", "audio"} else None

    def _validate_generation_publish_v1_effect(self, effect, *, project_id=None, result=None):
        """Validate the exact GEN D1 multi-output publication effect."""
        if set(effect) != {"effect_type", "target_id", "payload"}:
            raise ValidationError(
                "generation.publish_v1 effect has the wrong fields",
                details={
                    "required": ["effect_type", "target_id", "payload"],
                    "unexpected": sorted(set(effect) - {"effect_type", "target_id", "payload"}),
                },
            )
        if effect["effect_type"] != "generation.publish_v1":
            raise ValidationError("generation.publish_v1 effect_type is invalid")
        target_id = effect["target_id"]
        if not isinstance(target_id, str) or not target_id:
            raise ValidationError("generation.publish_v1 target_id must be a non-empty string")
        payload = effect["payload"]
        if not isinstance(payload, dict):
            raise ValidationError("generation.publish_v1 payload must be an object")
        required_payload = {
            "version", "modality", "generation_type", "metadata",
            "partial_success_policy", "groups",
        }
        if set(payload) != required_payload:
            raise ValidationError(
                "generation.publish_v1 payload has the wrong fields",
                details={
                    "required": sorted(required_payload),
                    "unexpected": sorted(set(payload) - required_payload),
                },
            )
        if isinstance(payload["version"], bool) or payload["version"] != 1:
            raise ValidationError("generation.publish_v1 payload.version must be 1")
        if not isinstance(payload["modality"], str) or payload["modality"] not in {"image", "video", "audio"}:
            raise ValidationError("generation.publish_v1 payload.modality is invalid")
        if not isinstance(payload["generation_type"], str) or not payload["generation_type"] or len(payload["generation_type"]) > 128:
            raise ValidationError("generation.publish_v1 generation_type must be a non-empty string of at most 128 characters")
        self._validate_generation_metadata_input(
            payload["metadata"], effect_type="generation.publish_v1"
        )
        if not isinstance(payload["partial_success_policy"], str) or payload["partial_success_policy"] not in {"reject", "allow"}:
            raise ValidationError("generation.publish_v1 partial_success_policy is invalid")
        groups = payload["groups"]
        if not isinstance(groups, list) or not groups:
            raise ValidationError("generation.publish_v1 groups must be a non-empty list")

        declared = []
        seen_groups = set()
        seen_selectors = set()
        for group in groups:
            if not isinstance(group, dict) or set(group) != {"group_key", "selectors"}:
                raise ValidationError("generation.publish_v1 group requires exactly group_key and selectors")
            group_key = group["group_key"]
            if not isinstance(group_key, str) or not group_key or len(group_key) > 255:
                raise ValidationError("generation.publish_v1 group_key must be a non-empty string")
            if group_key in seen_groups:
                raise ValidationError("generation.publish_v1 groups must not contain duplicate group_key")
            seen_groups.add(group_key)
            selectors = group["selectors"]
            if not isinstance(selectors, list) or not selectors:
                raise ValidationError("generation.publish_v1 selectors must be a non-empty list")
            group_declarations = []
            seen_group_variants = set()
            for selector in selectors:
                if not isinstance(selector, dict) or not {"selector", "ordinal", "variant_key", "output_port"}.issubset(selector) or set(selector) - {"selector", "ordinal", "variant_key", "output_port", "required"}:
                    raise ValidationError(
                        "generation.publish_v1 selector requires selector, ordinal, variant_key, output_port, and optional required"
                    )
                label = selector["selector"]
                output_port = selector["output_port"]
                variant_key = selector["variant_key"]
                ordinal = selector["ordinal"]
                if not isinstance(label, str) or not label or len(label) > 255:
                    raise ValidationError("generation.publish_v1 selector must be a non-empty string")
                if not isinstance(output_port, str) or not output_port or len(output_port) > 255:
                    raise ValidationError("generation.publish_v1 output_port must be a non-empty string")
                if not isinstance(variant_key, str) or not variant_key or len(variant_key) > 255:
                    raise ValidationError("generation.publish_v1 variant_key must be a non-empty string")
                if isinstance(ordinal, bool) or not isinstance(ordinal, int) or ordinal < 0:
                    raise ValidationError("generation.publish_v1 ordinal must be a non-negative integer")
                if payload["partial_success_policy"] == "reject" and selector.get("required") is False:
                    raise ValidationError(
                        "generation.publish_v1 reject policy cannot declare an optional selector"
                    )
                required = selector.get("required", payload["partial_success_policy"] == "reject")
                if not isinstance(required, bool):
                    raise ValidationError("generation.publish_v1 required must be a boolean")
                key = (output_port, group_key, variant_key, ordinal)
                if key in seen_selectors:
                    raise ValidationError("generation.publish_v1 selectors must not contain duplicates")
                seen_selectors.add(key)
                group_variant = (ordinal, variant_key)
                if group_variant in seen_group_variants:
                    raise ValidationError("generation.publish_v1 group selectors must not duplicate ordinal and variant_key")
                seen_group_variants.add(group_variant)
                declaration = {
                    "selector": label,
                    "ordinal": ordinal,
                    "variant_key": variant_key,
                    "output_port": output_port,
                    "required": required,
                }
                group_declarations.append((key, declaration))
            declared.append((group_key, group_declarations))

        if project_id is not None:
            if not project_id:
                raise ConflictError("generation.publish_v1 requires a project-scoped task")
            if target_id != str(project_id):
                raise ConflictError(
                    "generation.publish_v1 target project does not match the task project",
                    details={"target_id": target_id, "project_id": project_id},
                )
            target_project = self._project(target_id)
            if target_project["id"] != str(project_id):
                raise ConflictError(
                    "generation.publish_v1 target project does not match the task project",
                    details={"target_id": target_id, "project_id": project_id},
                )
        if result is None:
            return None

        outputs = result.get("outputs") if isinstance(result, dict) else None
        if not isinstance(outputs, list):
            raise ValidationError("generation.publish_v1 settlement requires an outputs list")
        output_matches = defaultdict(list)
        for output in outputs:
            if not isinstance(output, dict):
                continue
            if output.get("role") == "thumbnail":
                continue
            key = self._generation_publish_output_key(output)
            if any(key == declared_key for _group_key, selectors in declared for declared_key, _selector in selectors):
                output_matches[key].append(output)

        plan = []
        selected_count = 0
        for group_key, selectors in declared:
            selected = []
            missing = []
            for key, declaration in selectors:
                matches = output_matches.get(key, [])
                if len(matches) > 1:
                    raise ValidationError(
                        "generation.publish_v1 selector matched duplicate outputs",
                        details={"selector": declaration["selector"], "output_port": declaration["output_port"], "ordinal": declaration["ordinal"]},
                    )
                if not matches:
                    missing.append(declaration)
                    continue
                output = matches[0]
                if output.get("kind") != "object":
                    raise ValidationError("generation.publish_v1 selectors must resolve verified object outputs")
                selected.append((key, declaration, output))
            required_missing = [declaration for declaration in missing if declaration["required"]]
            if required_missing:
                missing_for_error = [
                    {
                        key: value for key, value in declaration.items()
                        if key != "required"
                    }
                    for declaration in required_missing
                ]
                message = (
                    "generation.publish_v1 reject policy requires every declared selector"
                    if payload["partial_success_policy"] == "reject"
                    else "generation.publish_v1 required selectors are missing"
                )
                raise ValidationError(
                    message,
                    details={"group_key": group_key, "missing": missing_for_error},
                )
            selected_count += len(selected)
            plan.append({
                "group_key": group_key,
                "selected": selected,
                "missing": [
                    {
                        key: value for key, value in declaration.items()
                        if key != "required"
                    }
                    for declaration in missing
                ],
            })
        if selected_count == 0:
            raise ValidationError("generation.publish_v1 requires at least one successful declared output")
        selected_source_object_ids = {
            output["digest"]
            for group in plan
            for _key, _declaration, output in group["selected"]
        }
        thumbnails_by_source = self._validate_thumbnail_outputs(
            outputs,
            allowed_source_object_ids=selected_source_object_ids,
            effect_type="generation.publish_v1",
        )
        for group in plan:
            if not group["selected"]:
                group["primary_output"] = None
                group["thumbnail"] = None
                group["thumbnails"] = {}
                continue
            primary_output = self._selected_primary_publish_output(
                group["selected"], effect_type="generation.publish_v1"
            )
            group["primary_output"] = primary_output
            group["thumbnails"] = {
                output["digest"]: thumbnails_by_source[output["digest"]]
                for _key, _declaration, output in group["selected"]
                if output["digest"] in thumbnails_by_source
            }
            group["thumbnail"] = thumbnails_by_source.get(primary_output["digest"])
        return plan

    @staticmethod
    def _is_canonical_durable_job_log(output):
        """Only the host's ordinary stdout/stderr are auxiliary to legacy GEN."""
        name = output.get("name")
        return (
            name in {"job.stdout", "job.stderr"}
            and output.get("kind") == "object"
            and output.get("role") == "log"
            and output.get("output_port") == "logs"
            and output.get("variant_key") == name
            and output.get("filename") == name + ".log"
            and output.get("media_type") == "text/plain"
            and output.get("durability", "durable") == "durable"
            and output.get("group_key", "default") == "default"
            and output.get("ordinal", 0) == 0
            and output.get("is_primary", False) is False
            and not any(field in output for field in (
                "generation_id", "duration_seconds", "producer", "provenance",
                "regeneration", "coverage",
            ))
        )

    def _validate_generation_create_with_variant_effect(
        self,
        effect,
        *,
        project_id=None,
        result=None,
        input_object_ids=None,
    ):
        """Validate Runtime-owned creation of a generation and first variant.

        This is the new-generation counterpart to ``generation.variant.append``.
        The task project is the sole target authority; Runtime derives stable
        generation/variant identities from the admitted task at settlement.
        That lets upload-driven producers publish into the gallery atomically
        without a browser-side generation-create mutation.
        """
        if not isinstance(effect.get("target_id"), str) or not effect["target_id"]:
            raise ValidationError("generation.create_with_variant target_id must be a non-empty string")
        payload = effect.get("payload")
        if not isinstance(payload, dict):
            raise ValidationError("generation.create_with_variant payload must be an object")
        required = {
            "generation_type", "metadata", "variant_type",
            "output_name", "output_ordinal", "primary_policy",
        }
        unknown = sorted(set(payload) - required)
        missing = sorted(required - set(payload))
        if missing or unknown:
            raise ValidationError(
                "generation.create_with_variant payload has the wrong fields",
                details={"missing": missing, "unexpected": unknown},
            )
        generation_type = payload["generation_type"]
        if not isinstance(generation_type, str) or not generation_type or len(generation_type) > 128:
            raise ValidationError("generation_type must be a non-empty string of at most 128 characters")
        metadata = payload["metadata"]
        self._validate_generation_metadata_input(
            metadata, effect_type="generation.create_with_variant"
        )
        if "params" in metadata and not isinstance(metadata["params"], dict):
            raise ValidationError("generation.create_with_variant metadata.params must be an object")
        variant_type = payload["variant_type"]
        if not isinstance(variant_type, str) or not variant_type or len(variant_type) > 128:
            raise ValidationError("variant_type must be a non-empty string of at most 128 characters")
        output_name = payload["output_name"]
        if not isinstance(output_name, str) or not output_name or len(output_name) > 512:
            raise ValidationError("output_name must be a non-empty string of at most 512 characters")
        if isinstance(payload["output_ordinal"], bool) or payload["output_ordinal"] != 0:
            raise ValidationError("output_ordinal must be zero for generation.create_with_variant")
        if payload["primary_policy"] != "preserve":
            raise ValidationError("primary_policy must be preserve")

        # Shape-only validation is used before output staging. Project and
        # input custody checks run again inside the fenced settlement.
        if project_id is None and result is None:
            return
        if not project_id:
            raise ConflictError("generation.create_with_variant requires a project-scoped task")
        target_project = self._project(str(effect["target_id"]))
        if target_project["id"] != str(project_id):
            raise ConflictError(
                "generation.create_with_variant target project does not match the task project",
                details={"target_id": effect["target_id"], "project_id": project_id},
            )
        # The producer-facing contract admits either the Runtime project ID or
        # its canonical slug.  Settlement remains Runtime-owned: the resolved
        # project ID is used for the generation row below.
        if not isinstance(input_object_ids, list) or not input_object_ids:
            raise ConflictError("generation.create_with_variant requires admitted task inputs")
        if result is None:
            return
        outputs = result.get("outputs") if isinstance(result, dict) else None
        if not isinstance(outputs, list):
            raise ValidationError("generation.create_with_variant settlement requires an outputs list")
        creative_outputs = [output for output in outputs if isinstance(output, dict)
                            and output.get("role") != "thumbnail"
                            and not self._is_canonical_durable_job_log(output)]
        if len(creative_outputs) != 1:
            raise ValidationError("generation.create_with_variant requires exactly one settlement output plus optional thumbnail outputs")
        selected = creative_outputs[0]
        if (
            not isinstance(selected, dict)
            or selected.get("name") != output_name
            or selected.get("ordinal", 0) != 0
            or selected.get("kind") != "object"
            or not isinstance(selected.get("digest"), str)
            or not OBJECT_ID_RE.fullmatch(selected["digest"])
        ):
            raise ValidationError(
                "generation.create_with_variant output selector did not resolve exactly one object",
                details={"output_name": output_name, "output_ordinal": 0},
            )
        thumbnails = self._validate_thumbnail_outputs(
            outputs,
            allowed_source_object_ids={selected["digest"]},
            effect_type="generation.create_with_variant",
        )
        return {
            "creative_output": selected,
            "thumbnail": thumbnails.get(selected["digest"]),
        }

    def _validate_generation_variant_append_effect(
        self,
        effect,
        *,
        project_id=None,
        result=None,
        input_object_ids=None,
    ):
        """Validate the narrow, Runtime-owned generation append contract.

        This is intentionally stricter than the legacy project update effect.
        The generation, source variant, source object, and selected output are
        all bound before any variant row or generation version is changed.
        """
        if not isinstance(effect.get("target_id"), str) or not effect["target_id"]:
            raise ValidationError("generation.variant.append target_id must be a non-empty string")
        expected_version = effect.get("expected_version")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            raise ValidationError("generation.variant.append expected_version must be a positive integer")
        payload = effect.get("payload")
        if not isinstance(payload, dict):
            raise ValidationError("generation.variant.append payload must be an object")
        required = {
            "source_variant_id", "source_object_id", "variant_type",
            "output_name", "output_ordinal", "primary_policy",
        }
        unknown = sorted(set(payload) - required)
        missing = sorted(required - set(payload))
        if missing or unknown:
            raise ValidationError(
                "generation.variant.append payload has the wrong fields",
                details={"missing": missing, "unexpected": unknown},
            )
        source_variant_id = payload["source_variant_id"]
        if not isinstance(source_variant_id, str) or not source_variant_id:
            raise ValidationError("source_variant_id must be a non-empty string")
        source_object_id = payload["source_object_id"]
        if not isinstance(source_object_id, str) or not OBJECT_ID_RE.fullmatch(source_object_id):
            raise ValidationError("source_object_id must be a canonical sha256 object id")
        if not source_object_id.startswith("sha256:"):
            raise ValidationError("source_object_id must include the sha256 prefix")
        source_digest = source_object_id.removeprefix("sha256:")
        variant_type = payload["variant_type"]
        if not isinstance(variant_type, str) or not variant_type or len(variant_type) > 128:
            raise ValidationError("variant_type must be a non-empty string of at most 128 characters")
        output_name = payload["output_name"]
        if not isinstance(output_name, str) or not output_name or len(output_name) > 512:
            raise ValidationError("output_name must be a non-empty string of at most 512 characters")
        output_ordinal = payload["output_ordinal"]
        if isinstance(output_ordinal, bool) or not isinstance(output_ordinal, int) or output_ordinal != 0:
            raise ValidationError("output_ordinal must be zero for generation.variant.append")
        if payload["primary_policy"] not in {"preserve", "promote"}:
            raise ValidationError("primary_policy must be preserve or promote")

        # Shape-only validation is used at admission/settlement request
        # parsing. The ownership and custody checks require the task project
        # and the normalized staged result, and therefore run again below.
        if project_id is None and result is None:
            return
        if not project_id:
            raise ConflictError("generation.variant.append requires a project-scoped task")
        generation = self.conn.execute(
            "SELECT * FROM generations WHERE id=?", (str(effect["target_id"]),)
        ).fetchone()
        if not generation:
            raise NotFoundError("settlement effect target generation not found", details={"target_id": effect["target_id"]})
        if generation["project_id"] != str(project_id):
            raise ConflictError(
                "settlement effect generation is outside the task project",
                details={"target_id": effect["target_id"], "project_id": project_id},
            )
        if int(generation["version"]) != int(effect["expected_version"]):
            raise ConflictError(
                "stale settlement effect target generation version",
                details={"target": effect["target_id"], "expected": int(effect["expected_version"]), "actual": int(generation["version"])},
            )
        source_variant = self.conn.execute(
            "SELECT * FROM generation_variants WHERE id=?", (source_variant_id,)
        ).fetchone()
        if not source_variant or source_variant["generation_id"] != generation["id"]:
            raise ConflictError(
                "source variant does not belong to the target generation",
                details={"source_variant_id": source_variant_id, "target_id": generation["id"]},
            )
        if source_variant["object_id"] != source_digest:
            raise ConflictError(
                "source variant object does not match source_object_id",
                details={"source_variant_id": source_variant_id, "expected": source_variant["object_id"], "actual": source_digest},
            )
        if not self.conn.execute("SELECT 1 FROM objects WHERE digest=?", (source_digest,)).fetchone():
            raise ConflictError("source object is not present in Runtime CAS", details={"source_object_id": source_object_id})
        if not self.conn.execute(
            "SELECT 1 FROM project_objects WHERE project_id=? AND digest=?",
            (str(project_id), source_digest),
        ).fetchone():
            raise ConflictError(
                "source object is outside the task project",
                details={"project_id": project_id, "source_object_id": source_object_id},
            )
        if not isinstance(input_object_ids, list) or source_object_id not in input_object_ids:
            raise ConflictError(
                "source object is not an admitted task input",
                details={"source_object_id": source_object_id},
            )
        if result is None:
            return
        outputs = result.get("outputs") if isinstance(result, dict) else None
        if not isinstance(outputs, list):
            raise ValidationError("generation.variant.append settlement requires an outputs list")
        creative_outputs = [output for output in outputs if isinstance(output, dict)
                            and output.get("role") != "thumbnail"
                            and not self._is_canonical_durable_job_log(output)]
        if len(creative_outputs) != 1:
            raise ValidationError("generation.variant.append requires exactly one settlement output plus optional thumbnail outputs")
        selected = creative_outputs[0]
        if (
            not isinstance(selected, dict)
            or selected.get("name") != output_name
            or selected.get("ordinal", 0) != output_ordinal
            or selected.get("kind") != "object"
            or not isinstance(selected.get("digest"), str)
            or not OBJECT_ID_RE.fullmatch(selected["digest"])
        ):
            raise ValidationError(
                "generation.variant.append output selector did not resolve exactly one object",
                details={"output_name": output_name, "output_ordinal": output_ordinal},
            )
        source_object = self.conn.execute(
            "SELECT media_type FROM objects WHERE digest=?", (source_digest,)
        ).fetchone()
        source_family = self._media_family(source_object["media_type"] if source_object else None)
        output_family = self._media_family(selected.get("media_type"))
        if source_family is None or output_family is None or source_family != output_family:
            raise ConflictError(
                "generation variant source and output media families must match",
                details={
                    "source_media_type": source_object["media_type"] if source_object else None,
                    "output_media_type": selected.get("media_type"),
                    "source_family": source_family,
                    "output_family": output_family,
                },
            )
        primary_variant = self._generation_primary_variant(generation["id"])
        primary_source_object_id = "sha256:" + primary_variant["object_id"]
        thumbnails = self._validate_thumbnail_outputs(
            outputs,
            allowed_source_object_ids={selected["digest"], primary_source_object_id},
            effect_type="generation.variant.append",
        )
        return {
            "creative_output": selected,
            "primary_variant": primary_variant,
            "primary_source_object_id": primary_source_object_id,
            "thumbnail": thumbnails.get(primary_source_object_id),
            "variant_thumbnail": thumbnails.get(selected["digest"]),
        }

    def _validate_generation_thumbnail_attach_effect(
        self,
        effect,
        *,
        project_id=None,
        result=None,
        input_object_ids=None,
    ):
        effect_type = "generation.thumbnail.attach"
        required_effect = {"effect_type", "target_id", "expected_version", "payload"}
        if not isinstance(effect, dict) or set(effect) != required_effect:
            raise ValidationError(
                f"{effect_type} effect has the wrong fields",
                details={
                    "missing": sorted(required_effect - set(effect or {})),
                    "unexpected": sorted(set(effect or {}) - required_effect),
                },
            )
        if effect["effect_type"] != effect_type:
            raise ValidationError(f"{effect_type} effect_type is invalid")
        target_id = effect["target_id"]
        if not isinstance(target_id, str) or not target_id:
            raise ValidationError(f"{effect_type} target_id must be a non-empty string")
        expected_version = effect["expected_version"]
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            raise ValidationError(f"{effect_type} expected_version must be a positive integer")
        payload = effect["payload"]
        required_payload = {"source_object_id", "output_name", "output_ordinal", "recipe_version"}
        if not isinstance(payload, dict) or set(payload) != required_payload:
            raise ValidationError(
                f"{effect_type} payload has the wrong fields",
                details={
                    "missing": sorted(required_payload - set(payload or {})),
                    "unexpected": sorted(set(payload or {}) - required_payload),
                },
            )
        source_object_id = payload["source_object_id"]
        if not isinstance(source_object_id, str) or not source_object_id.startswith("sha256:") or not OBJECT_ID_RE.fullmatch(source_object_id):
            raise ValidationError(f"{effect_type} source_object_id must be a canonical sha256 object id")
        output_name = payload["output_name"]
        if not isinstance(output_name, str) or not output_name or len(output_name) > 512:
            raise ValidationError(f"{effect_type} output_name must be a non-empty string of at most 512 characters")
        if isinstance(payload["output_ordinal"], bool) or payload["output_ordinal"] != 0:
            raise ValidationError(f"{effect_type} output_ordinal must be zero")
        if isinstance(payload["recipe_version"], bool) or payload["recipe_version"] != THUMBNAIL_RECIPE_VERSION:
            raise ValidationError(
                f"{effect_type} recipe_version is unsupported",
                details={"supported": [THUMBNAIL_RECIPE_VERSION]},
            )

        if project_id is None and result is None:
            return None
        if not project_id:
            raise ConflictError(f"{effect_type} requires a project-scoped task")
        generation = self.conn.execute(
            "SELECT * FROM generations WHERE id=?", (target_id,)
        ).fetchone()
        if not generation:
            raise NotFoundError(
                "thumbnail attachment target generation not found",
                details={"target_id": target_id},
            )
        if generation["project_id"] != str(project_id):
            raise ConflictError(
                "thumbnail attachment generation is outside the task project",
                details={"target_id": target_id, "project_id": project_id},
            )
        if int(generation["version"]) != expected_version:
            raise ConflictError(
                "stale thumbnail attachment target generation version",
                details={"target": target_id, "expected": expected_version, "actual": int(generation["version"])},
            )
        primary_variant = self._generation_primary_variant(target_id)
        primary_source_object_id = "sha256:" + primary_variant["object_id"]
        if primary_source_object_id != source_object_id:
            raise ConflictError(
                "thumbnail source is not the generation primary object",
                details={"expected": primary_source_object_id, "actual": source_object_id},
            )
        source_digest = source_object_id.removeprefix("sha256:")
        if not self.conn.execute("SELECT 1 FROM objects WHERE digest=?", (source_digest,)).fetchone():
            raise ConflictError("thumbnail source object is not present in Runtime CAS")
        if not self.conn.execute(
            "SELECT 1 FROM project_objects WHERE project_id=? AND digest=?",
            (str(project_id), source_digest),
        ).fetchone():
            raise ConflictError("thumbnail source object is outside the task project")
        if not isinstance(input_object_ids, list) or source_object_id not in input_object_ids:
            raise ConflictError("thumbnail source object is not an admitted task input")
        if result is None:
            return None
        outputs = result.get("outputs") if isinstance(result, dict) else None
        if not isinstance(outputs, list) or len(outputs) != 1:
            raise ValidationError(f"{effect_type} requires exactly one thumbnail settlement output")
        selected = outputs[0]
        if selected.get("name") != output_name or selected.get("ordinal", 0) != 0:
            raise ValidationError(
                f"{effect_type} output selector did not resolve exactly one thumbnail",
                details={"output_name": output_name, "output_ordinal": 0},
            )
        thumbnails = self._validate_thumbnail_outputs(
            outputs,
            allowed_source_object_ids={source_object_id},
            effect_type=effect_type,
        )
        descriptor = thumbnails.get(source_object_id)
        if descriptor is None or descriptor["output"] is not selected:
            raise ValidationError(f"{effect_type} selected output must be a thumbnail")
        if descriptor["recipe_version"] != payload["recipe_version"]:
            raise ConflictError(f"{effect_type} payload and output recipe_version differ")
        return {
            "generation": generation,
            "primary_source_object_id": primary_source_object_id,
            "thumbnail": descriptor,
        }

    def _apply_settlement_effect(
        self,
        effect,
        *,
        project_id=None,
        result=None,
        task_id=None,
        input_object_ids=None,
        settled_at=None,
        attempt_id=None,
        duration_seconds_presence=None,
    ):
        kind = self._settlement_effect_kind(effect)
        if kind == "generation.publish_v1":
            plan = self._validate_settlement_effect(
                effect,
                project_id=project_id,
                result=result,
            )
            payload = effect["payload"]
            publications = []
            association_overrides = {}
            for group in plan:
                group_key = group["group_key"]
                missing = list(group["missing"])
                if not group["selected"]:
                    publications.append({
                        "group_key": group_key,
                        "published": [],
                        "missing_selectors": missing,
                    })
                    continue
                generation_id = "generation-" + hashlib.sha256(
                    canonical_json({"task_id": str(task_id), "group_key": group_key}).encode()
                ).hexdigest()
                timestamp = settled_at or now()
                generation_metadata = dict(payload["metadata"])
                if group["thumbnail"] is not None:
                    generation_metadata["thumbnail"] = self._thumbnail_metadata_descriptor(
                        group["thumbnail"], group["primary_output"]["digest"]
                    )
                params = generation_metadata.get("params")
                explicit_duration = (
                    "duration_seconds" in generation_metadata
                    or (isinstance(params, dict) and "duration_seconds" in params)
                )
                self.conn.execute(
                    "INSERT INTO generations(id, project_id, source_task_id, type, status, metadata_json, version, created_at, updated_at) VALUES (?, ?, ?, ?, 'completed', ?, 1, ?, ?)",
                    (
                        generation_id,
                        str(project_id),
                        str(task_id),
                        payload["generation_type"],
                        canonical_json(generation_metadata),
                        timestamp,
                        timestamp,
                    ),
                )
                variants = []
                for key, declaration, output in group["selected"]:
                    variant_id = "variant-" + hashlib.sha256(
                        canonical_json({
                            "generation_id": generation_id,
                            "ordinal": declaration["ordinal"],
                            "variant_key": declaration["variant_key"],
                        }).encode()
                    ).hexdigest()
                    output_digest = output["digest"].removeprefix("sha256:")
                    runtime_provenance = dict(output.get("provenance") or {})
                    runtime_provenance["task_id"] = str(task_id)
                    if attempt_id is not None:
                        runtime_provenance["attempt_id"] = str(attempt_id)
                    task_row = self.conn.execute(
                        "SELECT capability FROM tasks WHERE id=?", (str(task_id),)
                    ).fetchone()
                    if task_row:
                        runtime_provenance["capability_id"] = task_row["capability"]
                    if attempt_id is not None:
                        attempt_row = self.conn.execute(
                            "SELECT executor_id, fence, runtime_epoch FROM attempts WHERE id=?",
                            (str(attempt_id),),
                        ).fetchone()
                        if attempt_row:
                            runtime_provenance["executor_id"] = attempt_row["executor_id"]
                            runtime_provenance["fence"] = int(attempt_row["fence"])
                            runtime_provenance["runtime_epoch"] = int(attempt_row["runtime_epoch"])
                    variant_metadata = {
                        "is_primary": output is group["primary_output"],
                        "selector": declaration["selector"],
                        "output_port": declaration["output_port"],
                        "group_key": group_key,
                        "variant_key": declaration["variant_key"],
                        "ordinal": declaration["ordinal"],
                        "filename": output.get("filename", output.get("name", "output")),
                        "media_type": output.get("media_type", "application/octet-stream"),
                        "size": int(output["size"]),
                        "role": output.get("role") or "output",
                        "producer": dict(output.get("producer") or {}),
                        "provenance": runtime_provenance,
                        "durability": output.get("durability", "durable"),
                        "regeneration": output.get("regeneration"),
                        "coverage": output.get("coverage"),
                    }
                    output_key = self._generation_publish_output_key(output)
                    if "duration_seconds" in output:
                        variant_metadata["duration_seconds"] = output["duration_seconds"]
                    if "duration_seconds" not in variant_metadata and (
                        duration_seconds_presence is not None
                        and output_key in duration_seconds_presence
                    ):
                        variant_metadata["duration_seconds"] = duration_seconds_presence[
                            output_key
                        ]
                    media_type = str(output.get("media_type", "")).lower().split(";", 1)[0].strip()
                    if (
                        task_row
                        and task_row["capability"] == "generation.generate_speech"
                        and output.get("output_port") in {"audio", "speech"}
                        and media_type in {"audio/wav", "audio/x-wav"}
                        and "duration_seconds" not in variant_metadata
                        and not explicit_duration
                    ):
                        duration = ContentAddressedStore(self.cas_root).wav_duration(
                            output_digest, int(output["size"])
                        )
                        if duration is not None:
                            variant_metadata["duration_seconds"] = duration
                    thumbnail_descriptor = group.get("thumbnails", {}).get(output["digest"])
                    thumbnail = (
                        self._thumbnail_metadata_descriptor(thumbnail_descriptor, output["digest"])
                        if thumbnail_descriptor is not None else None
                    )
                    thumbnail_object_id, thumbnail_source_object_id, thumbnail_recipe_version = self._variant_thumbnail_columns(thumbnail)
                    self.conn.execute(
                        "INSERT INTO generation_variants(id, generation_id, object_id, variant_type, metadata_json, thumbnail_object_id, thumbnail_source_object_id, thumbnail_recipe_version, viewed_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
                        (
                            variant_id,
                            generation_id,
                            output_digest,
                            declaration["variant_key"],
                            canonical_json(variant_metadata),
                            thumbnail_object_id,
                            thumbnail_source_object_id,
                            thumbnail_recipe_version,
                            timestamp,
                        ),
                    )
                    association_overrides[key] = {
                        "generation_id": generation_id,
                        "variant_id": variant_id,
                        "selector": declaration["selector"],
                    }
                    variants.append({
                        "variant_id": variant_id,
                        "generation_id": generation_id,
                        "object_id": output["digest"],
                        "variant_key": declaration["variant_key"],
                        "ordinal": declaration["ordinal"],
                        "output_port": declaration["output_port"],
                    })
                if group["thumbnail"] is not None:
                    thumbnail_output = group["thumbnail"]["output"]
                    thumbnail_key = self._generation_publish_output_key(thumbnail_output)
                    prior_override = association_overrides.get(thumbnail_key)
                    if prior_override is None:
                        association_overrides[thumbnail_key] = {
                            "generation_id": generation_id,
                            "variant_id": None,
                            "selector": "thumbnail",
                        }
                    elif prior_override.get("generation_id") != generation_id:
                        # One content-addressed thumbnail may intentionally
                        # describe multiple primary sources. Its task/project
                        # custody remains authoritative, but the single
                        # association row cannot claim one Generation owner.
                        association_overrides[thumbnail_key] = {
                            "generation_id": None,
                            "variant_id": None,
                            "selector": "thumbnail",
                        }
                publications.append({
                    "group_key": group_key,
                    "generation_id": generation_id,
                    "variants": variants,
                    "missing_selectors": missing,
                })
            return {
                "effect_type": "generation.publish_v1",
                "publications": publications,
                "_association_overrides": association_overrides,
            }
        if kind == "generation.create_with_variant":
            plan = self._validate_settlement_effect(
                effect,
                project_id=project_id,
                result=result,
                input_object_ids=input_object_ids,
            )
            payload = effect["payload"]
            output = plan["creative_output"]
            output_digest = output["digest"].removeprefix("sha256:")
            generation_id = "generation-task-" + str(task_id)
            identity = {
                "generation_id": generation_id,
                "variant_type": payload["variant_type"],
                "output_name": payload["output_name"],
                "output_ordinal": payload["output_ordinal"],
                "output_digest": output["digest"],
                "task_id": str(task_id),
            }
            variant_id = "initial-" + hashlib.sha256(canonical_json(identity).encode()).hexdigest()
            timestamp = settled_at or now()
            generation_metadata = dict(payload["metadata"])
            params = generation_metadata.get("params", {})
            if not isinstance(params, dict):
                raise ValidationError("generation.create_with_variant metadata.params must be an object")
            params = dict(params)
            params["source_task_id"] = str(task_id)
            params["input_object_ids"] = list(input_object_ids or [])
            params["output_name"] = payload["output_name"]
            params.setdefault("content_type", "video" if "video" in payload["generation_type"].lower() else "image")
            generation_metadata["params"] = params
            generation_metadata["source_task_id"] = str(task_id)
            generation_metadata["input_object_ids"] = list(input_object_ids or [])
            generation_metadata["output_name"] = payload["output_name"]
            generation_metadata["output_ordinal"] = payload["output_ordinal"]
            generation_metadata["primary_policy"] = payload["primary_policy"]
            if plan["thumbnail"] is not None:
                generation_metadata["thumbnail"] = self._thumbnail_metadata_descriptor(
                    plan["thumbnail"], output["digest"]
                )
            self.conn.execute(
                "INSERT INTO generations(id, project_id, source_task_id, type, status, metadata_json, version, created_at, updated_at) VALUES (?, ?, ?, ?, 'completed', ?, 1, ?, ?)",
                (
                    generation_id,
                    str(project_id),
                    str(task_id),
                    payload["generation_type"],
                    canonical_json(generation_metadata),
                    timestamp,
                    timestamp,
                ),
            )
            variant_metadata = {
                "is_primary": True,
                "source_task_id": str(task_id),
                "input_object_ids": list(input_object_ids or []),
                "output_name": payload["output_name"],
                "output_ordinal": payload["output_ordinal"],
                "primary_policy": payload["primary_policy"],
                "media_type": output.get("media_type"),
                "size": output.get("size"),
            }
            thumbnail = (
                self._thumbnail_metadata_descriptor(plan["thumbnail"], output["digest"])
                if plan["thumbnail"] is not None else None
            )
            thumbnail_object_id, thumbnail_source_object_id, thumbnail_recipe_version = self._variant_thumbnail_columns(thumbnail)
            self.conn.execute(
                "INSERT INTO generation_variants(id, generation_id, object_id, variant_type, metadata_json, thumbnail_object_id, thumbnail_source_object_id, thumbnail_recipe_version, viewed_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
                (
                    variant_id,
                    generation_id,
                    output_digest,
                    payload["variant_type"],
                    canonical_json(variant_metadata),
                    thumbnail_object_id,
                    thumbnail_source_object_id,
                    thumbnail_recipe_version,
                    timestamp,
                ),
            )
            return {
                "variant_id": variant_id,
                "generation_id": generation_id,
                "object_id": output["digest"],
                "variant_type": payload["variant_type"],
                "metadata": variant_metadata,
                "created_at": timestamp,
            }
        if kind == "generation.thumbnail.attach":
            plan = self._validate_settlement_effect(
                effect,
                project_id=project_id,
                result=result,
                input_object_ids=input_object_ids,
            )
            generation = plan["generation"]
            descriptor = self._thumbnail_metadata_descriptor(
                plan["thumbnail"], plan["primary_source_object_id"]
            )
            metadata = json.loads(generation["metadata_json"])
            existing = metadata.get("thumbnail")
            self._validate_existing_generation_thumbnail(
                existing, generation_id=generation["id"]
            )
            changed = existing != descriptor
            timestamp = settled_at or now()
            if changed:
                metadata["thumbnail"] = descriptor
                updated = self.conn.execute(
                    "UPDATE generations SET metadata_json=?, version=version+1, updated_at=? "
                    "WHERE id=? AND project_id=? AND version=?",
                    (
                        canonical_json(metadata), timestamp, generation["id"],
                        str(project_id), int(effect["expected_version"]),
                    ),
                )
                if updated.rowcount != 1:
                    raise ConflictError("stale thumbnail attachment target generation version")
            return {
                "effect_type": "generation.thumbnail.attach",
                "generation_id": generation["id"],
                "thumbnail": descriptor,
                "changed": changed,
                "version": int(generation["version"]) + (1 if changed else 0),
            }
        if kind != "project.update":
            plan = self._validate_settlement_effect(
                effect,
                project_id=project_id,
                result=result,
                input_object_ids=input_object_ids,
            )
            payload = effect["payload"]
            output = plan["creative_output"]
            output_digest = output["digest"].removeprefix("sha256:")
            identity = {
                "generation_id": str(effect["target_id"]),
                "source_variant_id": payload["source_variant_id"],
                "source_object_id": payload["source_object_id"],
                "variant_type": payload["variant_type"],
                "output_name": payload["output_name"],
                "output_ordinal": payload["output_ordinal"],
                "output_digest": output["digest"],
                "task_id": str(task_id),
            }
            variant_id = "append-" + hashlib.sha256(canonical_json(identity).encode()).hexdigest()
            timestamp = settled_at or now()
            generation = self.conn.execute(
                "SELECT metadata_json FROM generations WHERE id=?", (str(effect["target_id"]),)
            ).fetchone()
            generation_metadata = json.loads(generation["metadata_json"])
            if plan["thumbnail"] is not None:
                self._validate_existing_generation_thumbnail(
                    generation_metadata.get("thumbnail"),
                    generation_id=str(effect["target_id"]),
                )
                generation_metadata["thumbnail"] = self._thumbnail_metadata_descriptor(
                    plan["thumbnail"], plan["primary_source_object_id"]
                )
            previous_primary = plan["primary_variant"]
            previous_primary_variant_id = previous_primary["id"]
            previous_primary_object_id = "sha256:" + previous_primary["object_id"]
            promote = payload["primary_policy"] == "promote"
            new_primary_variant_id = None
            new_primary_object_id = None
            if promote:
                new_primary_variant_id = variant_id
                new_primary_object_id = output["digest"]
            changed = self.conn.execute(
                "UPDATE generations SET metadata_json=?, version=version+1, updated_at=? WHERE id=? AND project_id=? AND version=?",
                (canonical_json(generation_metadata), timestamp, str(effect["target_id"]), str(project_id), int(effect["expected_version"])),
            )
            if changed.rowcount != 1:
                raise ConflictError("stale settlement effect target generation version")
            metadata = {
                "source_task_id": str(task_id),
                "source_variant_id": payload["source_variant_id"],
                "source_object_id": payload["source_object_id"],
                "output_name": payload["output_name"],
                "output_ordinal": payload["output_ordinal"],
                "primary_policy": payload["primary_policy"],
            }
            if promote:
                # Primary is represented on variant metadata for compatibility
                # with existing generation reads. Clear every explicit marker
                # before inserting the new one inside the same transaction.
                rows = self.conn.execute(
                    "SELECT id, metadata_json FROM generation_variants WHERE generation_id=?",
                    (str(effect["target_id"]),),
                ).fetchall()
                for row in rows:
                    variant_metadata = json.loads(row["metadata_json"])
                    if variant_metadata.get("is_primary") is True:
                        variant_metadata["is_primary"] = False
                        self.conn.execute(
                            "UPDATE generation_variants SET metadata_json=? WHERE id=?",
                            (canonical_json(variant_metadata), row["id"]),
                        )
                metadata["is_primary"] = True
            thumbnail = (
                self._thumbnail_metadata_descriptor(plan["variant_thumbnail"], output["digest"])
                if plan["variant_thumbnail"] is not None else None
            )
            thumbnail_object_id, thumbnail_source_object_id, thumbnail_recipe_version = self._variant_thumbnail_columns(thumbnail)
            try:
                self.conn.execute(
                    "INSERT INTO generation_variants(id, generation_id, object_id, variant_type, metadata_json, thumbnail_object_id, thumbnail_source_object_id, thumbnail_recipe_version, viewed_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
                    (
                        variant_id, str(effect["target_id"]), output_digest, payload["variant_type"],
                        canonical_json(metadata), thumbnail_object_id,
                        thumbnail_source_object_id, thumbnail_recipe_version, timestamp,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ConflictError(
                    "generation variant append conflicts with an existing variant",
                    details={"variant_id": variant_id},
                ) from exc
            return {
                "variant_id": variant_id,
                "generation_id": str(effect["target_id"]),
                "object_id": output["digest"],
                "variant_type": payload["variant_type"],
                "metadata": metadata,
                "created_at": timestamp,
                "previous_primary_variant_id": previous_primary_variant_id,
                "new_primary_variant_id": new_primary_variant_id or previous_primary_variant_id,
                "previous_primary_object_id": previous_primary_object_id,
                "new_primary_object_id": new_primary_object_id or previous_primary_object_id,
            }
        target = effect.get("target_id")
        current = self._project(str(target))
        payload = effect.get("payload") or {}
        if not isinstance(payload, dict):
            raise ValidationError("project.update payload must be an object")
        name = payload.get("name", current["name"])
        metadata = payload.get("metadata", current["metadata"])
        if not name:
            raise ValidationError("project name is required")
        changed = self.conn.execute("UPDATE projects SET name=?, metadata_json=?, version=version+1, updated_at=? WHERE id=? AND version=?", (name, canonical_json(metadata), now(), current["id"], int(effect["expected_version"])))
        if changed.rowcount != 1:
            raise ConflictError("stale settlement effect target version")

    def _validated_manifest_digest(self, result, *, project_id=None):
        """Validate an optional managed-manifest reference before publication."""
        reference = result.get("manifest_ref") if isinstance(result, dict) else None
        if reference is None:
            return None
        if not isinstance(reference, dict):
            raise ValidationError("manifest_ref must be an object")
        unknown = set(reference) - {"object_id", "digest", "size"}
        if unknown:
            raise ValidationError("manifest_ref contains unsupported fields", details={"fields": sorted(unknown)})
        object_id = reference.get("object_id", reference.get("digest"))
        if not isinstance(object_id, str) or not OBJECT_ID_RE.fullmatch(object_id) or not object_id.startswith("sha256:"):
            raise ValidationError("manifest_ref requires a canonical sha256 object_id")
        if "object_id" in reference and "digest" in reference and reference["object_id"] != reference["digest"]:
            raise ConflictError("manifest_ref object_id and digest differ")
        digest = object_id.removeprefix("sha256:")
        size = reference.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValidationError("manifest_ref size must be a non-negative integer")
        matching_output = next(
            (output for output in result.get("outputs", [])
             if isinstance(output, dict) and output.get("digest") == object_id),
            None,
        )
        if matching_output is not None:
            if matching_output.get("kind") != "object" or matching_output.get("durability", "durable") != "durable":
                raise ValidationError("manifest_ref must identify a durable object")
            if int(matching_output["size"]) != size:
                raise ConflictError("manifest_ref size does not match settled output")
        else:
            row = self.conn.execute("SELECT size FROM objects WHERE digest=?", (digest,)).fetchone()
            if not row or int(row["size"]) != size:
                raise ConflictError("manifest_ref is not a verified managed object")
            if project_id and not self.conn.execute(
                "SELECT 1 FROM project_objects WHERE project_id=? AND digest=?",
                (project_id, digest),
            ).fetchone():
                raise ConflictError("manifest_ref is outside the task project")
        return digest

    def _managed_output_value(self, row):
        value = dict(row)
        for field in ("producer_json", "provenance_json", "regeneration_json", "coverage_json"):
            value[field.removesuffix("_json")] = json.loads(value[field]) if value[field] is not None else None
            value.pop(field)
        value["object_id"] = "sha256:" + value.pop("object_digest")
        value["digest"] = value["object_id"]
        if value.get("manifest_digest"):
            value["manifest_ref"] = "sha256:" + value.pop("manifest_digest")
        else:
            value.pop("manifest_digest", None)
            value["manifest_ref"] = None
        value["selector"] = {"group_key": value["group_key"], "variant_key": value["variant_key"]}
        value["lifecycle"] = {
            "state": value["state"], "version": int(value["version"]),
            "expires_at": value["expires_at"], "pinned_at": value["pinned_at"],
            "lease_id": value.get("lease_id"), "lease_owner": value.get("lease_owner"),
            "lease_expires_at": value.get("lease_expires_at"),
            "updated_at": value["lifecycle_updated_at"],
        }
        return value

    @staticmethod
    def _managed_output_select():
        return (
            "SELECT a.*, t.run_id AS run_id, l.state, l.version, l.expires_at, l.pinned_at, "
            "l.lease_id, l.lease_owner, l.lease_expires_at, l.updated_at AS lifecycle_updated_at "
            "FROM managed_output_associations a "
            "JOIN managed_output_lifecycle l ON l.association_id=a.association_id "
            "JOIN tasks t ON t.id=a.task_id "
        )

    def _associate_managed_outputs(
        self,
        result,
        *,
        task_id,
        attempt_id,
        project_id,
        applied_effect=None,
        created_at=None,
    ):
        """Persist immutable output identity and initial Runtime lifecycle atomically."""
        timestamp = created_at or now()
        manifest_digest = self._validated_manifest_digest(result, project_id=project_id)
        if manifest_digest is None:
            manifest_output = next(
                (output for output in result.get("outputs", [])
                 if isinstance(output, dict) and output.get("role") == "manifest"),
                None,
            )
            if manifest_output is not None:
                manifest_digest = str(manifest_output["digest"]).removeprefix("sha256:")
        associations = []
        publish_overrides = {}
        if isinstance(applied_effect, dict) and applied_effect.get("effect_type") == "generation.publish_v1":
            publish_overrides = applied_effect.get("_association_overrides") or {}
        for output in result.get("outputs", []):
            if not isinstance(output, dict) or output.get("kind") != "object":
                continue
            digest = str(output["digest"]).removeprefix("sha256:")
            output_port = output.get("output_port", output.get("name", "output"))
            group_key = output.get("group_key", "default")
            variant_key = output.get("variant_key", str(output.get("ordinal", 0)))
            ordinal = int(output.get("ordinal", 0))
            publish_key = (output_port, group_key, variant_key, ordinal)
            if isinstance(applied_effect, dict) and applied_effect.get("effect_type") == "generation.publish_v1":
                publish_override = publish_overrides.get(publish_key) or {}
                generation_id = publish_override.get("generation_id")
            elif isinstance(applied_effect, dict):
                publish_override = {}
                generation_id = applied_effect.get("generation_id")
            else:
                # Producer-supplied generation IDs are never authoritative;
                # generic managed outputs stay outside the generation domain.
                publish_override = {}
                generation_id = None
            role = output.get("role") or "output"
            durability = output.get("durability", "durable")
            retention_seconds = output.get("retention_seconds")
            output_expires_at = None
            if retention_seconds is not None:
                if durability != "temporary":
                    raise ValidationError("only temporary outputs can carry retention_seconds", details={"field": "retention_seconds"})
                if (
                    isinstance(retention_seconds, bool)
                    or not isinstance(retention_seconds, int)
                    or retention_seconds <= 0
                    or retention_seconds > MAX_OUTPUT_RETENTION_SECONDS
                ):
                    raise ValidationError(
                        f"output retention_seconds must be a positive integer no greater than {MAX_OUTPUT_RETENTION_SECONDS}",
                        details={"field": "retention_seconds", "maximum": MAX_OUTPUT_RETENTION_SECONDS},
                    )
                try:
                    output_expires_at = (
                        datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
                        + timedelta(seconds=retention_seconds)
                    ).isoformat(timespec="milliseconds")
                except OverflowError as error:
                    raise ValidationError(
                        "output retention_seconds puts the retention deadline out of range",
                        details={"field": "retention_seconds", "maximum": MAX_OUTPUT_RETENTION_SECONDS},
                    ) from error
            if role == "log" and output_port == "logs" and durability == "durable" and group_key == "default":
                # Default job-log selectors repeat on every owner retry. Scope
                # new associations to the fenced attempt without changing the
                # immutable fields or replacing an earlier attempt's logs.
                # An existing pre-fix association keeps its identity on replay;
                # a non-log collision still reaches the immutable-output guard.
                legacy = self.conn.execute(
                    "SELECT attempt_id, role, durability FROM managed_output_associations "
                    "WHERE task_id=? AND output_port=? AND group_key=? AND ordinal=? AND variant_key=?",
                    (str(task_id), output_port, group_key, ordinal, variant_key),
                ).fetchone()
                if legacy is None or (
                    legacy["role"] == "log" and legacy["durability"] == "durable"
                    and legacy["attempt_id"] != str(attempt_id)
                ):
                    group_key = f"log-attempt:{attempt_id}"
            producer = dict(output.get("producer") or {})
            provenance = dict(output.get("provenance") or {})
            if publish_override.get("selector") is not None:
                # The managed association schema already has an extensible
                # provenance object; retain GEN's selector label there rather
                # than adding a second association column.
                provenance["selector"] = publish_override["selector"]
            task_row = self.conn.execute("SELECT capability FROM tasks WHERE id=?", (str(task_id),)).fetchone()
            attempt_row = self.conn.execute(
                "SELECT executor_id, fence, runtime_epoch FROM attempts WHERE id=?",
                (str(attempt_id),),
            ).fetchone()
            if task_row:
                producer.setdefault("capability_id", task_row["capability"])
            # These fields are Runtime-owned custody facts.  A child may
            # report observations, but it cannot forge the task/attempt that
            # owns the committed association.
            provenance["task_id"] = str(task_id)
            provenance["attempt_id"] = str(attempt_id)
            if task_row:
                provenance["capability_id"] = task_row["capability"]
            if attempt_row:
                provenance["executor_id"] = attempt_row["executor_id"]
                provenance["fence"] = int(attempt_row["fence"])
                provenance["runtime_epoch"] = int(attempt_row["runtime_epoch"])
            else:
                provenance["runtime_epoch"] = self._current_runtime_epoch()
            identity = {
                "task_id": str(task_id), "output_port": output_port,
                "group_key": group_key, "generation_id": generation_id,
                "variant_key": variant_key, "ordinal": ordinal,
            }
            association_id = "managed-output-" + hashlib.sha256(
                canonical_json(identity).encode()
            ).hexdigest()
            immutable = {
                "task_id": str(task_id),
                "attempt_id": str(attempt_id),
                "project_id": project_id,
                "output_port": output_port,
                "group_key": group_key,
                "generation_id": generation_id,
                "variant_key": variant_key,
                "object_digest": digest,
                "manifest_digest": manifest_digest,
                "size": int(output["size"]),
                "filename": output.get("filename", output.get("name", "output")),
                "media_type": output.get("media_type", "application/octet-stream"),
                "ordinal": ordinal,
                "role": role,
                "producer_json": canonical_json(producer),
                "provenance_json": canonical_json(provenance),
                "durability": durability,
                "regeneration_json": canonical_json(output["regeneration"]) if output.get("regeneration") is not None else None,
                "coverage_json": canonical_json(output["coverage"]) if output.get("coverage") is not None else None,
            }
            output_identity = (
                immutable["task_id"], immutable["output_port"], immutable["group_key"],
                immutable["ordinal"], immutable["variant_key"],
            )
            existing = self.conn.execute(
                "SELECT * FROM managed_output_associations "
                "WHERE task_id=? AND output_port=? AND group_key=? AND ordinal=? AND variant_key=?",
                output_identity,
            ).fetchone()
            if existing is None:
                self.conn.execute(
                    "INSERT OR IGNORE INTO managed_output_associations("
                    "association_id, task_id, attempt_id, project_id, output_port, group_key, "
                    "generation_id, variant_key, object_digest, manifest_digest, size, filename, "
                    "media_type, ordinal, role, producer_json, provenance_json, durability, "
                    "regeneration_json, coverage_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        association_id, immutable["task_id"], immutable["attempt_id"], immutable["project_id"],
                        immutable["output_port"], immutable["group_key"], immutable["generation_id"],
                        immutable["variant_key"], immutable["object_digest"], immutable["manifest_digest"],
                        immutable["size"], immutable["filename"], immutable["media_type"], immutable["ordinal"],
                        immutable["role"], immutable["producer_json"], immutable["provenance_json"],
                        immutable["durability"], immutable["regeneration_json"], immutable["coverage_json"], timestamp,
                    ),
                )
                existing = self.conn.execute(
                    "SELECT * FROM managed_output_associations "
                    "WHERE task_id=? AND output_port=? AND group_key=? AND ordinal=? AND variant_key=?",
                    output_identity,
                ).fetchone()
            if existing is None:
                raise ConflictError("managed output association was not recorded")
            changed = [field for field, value in immutable.items() if existing[field] != value]
            if changed:
                raise ConflictError(
                    "managed output association conflicts with existing immutable output",
                    details={"association_id": existing["association_id"], "fields": changed},
                )
            association_id = existing["association_id"]
            lifecycle_state = "temporary" if durability == "temporary" else "available"
            self.conn.execute(
                "INSERT OR IGNORE INTO managed_output_lifecycle(association_id, state, version, expires_at, pinned_at, lease_id, lease_owner, lease_expires_at, updated_at, created_at) VALUES (?, ?, 1, ?, NULL, NULL, NULL, NULL, ?, ?)",
                (association_id, lifecycle_state, output_expires_at, timestamp, timestamp),
            )
            row = self.conn.execute(
                self._managed_output_select() +
                "WHERE a.association_id=?",
                (association_id,),
            ).fetchone()
            associations.append(self._managed_output_value(row))
        return associations

    def recoverable_snapshots(self, *, parent_attempt_id=None, attempt_id=None, output_port=None):
        """Read committed revisions; cancellation never removes quota history."""
        clauses = ["a.role='recoverable_snapshot'"]
        args = []
        for key, value in (("json_extract(a.provenance_json, '$.parent_attempt_id')", parent_attempt_id),
                           ("a.attempt_id", attempt_id), ("a.output_port", output_port)):
            if value is not None:
                clauses.append(key + "=?")
                args.append(value)
        rows = self.conn.execute(self._managed_output_select() + "WHERE " + " AND ".join(clauses), args).fetchall()
        return [self._managed_output_value(row) for row in rows]

    def list_managed_outputs(self, task_id):
        with self._mutex:
            rows = self.conn.execute(
                self._managed_output_select() +
                "WHERE a.task_id=? ORDER BY a.created_at, a.association_id",
                (str(task_id),),
            ).fetchall()
            return [self._managed_output_value(row) for row in rows]

    def get_managed_output(self, association_id):
        with self._mutex:
            row = self.conn.execute(
                self._managed_output_select() + "WHERE a.association_id=?",
                (str(association_id),),
            ).fetchone()
        if not row:
            raise NotFoundError("managed output not found")
        return self._managed_output_value(row)

    def update_managed_output_lifecycle(
        self, association_id, operation, *, expected_version, lease_id=None,
        lease_owner=None, lease_seconds=None,
    ):
        """Apply one Runtime-owned lifecycle transition in the caller's transaction."""
        row = self.conn.execute(
            self._managed_output_select() + "WHERE a.association_id=?",
            (str(association_id),),
        ).fetchone()
        if not row:
            raise NotFoundError("managed output not found")
        try:
            expected = int(expected_version)
        except (TypeError, ValueError) as exc:
            raise ValidationError("managed output expected_version must be a positive integer") from exc
        if expected < 1:
            raise ValidationError("managed output expected_version must be a positive integer")
        actual = int(row["version"])
        if expected != actual:
            raise ConflictError(
                "managed output lifecycle version conflict",
                details={"expected": expected, "actual": actual},
            )
        if operation not in {"lease", "release", "pin", "unpin", "expire", "reclaim", "promote"}:
            raise ValidationError("unsupported managed output lifecycle operation")

        state = row["state"]
        pinned_at = row["pinned_at"]
        current_lease_id = row["lease_id"]
        current_lease_owner = row["lease_owner"]
        current_lease_expires = row["lease_expires_at"]
        timestamp = now()
        active_lease = bool(current_lease_id and current_lease_expires and current_lease_expires > timestamp)
        next_state = state
        next_expires = row["expires_at"]
        next_lease_id = current_lease_id
        next_lease_owner = current_lease_owner
        next_lease_expires = current_lease_expires
        if operation == "lease":
            if state in {"expired", "reclaimed"}:
                raise ConflictError("managed output is not leaseable", details={"state": state})
            if active_lease and lease_id and str(lease_id) != str(current_lease_id):
                raise ConflictError("managed output lease is held by another owner")
            if lease_seconds is None:
                raise ValidationError("managed output lease_seconds is required")
            if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or lease_seconds <= 0:
                raise ValidationError("managed output lease_seconds must be a positive integer")
            next_lease_id = str(lease_id or current_lease_id or "managed-lease-" + new_id())
            next_lease_owner = str(lease_owner or current_lease_owner or "managed-output-client")
            next_lease_expires = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat(timespec="milliseconds")
        elif operation == "release":
            if active_lease and lease_id and str(lease_id) != str(current_lease_id):
                raise ConflictError("managed output lease does not belong to caller")
            next_lease_id = next_lease_owner = next_lease_expires = None
        elif operation == "pin":
            if state in {"expired", "reclaimed"}:
                raise ConflictError("managed output cannot be pinned", details={"state": state})
            pinned_at = pinned_at or timestamp
        elif operation == "unpin":
            pinned_at = None
        elif operation == "expire":
            if state != "temporary":
                raise ConflictError("only temporary managed outputs can expire", details={"state": state})
            if pinned_at or active_lease:
                raise ConflictError("managed output is protected from expiry")
            next_state = "expired"
            next_expires = next_expires or timestamp
        elif operation == "reclaim":
            if state != "expired":
                raise ConflictError("only expired managed outputs can be reclaimed", details={"state": state})
            if pinned_at or active_lease:
                raise ConflictError("managed output is protected from reclaim")
            next_state = "reclaimed"
            next_lease_id = next_lease_owner = next_lease_expires = None
        elif operation == "promote":
            if state not in {"available", "temporary"}:
                raise ConflictError("managed output cannot be promoted", details={"state": state})
            if row["project_id"] is None:
                raise ConflictError("managed output promotion requires a project association")
            self.conn.execute(
                "INSERT OR IGNORE INTO project_objects(project_id, digest, relation, created_at) VALUES (?, ?, 'promoted', ?)",
                (row["project_id"], row["object_digest"], timestamp),
            )
            next_state = "promoted"
            next_expires = None
            next_lease_id = next_lease_owner = next_lease_expires = None
        changed = self.conn.execute(
            "UPDATE managed_output_lifecycle SET state=?, version=?, expires_at=?, pinned_at=?, lease_id=?, lease_owner=?, lease_expires_at=?, updated_at=? WHERE association_id=? AND version=?",
            (
                next_state, actual + 1, next_expires, pinned_at, next_lease_id,
                next_lease_owner, next_lease_expires, timestamp, str(association_id), actual,
            ),
        )
        if changed.rowcount != 1:
            raise ConflictError("managed output lifecycle changed during update")
        return self.get_managed_output(association_id)

    def _settle_attempt(
        self,
        task_id,
        lease_token,
        result,
        *,
        effect=None,
        fence=None,
        attempt_id,
        duration_seconds_presence=None,
        publish=None,
        record=None,
        verification_receipt=None,
    ):
        with self._mutex:
            self.reap_overdue_leases()
            task = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if not task:
                raise NotFoundError("task not found")
            if task["status"] != "running" or task["lease_token"] != lease_token:
                raise LeaseError("attempt lease is stale or already settled")
            if fence is not None and int(fence) != int(task["lease_fence"] or 0):
                raise LeaseError("attempt fence is stale", details={"expected": task["lease_fence"], "actual": fence})
            if self._task_lifetime_failure(task, datetime.now(timezone.utc)):
                raise LeaseError("task absolute deadline has expired")
            if task["lease_expires_at"]:
                try:
                    if datetime.fromisoformat(task["lease_expires_at"]) <= datetime.now(timezone.utc):
                        raise LeaseError("attempt lease has expired")
                except ValueError as exc:
                    raise LeaseError("attempt lease deadline is invalid") from exc
            declared = json.loads(task["expected_effect_json"]) if task["expected_effect_json"] else None
            task_spec = self._spec(task)
            input_object_ids = task_spec.get("input_object_ids", [])
            if effect is not None and declared != effect:
                raise ValidationError("settlement effect was not predeclared", details={"declared": declared})
            if declared is not None and effect is None:
                raise ValidationError("declared settlement effect is required")
            run = self.conn.execute("SELECT project_id FROM runs WHERE id=?", (task["run_id"],)).fetchone()
            task_project_id = run["project_id"] if run else None
            if effect is not None and effect.get("effect_type") == "generation.publish_v1" and not task_project_id:
                raise ConflictError("generation.publish_v1 requires a project-scoped task")
            with self._transaction():
                timestamp = now()
                # The service stages output bytes before entering this fenced
                # transaction.  Publication and object/project metadata are
                # performed only after all lease/effect checks succeeded.
                self.assert_delegated_children_completed(task_id, attempt_id)
                if effect is not None:
                    self._validate_settlement_effect(
                        effect,
                        project_id=task_project_id,
                        result=result,
                        input_object_ids=input_object_ids,
                    )
                self._validated_manifest_digest(result, project_id=task_project_id)
                applied_effect = None
                append_effect = effect is not None and effect.get("effect_type") in {
                    "generation.variant.append",
                    "generation.create_with_variant",
                    "generation.publish_v1",
                    "generation.thumbnail.attach",
                }
                if publish is not None:
                    if append_effect:
                        # Variant rows reference CAS objects.  Publish first
                        # inside this transaction, then append the variant;
                        # rollback plus staged cleanup removes all new bytes
                        # if the append or receipt fails. project.update keeps
                        # its historical effect-before-publication ordering.
                        publish()
                if effect is not None:
                    applied_effect = self._apply_settlement_effect(
                        effect,
                        project_id=task_project_id,
                        result=result,
                        task_id=task_id,
                        input_object_ids=input_object_ids,
                        settled_at=timestamp,
                        attempt_id=attempt_id,
                        duration_seconds_presence=duration_seconds_presence,
                    )
                if publish is not None and not append_effect:
                    publish()
                if verification_receipt is not None:
                    receipt = verification_receipt(timestamp)
                    if receipt is not None:
                        task_spec["candidate_verification_receipt"] = receipt
                        self.conn.execute("UPDATE tasks SET spec_digest=? WHERE id=?",
                                          (self._store_spec(task_spec), task_id))
                if applied_effect is not None:
                    if effect.get("effect_type") == "generation.publish_v1":
                        result["generation_publish_v1"] = {
                            key: value
                            for key, value in applied_effect.items()
                            if not key.startswith("_")
                        }
                    elif effect.get("effect_type") == "generation.thumbnail.attach":
                        result["generation_thumbnail"] = applied_effect
                    else:
                        result["generation_variant"] = applied_effect
                managed_outputs = self._associate_managed_outputs(
                    result,
                    task_id=task_id,
                    attempt_id=attempt_id,
                    project_id=task_project_id,
                    applied_effect=applied_effect,
                    created_at=timestamp,
                )
                if self._task_lifetime_failure(task, datetime.now(timezone.utc)):
                    raise LeaseError("task absolute deadline has expired")
                self.conn.execute("UPDATE tasks SET status='completed', result_json=?, lease_expires_at=NULL, waiting_reason=NULL, updated_at=? WHERE id=?", (canonical_json(result), timestamp, task_id))
                self.conn.execute("UPDATE runs SET status='completed', updated_at=? WHERE id=?", (timestamp, task["run_id"]))
                self.conn.execute("UPDATE attempts SET settled=1 WHERE id=? AND settled=0", (attempt_id,))
                self._release_reservations(task_id, lease_token, released_at=timestamp)
                self.release_execution_attempt(task_id)
                event_id = self._append_event(
                    task["run_id"], task_id, "task.completed",
                    {"result": result, "effect": effect, "objects": result.get("outputs", [])},
                    created_at=timestamp,
                )
                continuation_event_ids = self._refresh_continuations_for_predecessor(task_id)
                value = self.get_task(task_id)
                if record is not None:
                    record(
                        value,
                        event_ids=[event_id, *continuation_event_ids],
                        primary_stream_id=task["run_id"],
                        resulting_stream_seq=None,
                        created_at=timestamp,
                    )
                return value

    def heartbeat_task(self, task_id, lease_token, *, fence=None, lease_seconds=LEASE_SECONDS, record=None):
        if int(lease_seconds) <= 0:
            raise ValidationError("lease_seconds must be positive")
        with self._mutex:
            self.reap_overdue_leases()
            task = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if not task:
                raise NotFoundError("task not found")
            if task["status"] != "running" or task["lease_token"] != lease_token:
                raise LeaseError("attempt lease is stale or already settled")
            if fence is not None and int(fence) != int(task["lease_fence"] or 0):
                raise LeaseError("attempt fence is stale", details={"expected": task["lease_fence"], "actual": fence})
            try:
                if task["lease_expires_at"] and datetime.fromisoformat(task["lease_expires_at"]) <= datetime.now(timezone.utc):
                    raise LeaseError("attempt lease has expired", details={"lease_expires_at": task["lease_expires_at"]})
            except ValueError as exc:
                raise LeaseError("attempt lease deadline is invalid") from exc
            deadline = self._task_lease_deadline(task, int(lease_seconds)).isoformat(timespec="milliseconds")
            with self._transaction():
                self.conn.execute("UPDATE tasks SET lease_expires_at=?, updated_at=? WHERE id=?", (deadline, now(), task_id))
                self.conn.execute("UPDATE reservations SET lease_expires_at=? WHERE task_id=? AND lease_token=? AND released_at IS NULL", (deadline, task_id, lease_token))
                timestamp = now()
                self.conn.execute("UPDATE executors SET last_seen_at=? WHERE id=?", (timestamp, task["executor_id"]))
                self._record_executor_seen(task["executor_id"], timestamp, task["runtime_epoch"])
                value = self.get_task(task_id)
                if record is not None:
                    record(value)
                return value

    def _owned_cancellation_rows(self, executor_id):
        """Account for the complete outstanding actor set, not just tasks."""
        queries = (
            "SELECT id AS task_id FROM tasks WHERE executor_id=? AND status IN ('running','cancel_requested')",
            "SELECT task_id FROM attempts WHERE executor_id=? AND settled=0",
            "SELECT task_id FROM reservations WHERE executor_id=? AND released_at IS NULL",
            "SELECT task_id FROM execution_bindings WHERE executor_id=? AND status IN ('claimed','stale')",
        )
        return {row["task_id"] for query in queries for row in self.conn.execute(query, (executor_id,))}

    def _capture_owned_local_cancellations(self, executor_id, placement, *, owner_confirmed=False, task_ids=None):
        """Capture exact cancellation authority before the owner fences claims.

        Normal relinquish requires a live lease. The explicit owner-confirmed
        branch permits an expired, older-epoch attempt only after the daemon
        rechecks its stuck observation against the exact attempt and binding.
        Neither branch supplies stop proof or mutates task state.
        """
        epoch = self._current_runtime_epoch()
        entries = []
        for task_id in sorted(task_ids if task_ids is not None else self._owned_cancellation_rows(executor_id)):
            row = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if not row:
                raise ConflictError("owned cancellation task disappeared")
            task = dict(row)
            if owner_confirmed:
                epoch = int(task["runtime_epoch"])
            attempt = self.conn.execute("SELECT * FROM attempts WHERE id=?", (task["attempt_id"],)).fetchone()
            binding = self.execution_binding(task_id)
            if (task["status"] != "cancel_requested" or task["waiting_reason"] != "provider_state_unknown"
                    or not attempt or attempt["settled"] or not binding or binding["status"] != "stale"
                    or task["executor_id"] != executor_id or int(task["runtime_epoch"]) != epoch
                    or any(attempt[key] != value for key, value in {
                        "task_id": task_id, "executor_id": executor_id, "lease_id": task["lease_token"],
                        "fence": task["lease_fence"], "runtime_epoch": epoch}.items())
                    or any(binding.get(key) != value for key, value in {
                        "attempt_id": attempt["id"], "lease_id": attempt["lease_id"],
                        "fence": attempt["fence"], "executor_id": executor_id, "runtime_epoch": epoch,
                        "actual_target": placement.get("actual"),
                        "executor_incarnation": placement.get("executor_incarnation"),
                        "verification": placement.get("verification")}.items())
                    or (placement.get("verification") or {}).get("verified") is not True):
                raise ConflictError("owned relinquish has unaccounted or foreign active work")
            for deadline in (task["lease_expires_at"], attempt["lease_expires_at"]):
                try:
                    live = deadline and datetime.fromisoformat(deadline) > datetime.now(timezone.utc)
                except (ValueError, TypeError):
                    live = False
                if not live and not owner_confirmed:
                    raise ConflictError("owned cancellation lease was not live at capture")
            reservations = [dict(row) for row in self.conn.execute(
                "SELECT * FROM reservations WHERE task_id=? AND released_at IS NULL ORDER BY resource_key", (task_id,))]
            if any(any(row[key] != value for key, value in {
                    "executor_id": executor_id, "lease_token": attempt["lease_id"],
                    "fence": attempt["fence"], "runtime_epoch": epoch}.items()) for row in reservations):
                raise ConflictError("owned cancellation reservation identity differs")
            if self.conn.execute("SELECT COUNT(*) FROM attempts WHERE task_id=? AND settled=0", (task_id,)).fetchone()[0] != 1:
                raise ConflictError("owned cancellation has another unsettled attempt")
            run = self.conn.execute("SELECT * FROM runs WHERE id=?", (task["run_id"],)).fetchone()
            if not run:
                raise ConflictError("owned cancellation run disappeared")
            entries.append({"task": {key: value for key, value in task.items()
                                     if key not in {"status", "waiting_reason", "lease_expires_at", "updated_at"}},
                "run": {key: value for key, value in dict(run).items() if key not in {"status", "updated_at"}},
                "attempt": {key: value for key, value in dict(attempt).items() if key not in {"settled", "lease_expires_at"}},
                "lease_expires_at": task["lease_expires_at"],
                "binding": {key: value for key, value in binding.items() if key not in {"status", "updated_at"}},
                "reservations": [{key: value for key, value in row.items() if key not in {"released_at", "lease_expires_at"}}
                                 for row in reservations]})
        return {"realm_id": self.realm["id"], "executor_id": executor_id,
                "runtime_epoch": epoch, "placement": copy.deepcopy(placement), "entries": entries,
                **({'task_ids': sorted(task_ids)} if task_ids is not None else {})}

    def _validate_owned_local_cancellations(self, captured, stop_proof):
        """Check captured identity without recapturing or extending lease authority.

        The daemon holds the store mutex before stop; finalization repeats this
        check inside its atomic transaction after the durable positive stop.
        """
        proof_digest = "sha256:" + hashlib.sha256(canonical_json(stop_proof).encode()).hexdigest()
        if captured.get("realm_id") != self.realm["id"]:
            raise ConflictError("owned cancellation realm differs")
        entries = captured["entries"]
        ids = {entry["task"]["id"] for entry in entries}
        if (len(ids) != len(entries)
                or (set(captured['task_ids']) != ids if 'task_ids' in captured
                    else self._owned_cancellation_rows(captured["executor_id"]) - ids)):
            raise ConflictError("owned cancellation set has additional work")
        phases = []
        for entry in entries:
            saved = entry["task"]
            task = self.conn.execute("SELECT * FROM tasks WHERE id=?", (saved["id"],)).fetchone()
            attempt = self.conn.execute("SELECT * FROM attempts WHERE id=?", (entry["attempt"]["id"],)).fetchone()
            binding = self.execution_binding(saved["id"])
            events = [json.loads(row[0]) for row in self.conn.execute(
                "SELECT payload_json FROM events WHERE task_id=? AND kind='task.cancelled'", (saved["id"],))]
            replay = any(value == {"attempt_id": saved["attempt_id"], "owned_local_stop_proof": proof_digest}
                         for value in events)
            run = self.conn.execute("SELECT * FROM runs WHERE id=?", (saved["run_id"],)).fetchone()
            if not task or not attempt or not binding or not run:
                raise ConflictError("owned cancellation identity disappeared")
            if {key: value for key, value in dict(run).items() if key not in {"status", "updated_at"}} != entry["run"]:
                raise ConflictError("owned cancellation run identity changed")
            expected_task = dict(saved)
            if replay:
                expected_task.update(executor_id=None, attempt_id=None, lease_token=None)
                if stop_proof.get('kind') == 'owner_confirmed_stopped':
                    expected_task['result_json'] = canonical_json({**json.loads(saved['result_json'] or '{}'),
                        'error': {'code': 'cancelled'}, 'owner_stop_assertion': stop_proof['assertions'][saved['id']]})
            if (any(task[key] != value for key, value in expected_task.items())
                    or any(attempt[key] != value for key, value in entry["attempt"].items())
                    or {key: value for key, value in binding.items() if key not in {"status", "updated_at"}} != entry["binding"]
                    or task["status"] != ("cancelled" if replay else "cancel_requested")
                    or attempt["settled"] != int(replay)
                    or binding["status"] != ("released" if replay else "stale")):
                raise ConflictError("owned cancellation identity changed during cleanup")
            if not replay and task["waiting_reason"] != "provider_state_unknown":
                raise ConflictError("owned cancellation request changed")
            if not replay and task["lease_expires_at"] is None:
                # Startup clears a deadline only while retaining this
                # exact interrupted external attempt. Require that event.
                recovered = [json.loads(row[0]) for row in self.conn.execute(
                    "SELECT payload_json FROM events WHERE task_id=? AND kind='task.runtime_recovered'", (saved["id"],))]
                if not any(value.get("attempt_id") == saved["attempt_id"]
                           and value.get("stale_fence") == saved["lease_fence"]
                           and value.get("recovery") == "provider_state_unknown"
                           and value.get("previous_runtime_epoch") == captured["runtime_epoch"]
                           for value in recovered):
                    raise ConflictError("owned cancellation has no evidenced restart")
            unsettled = [row[0] for row in self.conn.execute(
                "SELECT id FROM attempts WHERE task_id=? AND settled=0", (saved["id"],))]
            if unsettled != ([] if replay else [saved["attempt_id"]]):
                raise ConflictError("owned cancellation has another unsettled attempt")
            reservations = [dict(row) for row in self.conn.execute(
                "SELECT * FROM reservations WHERE task_id=? ORDER BY resource_key", (saved["id"],))]
            current = [{key: value for key, value in row.items() if key not in {"released_at", "lease_expires_at"}}
                       for row in reservations if row["lease_token"] == saved["lease_token"]]
            if (any(row["released_at"] is None and row["lease_token"] != saved["lease_token"]
                    for row in reservations) or current != entry["reservations"] or any(
                    bool(row["released_at"]) != replay for row in reservations
                    if row["lease_token"] == saved["lease_token"])):
                raise ConflictError("owned cancellation reservations changed")
            phases.append(replay)
        if any(phases) and not all(phases):
            raise ConflictError("owned cancellation set was only partially finalized")
        return entries, bool(phases) and all(phases)

    def _finalize_owned_local_cancellations(self, captured, stop_proof):
        """Atomically finalize the whole set after the daemon's durable stop."""
        proof_digest = "sha256:" + hashlib.sha256(canonical_json(stop_proof).encode()).hexdigest()
        with self._mutex, self._transaction():
            entries, replay = self._validate_owned_local_cancellations(captured, stop_proof)
            if replay:
                return
            timestamp = now()
            for entry in entries:
                task = entry["task"]
                self.conn.execute("UPDATE attempts SET settled=1 WHERE id=? AND settled=0", (task["attempt_id"],))
                self._release_reservations(task["id"], task["lease_token"])
                updated = self.conn.execute(
                    "UPDATE execution_bindings SET status='released', updated_at=? WHERE task_id=? AND binding_id=? AND attempt_id=? AND status='stale'",
                    (timestamp, task["id"], entry["binding"]["binding_id"], task["attempt_id"]))
                if updated.rowcount != 1:
                    raise ConflictError("owned cancellation placement changed")
                self.conn.execute("UPDATE tasks SET status='cancelled', lease_token=NULL, executor_id=NULL, attempt_id=NULL, lease_expires_at=NULL, waiting_reason=NULL, updated_at=? WHERE id=?", (timestamp, task["id"]))
                if stop_proof.get('kind') == 'owner_confirmed_stopped':
                    self.conn.execute("UPDATE tasks SET result_json=? WHERE id=?", (canonical_json({
                        **json.loads(task['result_json'] or '{}'),
                        'error': {'code': 'cancelled'}, 'owner_stop_assertion': stop_proof['assertions'][task['id']]}), task['id']))
                self.conn.execute("UPDATE runs SET status='cancelled', updated_at=? WHERE id=?", (timestamp, task["run_id"]))
                self._append_event(task["run_id"], task["id"], "task.cancelled",
                                   {"attempt_id": task["attempt_id"], "owned_local_stop_proof": proof_digest})
                self._refresh_continuations_for_predecessor(task["id"])

    def assert_attempt_not_abandoned(self, attempt_id):
        """A lost disposition permanently ends this exact attempt's authority.

        Use the append-only event rather than the mutable current task/binding:
        explicit retry may replace both, while old recovery receipts survive.
        """
        if attempt_id and self.conn.execute(
            "SELECT 1 FROM events WHERE run_id=(SELECT t.run_id FROM attempts a "
            "JOIN tasks t ON t.id=a.task_id WHERE a.id=?) AND kind='task.abandoned' "
            "AND (json_extract(payload_json, '$.attempt_id')=? OR EXISTS "
            "(SELECT 1 FROM json_each(payload_json, '$.settled_attempt_ids') WHERE value=?)) LIMIT 1",
            (str(attempt_id), str(attempt_id), str(attempt_id)),
        ).fetchone():
            raise LeaseError("attempt was abandoned with lost disposition")

    def _abandon_external_attempt(self, task_id, expected, *, actor, local_executor_id):
        """Validate and retire one exact external attempt in the caller's transaction."""
        task = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if task is None:
            raise NotFoundError("task not found")
        binding = self.execution_binding(task_id)
        attempt = self.conn.execute("SELECT * FROM attempts WHERE id=?", (expected["attempt_id"],)).fetchone()
        if (task["status"] != "cancel_requested" or task["waiting_reason"] != "provider_state_unknown"
                or int(task["attempt"] or 0) + 1 != expected["expected_task_version"]
                or not attempt or attempt["settled"] or not binding
                or binding.get("status") not in {"claimed", "stale"}
                or not binding.get("actual_target")
                or (binding.get("verification") or {}).get("verified") is not True
                # The local Worker must retain its positive-stop protocol.
                or task["executor_id"] == local_executor_id
                or canonical_json(binding) != canonical_json(expected["execution_binding"])):
            raise ConflictError("task is not the exact unresolved external cancellation", details={"state": task["status"]})
        identity = {"attempt_id": expected["attempt_id"], "lease_token": expected["lease_id"],
                    "lease_fence": expected["fence"], "runtime_epoch": expected["runtime_epoch"]}
        if (any(task[key] != value for key, value in identity.items())
                or any(attempt[key] != value for key, value in {
                    "task_id": task_id, "executor_id": task["executor_id"],
                    "lease_id": expected["lease_id"], "fence": expected["fence"],
                    "runtime_epoch": expected["runtime_epoch"]}.items())
                or any(binding.get(key) != value for key, value in {
                    "task_id": task_id, "run_id": task["run_id"], "attempt_id": attempt["id"], "executor_id": attempt["executor_id"],
                    "lease_id": attempt["lease_id"], "fence": attempt["fence"],
                    "runtime_epoch": attempt["runtime_epoch"]}.items())):
            raise ConflictError("external attempt identity changed")
        outstanding = {row["id"]: row for row in self.conn.execute(
            "SELECT * FROM attempts WHERE task_id=? AND settled=0", (task_id,))}
        # Authorized checkpoint resume retains its predecessor attempt. Only
        # the durable exact checkpoint/receipt chain may expand settlement to
        # ancestors; unrelated outstanding identities fail closed.
        lineage = {attempt["id"]: attempt}
        checkpoints = self.conn.execute(
            "SELECT * FROM recovery_checkpoints WHERE task_id=? AND state='resumed' "
            "AND recovery_receipt_json IS NOT NULL", (task_id,)).fetchall()
        changed = True
        while changed:
            changed = False
            for checkpoint in checkpoints:
                receipt = json.loads(checkpoint["recovery_receipt_json"])
                successor = lineage.get(receipt.get("attempt_id"))
                if successor is None or checkpoint["attempt_id"] in lineage:
                    continue
                prior = self.conn.execute("SELECT * FROM attempts WHERE id=?", (checkpoint["attempt_id"],)).fetchone()
                if (not prior or prior["task_id"] != task_id or prior["executor_id"] != attempt["executor_id"]
                        or prior["executor_id"] != checkpoint["executor_id"]
                        or prior["lease_id"] != checkpoint["lease_id"] or prior["fence"] != checkpoint["fence"]
                        or prior["runtime_epoch"] != checkpoint["runtime_epoch"]
                        or prior["fence"] >= successor["fence"]
                        or receipt.get("runtime_epoch") != successor["runtime_epoch"]
                        or receipt.get("status") != "resumed"
                        or receipt.get("task_id") != task_id or receipt.get("checkpoint_id") != checkpoint["id"]):
                    raise ConflictError("external cancellation checkpoint lineage differs")
                lineage[prior["id"]] = prior
                changed = True
        if set(outstanding) - set(lineage):
            raise ConflictError("external cancellation has additional unsettled attempts", details={"attempt_ids": sorted(outstanding)})
        reservations = self.conn.execute(
            "SELECT * FROM reservations WHERE task_id=? AND released_at IS NULL", (task_id,)).fetchall()
        for row in reservations:
            if not any(all(row[key] == value for key, value in {
                    "executor_id": entry["executor_id"], "lease_token": entry["lease_id"],
                    "fence": entry["fence"], "runtime_epoch": entry["runtime_epoch"]}.items())
                    for entry in outstanding.values()):
                raise ConflictError("external cancellation reservation identity changed")
        # Refuse rather than silently widening the owner's exact-id authority.
        # Include descendants from every historical parent attempt as well.
        pending, seen, active = [task_id], {task_id}, set()
        while pending:
            for child in self.delegated_children(pending.pop()):
                child_id = child["id"]
                if child_id in seen:
                    continue
                seen.add(child_id)
                pending.append(child_id)
                child_binding = self.execution_binding(child_id)
                if (child["status"] not in {"completed", "failed", "cancelled"}
                        or child["waiting_reason"] == "provider_state_unknown"
                        or self.conn.execute("SELECT 1 FROM attempts WHERE task_id=? AND settled=0", (child_id,)).fetchone()
                        or self.conn.execute("SELECT 1 FROM reservations WHERE task_id=? AND released_at IS NULL", (child_id,)).fetchone()
                        or (child_binding and child_binding["status"] in {"claimed", "stale"})):
                    active.add(child_id)
        if active:
            raise ConflictError("delegated child work must be cleared first", details={"required_task_ids": sorted(active)})
        timestamp = now()
        disposition = {"task_id": task_id, "run_id": task["run_id"], "attempt_id": attempt["id"],
                       "disposition": "lost", "reason": expected["reason"],
                       "remote_stop_confirmed": False, "billing_stop_confirmed": False}
        self.contain_delegated_children(task_id, attempt_id=attempt["id"], reason="parent_abandoned")
        for attempt_id in outstanding:
            self.conn.execute("UPDATE attempts SET settled=1 WHERE id=?", (attempt_id,))
        self._release_reservations(task_id, released_at=timestamp)
        self.conn.execute("UPDATE execution_bindings SET status='released', updated_at=? WHERE task_id=?", (timestamp, task_id))
        self.conn.execute(
            "UPDATE tasks SET status='failed', result_json=?, lease_token=NULL, executor_id=NULL, attempt_id=NULL, "
            "lease_expires_at=NULL, waiting_reason=NULL, lease_fence=lease_fence+1, updated_at=? WHERE id=?",
            (canonical_json(disposition), timestamp, task_id))
        self.conn.execute("UPDATE runs SET status='failed', updated_at=? WHERE id=?", (timestamp, task["run_id"]))
        event_id = self._append_event(task["run_id"], task_id, "task.abandoned",
            {**disposition, "settled_attempt_ids": sorted(outstanding), "actor": actor, "lease_id": attempt["lease_id"], "fence": attempt["fence"],
             "runtime_epoch": attempt["runtime_epoch"], "execution_binding": binding}, created_at=timestamp)
        continuation_events = self._refresh_continuations_for_predecessor(task_id)
        return disposition, [event_id, *continuation_events]

    def cancel_task(self, task_id, *, record=None, attempt_id=None, lease_id=None,
                    fence=None, runtime_epoch=None, result=None, publish=None, stop_observed=False):
        with self._mutex:
            task = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if not task:
                raise NotFoundError("task not found")
            if attempt_id is not None:
                if (task["status"] not in {"running", "cancel_requested"}
                        or task["attempt_id"] != attempt_id or task["lease_token"] != lease_id
                        or task["lease_fence"] != fence or task["runtime_epoch"] != runtime_epoch
                        or runtime_epoch != self._current_runtime_epoch()):
                    raise LeaseError("cancellation attempt lease is stale or already settled")
                if task["lease_expires_at"] and datetime.fromisoformat(task["lease_expires_at"]) <= datetime.now(timezone.utc):
                    raise LeaseError("attempt lease has expired", details={"lease_expires_at": task["lease_expires_at"]})
            if (task["status"] in ("completed", "failed", "cancelled")
                    or (task["status"] == "cancel_requested" and attempt_id is None)):
                value = self.get_task(task_id)
                if record is not None:
                    record(value)
                return value
            with self._transaction():
                timestamp = now()
                terminal_result = dict(json.loads(task["result_json"] or "{}"))
                if result is not None:
                    previous_manifest = terminal_result.get("manifest_ref")
                    if (previous_manifest is not None and result.get("manifest_ref", previous_manifest) != previous_manifest):
                        raise ConflictError("cancellation cannot replace published manifest evidence")
                    def output_key(output):
                        ordinal = output.get("ordinal", 0)
                        return (output.get("output_port", output.get("name", "output")),
                                output.get("group_key", "default"),
                                output.get("variant_key", str(ordinal)), ordinal)
                    outputs = {output_key(output): output for output in terminal_result.get("outputs", [])}
                    for output in result.get("outputs", []):
                        key = output_key(output)
                        if key in outputs and outputs[key] != output:
                            raise ConflictError("cancellation cannot replace published output evidence")
                        outputs[key] = output
                    terminal_result.update(result)
                    terminal_result["outputs"] = list(outputs.values())
                terminal_result.update({"attempt_id": task["attempt_id"],
                                        "attempted": task["attempt_id"] is not None})
                terminal_result["input_object_ids"] = self._spec(task).get("input_object_ids", [])
                terminal_result["cancel"] = {"requested": True, "stop_observed": bool(stop_observed)}
                if publish is not None:
                    publish()
                project = self.conn.execute("SELECT project_id FROM runs WHERE id=?", (task["run_id"],)).fetchone()
                if result is not None:
                    self._associate_managed_outputs(terminal_result, task_id=task_id,
                        attempt_id=attempt_id, project_id=project[0], created_at=timestamp)
                if attempt_id is not None:
                    if self._task_lifetime_failure(task, datetime.now(timezone.utc)):
                        raise LeaseError("task absolute deadline has expired")
                    if task["lease_expires_at"] and datetime.fromisoformat(task["lease_expires_at"]) <= datetime.now(timezone.utc):
                        raise LeaseError("attempt lease has expired")
                self.contain_delegated_children(task_id, reason="parent_cancelled")
                binding = self.execution_binding(task_id)
                unresolved_external = bool(
                    binding
                    and binding.get("status") in {"claimed", "stale"}
                    and binding.get("actual_target")
                    and (binding.get("verification") or {}).get("verified") is True
                )
                outstanding = task["attempt_id"] and self.conn.execute(
                    "SELECT 1 FROM attempts WHERE id=? AND settled=0", (task["attempt_id"],)).fetchone()
                # Legacy unbound owner cancellation retains its Runtime-only
                # terminal semantics. A worker's fenced report explicitly
                # distinguishes an unknown producer stop, even without a binding.
                if (unresolved_external or (outstanding and attempt_id is not None)) and not stop_observed:
                    timestamp = now()
                    self.conn.execute(
                        "UPDATE tasks SET status='cancel_requested', result_json=?, waiting_reason='provider_state_unknown', updated_at=? WHERE id=?",
                        (canonical_json(terminal_result), timestamp, task_id),
                    )
                    self.release_execution_attempt(task_id, status="stale")
                    event_id = self._append_event(
                        task["run_id"], task_id, "task.cancel_requested",
                        {
                            "cancellation_acknowledged": True,
                            "waiting_reason": "provider_state_unknown",
                            "remote_stop_confirmed": False,
                            "billing_stop_confirmed": False,
                            "attempt_id": task["attempt_id"],
                            "execution_binding": binding,
                        },
                        created_at=timestamp,
                    )
                    value = self.get_task(task_id)
                    if record is not None:
                        record(
                            value, event_ids=[event_id],
                            primary_stream_id=task["run_id"],
                            resulting_stream_seq=None,
                        )
                    return value
                self._reconcile_runtime_attempt(task_id, task["attempt_id"])
                self.conn.execute("UPDATE tasks SET status='cancelled', result_json=?, lease_token=NULL, executor_id=NULL, attempt_id=NULL, lease_expires_at=NULL, waiting_reason=NULL, updated_at=? WHERE id=?", (canonical_json(terminal_result), now(), task_id))
                self.conn.execute("UPDATE runs SET status='cancelled', updated_at=? WHERE id=?", (now(), task["run_id"]))
                self._release_reservations(task_id, task["lease_token"])
                if binding is not None:
                    self.release_execution_attempt(task_id)
                event_id = self._append_event(task["run_id"], task_id, "task.cancelled", {"result": terminal_result})
                self._refresh_continuations_for_predecessor(task_id)
                value = self.get_task(task_id)
                if record is not None:
                    record(value, event_ids=[event_id], primary_stream_id=task["run_id"], resulting_stream_seq=None)
                return value

    def cancel_run(self, run_id, *, idempotency_key=None):
        """Cancel every non-terminal child of a queued/running run atomically."""
        with self._mutex:
            run = self.conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            if not run:
                raise NotFoundError("run not found")
            request_hash = hashlib.sha256(b"{}").hexdigest()
            if idempotency_key:
                prior = self.conn.execute("SELECT * FROM command_idempotency WHERE command_kind=? AND aggregate_id=? AND idempotency_key=?", ("run.cancel", run_id, idempotency_key)).fetchone()
                if prior:
                    if prior["request_hash"] != request_hash:
                        raise ConflictError("idempotency key was already used with different input")
                    return command_result(prior["result_json"], kind="run.cancel", created_at=prior["created_at"], connection=self.conn)
            if run["status"] not in {"queued", "running"}:
                raise ConflictError("run is not cancellable", details={"status": run["status"]})
            with self._transaction():
                timestamp = now()
                children = self.conn.execute("SELECT * FROM tasks WHERE run_id=? ORDER BY created_at, id", (run_id,)).fetchall()
                cancelled = []
                cancel_requested = []
                for task in children:
                    if task["status"] in {"completed", "failed", "cancelled"}:
                        continue
                    self.contain_delegated_children(task["id"], reason="parent_run_cancelled")
                    binding = self.execution_binding(task["id"])
                    unresolved_external = bool(
                        binding
                        and binding.get("status") in {"claimed", "stale"}
                        and binding.get("actual_target")
                        and (binding.get("verification") or {}).get("verified") is True
                    )
                    if unresolved_external:
                        self.conn.execute(
                            "UPDATE tasks SET status='cancel_requested', waiting_reason='provider_state_unknown', updated_at=? WHERE id=?",
                            (timestamp, task["id"]),
                        )
                        self.release_execution_attempt(task["id"], status="stale")
                        self._append_event(
                            run_id, task["id"], "task.cancel_requested",
                            {
                                "reason": "run.cancelled",
                                "cancellation_acknowledged": True,
                                "waiting_reason": "provider_state_unknown",
                                "remote_stop_confirmed": False,
                                "billing_stop_confirmed": False,
                                "attempt_id": task["attempt_id"],
                                "execution_binding": binding,
                            },
                        )
                        cancel_requested.append(task["id"])
                        continue
                    self._reconcile_runtime_attempt(task["id"], task["attempt_id"])
                    self.conn.execute("UPDATE tasks SET status='cancelled', lease_token=NULL, executor_id=NULL, attempt_id=NULL, lease_expires_at=NULL, waiting_reason=NULL, updated_at=? WHERE id=?", (timestamp, task["id"]))
                    self._release_reservations(task["id"], task["lease_token"])
                    if binding is not None:
                        self.release_execution_attempt(task["id"])
                    self._append_event(run_id, task["id"], "task.cancelled", {"reason": "run.cancelled"})
                    self._refresh_continuations_for_predecessor(task["id"])
                    cancelled.append(task["id"])
                self.conn.execute("UPDATE runs SET status='cancelled', updated_at=? WHERE id=?", (timestamp, run_id))
                self._append_event(
                    run_id, None, "run.cancelled",
                    {"task_ids": cancelled, "cancel_requested_task_ids": cancel_requested},
                )
                result = dict(self.conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone())
                if idempotency_key:
                    self.conn.execute("INSERT INTO command_idempotency(command_kind, aggregate_id, idempotency_key, request_hash, result_json, created_at) VALUES (?, ?, ?, ?, ?, ?)", ("run.cancel", run_id, idempotency_key, request_hash, canonical_json(result), now()))
            return result

    def retry_run(self, run_id, *, selected_task_ids=None, idempotency_key=None):
        """Requeue failed children of a failed run, preserving task identity."""
        with self._mutex:
            run = self.conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            if not run:
                raise NotFoundError("run not found")
            if selected_task_ids is not None:
                if not isinstance(selected_task_ids, list) or any(not isinstance(value, str) or not value for value in selected_task_ids):
                    raise InvalidRequestError("selected_task_ids must be an array of non-empty strings", details={"field": "selected_task_ids"})
                if len(selected_task_ids) != len(set(selected_task_ids)):
                    raise InvalidRequestError("selected_task_ids must not contain duplicates", details={"field": "selected_task_ids"})
                selected = sorted(selected_task_ids)
            else:
                selected = None
            request_hash = hashlib.sha256(canonical_json({"selected_task_ids": selected}).encode()).hexdigest()
            if idempotency_key:
                prior = self.conn.execute("SELECT * FROM command_idempotency WHERE command_kind=? AND aggregate_id=? AND idempotency_key=?", ("run.retry", run_id, idempotency_key)).fetchone()
                if prior:
                    if prior["request_hash"] != request_hash:
                        raise ConflictError("idempotency key was already used with different input")
                    return command_result(prior["result_json"], kind="run.retry", created_at=prior["created_at"], connection=self.conn)
            if run["status"] != "failed":
                raise ConflictError("run is not retryable", details={"status": run["status"]})
            try:
                updated = datetime.fromisoformat(run["updated_at"].replace("Z", "+00:00"))
            except (TypeError, ValueError) as exc:
                raise ValidationError("run update timestamp is invalid") from exc
            if updated.tzinfo is None or updated < datetime.now(timezone.utc) - timedelta(days=configured_spec_retention_days()):
                raise ConflictError("run retry is unavailable after the task spec retention window")
            with self._transaction():
                timestamp = now()
                query = "SELECT * FROM tasks WHERE run_id=? ORDER BY created_at, id"
                children = self.conn.execute(query, (run_id,)).fetchall()
                eligible = [task for task in children if task["status"] == "failed" and (selected is None or task["id"] in selected)]
                if any(task["spec_digest"] is None for task in eligible):
                    raise ConflictError("run retry is unavailable after the task spec retention window")
                if selected is not None:
                    unknown = sorted(set(selected) - {task["id"] for task in children})
                    if unknown:
                        raise NotFoundError("run child task not found", details={"task_ids": unknown})
                if not eligible:
                    raise ConflictError("run has no eligible failed children", details={"selected_task_ids": selected or []})
                retried = []
                for task in eligible:
                    self.assert_delegated_retry_capacity(task["id"])
                    self._release_reservations(task["id"], task["lease_token"])
                    self.reset_execution_attempt(task["id"])
                    # A retry starts a fresh bounded queue wait while
                    # preserving the task identity and immutable request.
                    self.conn.execute("UPDATE tasks SET status='queued', lease_token=NULL, executor_id=NULL, lease_expires_at=NULL, waiting_reason=NULL, result_json=NULL, attempt_id=NULL, updated_at=? WHERE id=?", (timestamp, task["id"]))
                    self._append_event(run_id, task["id"], "task.retried", {"from_status": "failed", "attempt": int(task["attempt"] or 0) + 1, "reason": "run.retry"})
                    self._refresh_continuations_for_predecessor(task["id"])
                    retried.append(task["id"])
                self.conn.execute("UPDATE runs SET status='queued', updated_at=? WHERE id=?", (timestamp, run_id))
                self._append_event(run_id, None, "run.retried", {"task_ids": retried})
                result = dict(self.conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone())
                if idempotency_key:
                    self.conn.execute("INSERT INTO command_idempotency(command_kind, aggregate_id, idempotency_key, request_hash, result_json, created_at) VALUES (?, ?, ?, ?, ?, ?)", ("run.retry", run_id, idempotency_key, request_hash, canonical_json(result), now()))
            return result

    def _fail_task_in_transaction(self, task, failure, *, attempt_id=None, record=None, result=None, publish=None):
        """Single terminal failure path; caller owns the settlement transaction."""
        task_id, lease_token = task["id"], task["lease_token"]
        self.contain_delegated_children(task_id, attempt_id=attempt_id, reason="parent_failed")
        timestamp = now()
        result = dict(result or {})
        result["error"] = failure
        if publish is not None:
            publish()
        project = self.conn.execute("SELECT project_id FROM runs WHERE id=?", (task["run_id"],)).fetchone()
        self._associate_managed_outputs(result, task_id=task_id, attempt_id=attempt_id,
                                        project_id=project[0], created_at=timestamp)
        if publish is not None:
            if self._task_lifetime_failure(task, datetime.now(timezone.utc)):
                raise LeaseError("task absolute deadline has expired")
            if task["lease_expires_at"] and datetime.fromisoformat(task["lease_expires_at"]) <= datetime.now(timezone.utc):
                raise LeaseError("attempt lease has expired")
        self.conn.execute("UPDATE tasks SET status='failed', result_json=?, lease_expires_at=NULL, waiting_reason=NULL, updated_at=? WHERE id=?", (canonical_json(result), timestamp, task_id))
        self.conn.execute("UPDATE runs SET status='failed', updated_at=? WHERE id=?", (timestamp, task["run_id"]))
        if attempt_id is not None:
            self.conn.execute("UPDATE attempts SET settled=1 WHERE id=? AND task_id=? AND settled=0", (attempt_id, task_id))
        self._release_reservations(task_id, lease_token)
        self.release_execution_attempt(task_id)
        event_id = self._append_event(task["run_id"], task_id, "task.failed", {"error": failure, "result": result})
        self._refresh_continuations_for_predecessor(task_id)
        value = self.get_task(task_id)
        if record is not None:
            record(value, event_ids=[event_id], primary_stream_id=task["run_id"], resulting_stream_seq=None)
        return value

    def fail_task(self, task_id, lease_token, failure, *, fence=None, attempt_id=None, record=None, result=None, publish=None):
        with self._mutex:
            task = self.conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if not task:
                raise NotFoundError("task not found")
            if task["status"] != "running" or task["lease_token"] != lease_token:
                raise LeaseError("attempt lease is stale or already settled")
            if fence is not None and int(fence) != int(task["lease_fence"] or 0):
                raise LeaseError("attempt fence is stale", details={"expected": task["lease_fence"], "actual": fence})
            if attempt_id is not None and task["attempt_id"] != attempt_id:
                raise LeaseError("attempt is no longer current")
            # An expired owner may cede its exact retained attempt, but may
            # neither renew nor publish. A replacement/reaped attempt is still
            # rejected by the current lease, fence and attempt checks above.
            failure = self._task_lifetime_failure(task, datetime.now(timezone.utc)) or failure
            with self._transaction():
                if publish is not None:
                    deadline = task["lease_expires_at"]
                    if deadline and datetime.fromisoformat(deadline) <= datetime.now(timezone.utc):
                        raise LeaseError("attempt lease has expired")
                    if self._task_lifetime_failure(task, datetime.now(timezone.utc)):
                        raise LeaseError("task absolute deadline has expired")
                return self._fail_task_in_transaction(task, failure, attempt_id=attempt_id, record=record,
                                                      result=result, publish=publish)

    def doctor(self, *, catalog_path=None, deep=False):
        """Return a read-only, actionable integrity report.

        ``catalog_path`` is optional because the store is also useful outside
        the daemon (for example during an offline backup check).  When it is
        supplied, support-state checks are included alongside the authoritative
        SQLite/CAS checks.
        """
        verification = getattr(self, "_history_verification", None)
        if verification is not None and verification.status["state"] != "complete":
            return verification.doctor()
        return self.integrity_report(catalog_path=catalog_path, timeout_seconds=self.admission_timeout, deep=deep)

    def snapshot_doctor(self, *, catalog_path=None):
        """``doctor()``'s full check of one committed snapshot, beside live work instead of under the mutex.

        Work that commits meanwhile cannot make this view look damaged: the
        snapshot does not move, object rows are never deleted, and a CAS file
        is published before the row that names it commits.
        """
        verification = getattr(self, "_history_verification", None)
        if verification is not None and verification.status["state"] != "complete":
            return verification.doctor()
        from .timeline_commit_store import TimelineCommitStore
        as_of = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        with self._read_snapshot(owner_only=False) as connection:
            inspector = object.__new__(type(self))
            inspector.root = self.root
            inspector.db_path = self.db_path
            inspector.cas_root = self.cas_root
            inspector.conn = connection
            inspector._mutex = threading.RLock()
            inspector.verified_cas = _SnapshotObjectIdentities(self.verified_cas)
            # Without this the accepted-history scan would compare the live
            # files beside the snapshot and call every new commit a change.
            inspector._snapshot_version = TimelineCommitStore(inspector, validate_prepared=None)._store_version()
            report = inspector.integrity_report(catalog_path=catalog_path, timeout_seconds=self.admission_timeout)
            report["damage_seen"] = not report["ok"] and any(getattr(inspector, "_found_so_far", ()))
            if report["ok"]:
                # The realm goes on changing. Say which moment this is about.
                report["as_of"] = as_of
            return report

    def integrity_report(self, *, catalog_path=None, timeout_seconds: float = REALM_ADMISSION_TIMEOUT_SECONDS, deep=True, admission_state=None):
        """Return a bounded report even when SQLite metadata is malformed."""
        if timeout_seconds <= 0:
            return self._integrity_not_checked(timeout_seconds)
        deadline = time.monotonic() + timeout_seconds
        timed_out = False

        def progress():
            nonlocal timed_out
            timed_out = time.monotonic() >= deadline
            return 1 if timed_out or cancellation.requested() else 0

        with self._mutex:
            self.conn.set_progress_handler(progress, 1000)
            try:
                cancellation.check()
                result = self._integrity_report(catalog_path=catalog_path, deadline=deadline, deep=deep, admission_state=admission_state)
                cancellation.check()
                return result
            except IntegrityDeadlineExceeded as exc:
                cancellation.check()
                return self._integrity_not_checked(timeout_seconds, str(exc))
            except TimeoutError as exc:
                # A storage/read timeout is a failed check, not evidence that
                # our inspection budget expired.
                cancellation.check()
                return self._integrity_failure("unreadable", str(exc))
            except (sqlite3.DatabaseError, OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                cancellation.check()
                if timed_out and getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
                    return self._integrity_not_checked(timeout_seconds, str(exc))
                return self._integrity_failure("malformed", str(exc))
            finally:
                self.conn.set_progress_handler(None, 0)

    def _integrity_report(self, *, catalog_path=None, deadline=None, deep=True, admission_state=None):
        # What each check has found so far, empty when it found nothing. If time
        # runs out, this still tells a damaged realm from one that looked fine.
        found = self._found_so_far = []
        timing = current_timing()
        timing.begin("sqlite_quick_check")
        try:
            quick_rows = [str(row[0]) for row in self.conn.execute("PRAGMA quick_check").fetchall()]
            quick = "ok" if quick_rows == ["ok"] else quick_rows
        except sqlite3.DatabaseError as exc:
            cancellation.check()
            if deadline is not None and time.monotonic() >= deadline:
                found.append(getattr(exc, "sqlite_errorcode", None) != sqlite3.SQLITE_INTERRUPT)
                raise IntegrityDeadlineExceeded("realm inspection timed out") from exc
            quick = f"error: {exc}"
        found.append(quick != "ok")
        timing.end("sqlite_quick_check")
        timing.begin("foreign_key_check")
        try:
            fk_rows = self.conn.execute("PRAGMA foreign_key_check").fetchall()
        except sqlite3.DatabaseError as exc:
            cancellation.check()
            if deadline is not None and time.monotonic() >= deadline:
                found.append(getattr(exc, "sqlite_errorcode", None) != sqlite3.SQLITE_INTERRUPT)
                raise IntegrityDeadlineExceeded("realm inspection timed out") from exc
            fk_rows = [("error", str(exc))]
        fk = [tuple(row) for row in fk_rows]
        found.append(fk)
        timing.end("foreign_key_check")
        timing.begin("schema")
        actual_tables = {row[0] for row in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        missing_tables = sorted(REQUIRED_SCHEMA_TABLES - actual_tables)
        missing_columns = {}
        extra_columns = {}
        for table, required in REQUIRED_SCHEMA_COLUMNS.items():
            if table in actual_tables:
                actual_columns = self._table_columns(table)
                missing = sorted(required - actual_columns)
                extra = sorted(actual_columns - required)
                if missing:
                    missing_columns[table] = missing
                if extra:
                    extra_columns[table] = extra
        actual_schema = None
        actual_format = None
        if "runtime_schema" in actual_tables:
            schema_row = self.conn.execute(
                "SELECT format_id, version FROM runtime_schema WHERE id=1"
            ).fetchone()
            if schema_row:
                actual_format = schema_row["format_id"]
                actual_schema = int(schema_row["version"])
        unexpected_tables = sorted(
            table for table in actual_tables
            if not str(table).startswith("sqlite_") and table not in REQUIRED_SCHEMA_TABLES
        )
        schema_ok = (
            actual_schema == SCHEMA_VERSION
            and actual_format == CANONICAL_FORMAT_ID
            and not missing_tables
            and not missing_columns
            and not extra_columns
            and not unexpected_tables
        )
        guard_check = None
        index_check = None
        if schema_ok:
            from .history_guards import HISTORY_GUARD_RECOVERY, HistoryGuardManifestError, history_guard_manifest
            from .timeline_catalog import (
                REVISION_PAGE_INDEX_RECOVERY, RevisionPageIndexManifestError, revision_page_index_manifest,
            )
            from .v33_manifest import canonical_manifest
            try:
                schema_ok = canonical_manifest(self.conn)["kind"] == "U33"
                if schema_ok:
                    # Missing layers are a supported historical or backup shape.
                    # Offline doctor remains read-only; owned admission installs them.
                    guard_check = {"ok": True, **history_guard_manifest(self.conn)}
                    index_check = {"ok": True, **revision_page_index_manifest(self.conn)}
            except HistoryGuardManifestError as exc:
                schema_ok = False
                guard_check = {"ok": False, "version": 1, "reason": str(exc)}
            except RevisionPageIndexManifestError as exc:
                schema_ok = False
                index_check = {"ok": False, "version": 1, "reason": str(exc)}
            except ValidationError:
                schema_ok = False
        found.append(not schema_ok)
        realm_identity = {"ok": False, "realm_id": None, "row_count": None, "reason": "realm_table_missing"}
        if "realm" in actual_tables:
            realm_rows = self.conn.execute("SELECT id FROM realm LIMIT 2").fetchall()
            realm_identity["row_count"] = len(realm_rows)
            if len(realm_rows) == 0:
                realm_identity["reason"] = "realm_identity_missing"
            elif len(realm_rows) > 1:
                realm_identity["reason"] = "realm_identity_ambiguous"
            else:
                realm_id = realm_rows[0][0]
                if isinstance(realm_id, str) and realm_id.strip():
                    realm_identity = {"ok": True, "realm_id": realm_id, "row_count": 1, "reason": None}
                else:
                    realm_identity["reason"] = "realm_identity_invalid"
        uninitialized = False
        previous_verification = admission_state if isinstance(admission_state, dict) else {}
        trusted_previous = (
            (previous_verification.get("clean_shutdown") is True
             or (previous_verification.get("active_verified") is True and previous_verification.get("owner_active") is True))
            and previous_verification.get("realm_id") == realm_identity.get("realm_id")
            and previous_verification.get("deep_result") == "ok"
            and isinstance(previous_verification.get("deep_verified_at"), str)
            and bool(previous_verification["deep_verified_at"])
        )
        found.append(not realm_identity["ok"])
        run_deep = deep or not trusted_previous or quick != "ok" or bool(fk) or not schema_ok or not realm_identity["ok"]
        timing.end("schema")
        timing.begin("cas_objects")
        objects = self.conn.execute("SELECT digest, size FROM objects").fetchall() if "objects" in actual_tables else []
        timing.count("objects", len(objects))
        reachable = {str(row[0]) for row in objects}
        missing = []
        corrupt = []
        cas_read_errors = []
        found += [missing, corrupt, cas_read_errors]
        for object_row in objects if run_deep else ():
            digest = str(object_row["digest"])
            try:
                actual = self._cas_digest(digest, deadline=deadline)
                actual_size = self._cas_size(digest)
            except IntegrityDeadlineExceeded:
                raise
            except TimeoutError as exc:
                cancellation.check()
                cas_read_errors.append({"digest": digest, "reason": "read_timeout", "message": str(exc)})
                continue
            except OSError:
                missing.append(digest)
                continue
            if actual != digest or actual_size != int(object_row["size"]):
                corrupt.append({
                    "digest": digest,
                    "reason": "digest_mismatch" if actual != digest else "size_mismatch",
                    "actual_sha256": actual,
                    "expected_size": int(object_row["size"]),
                    "actual_size": actual_size,
                })
        timing.end("cas_objects")
        timing.begin("cas_orphans")
        try:
            orphaned = self._cas_orphans(reachable, deadline=deadline) if run_deep else []
        except IntegrityDeadlineExceeded:
            raise
        except TimeoutError as exc:
            cancellation.check()
            orphaned = []
            cas_read_errors.append({"reason": "orphan_scan_timeout", "message": str(exc)})
        timing.end("cas_orphans")
        timing.begin("event_chain")
        cas_ok = not missing and not corrupt and not cas_read_errors
        event_errors = []
        found.append(event_errors)
        if run_deep and {"runs", "events"}.issubset(actual_tables):
            for run in self.conn.execute("SELECT id FROM runs"):
                previous = ""
                for event in self.conn.execute("SELECT * FROM events WHERE run_id=? ORDER BY id", (run[0],)):
                    if event["previous_hash"] != previous:
                        event_errors.append({"run_id": run[0], "event_id": event["id"], "reason": "broken_link"})
                    expected = hashlib.sha256(canonical_json({"run_id": event["run_id"], "task_id": event["task_id"], "kind": event["kind"], "payload": json.loads(event["payload_json"]), "previous_hash": event["previous_hash"], "created_at": event["created_at"]}).encode()).hexdigest()
                    if expected != event["event_hash"]:
                        event_errors.append({"run_id": run[0], "event_id": event["id"], "reason": "hash_mismatch"})
                    previous = event["event_hash"]
        timing.end("event_chain")
        timing.begin("timeline_event_chain")
        publication_events = {}
        timeline_chain_valid = {}
        if "timeline_events" in actual_tables:
            previous_by_timeline = {}
            for event in self.conn.execute("SELECT * FROM timeline_events ORDER BY id"):
                timeline_id = event["timeline_id"]
                previous = previous_by_timeline.get(timeline_id, "")
                payload = json.loads(event["payload_json"])
                event_ok = True
                if run_deep and event["previous_hash"] != previous:
                    event_errors.append({"stream": "timeline", "timeline_id": timeline_id, "event_id": event["id"], "reason": "broken_link"})
                    event_ok = False
                if run_deep:
                    expected = hashlib.sha256(canonical_json({"timeline_id": timeline_id, "kind": event["kind"], "payload": payload, "previous_hash": event["previous_hash"], "created_at": event["created_at"]}).encode()).hexdigest()
                    if expected != event["event_hash"]:
                        event_errors.append({"stream": "timeline", "timeline_id": timeline_id, "event_id": event["id"], "reason": "hash_mismatch"})
                        event_ok = False
                timeline_chain_valid[timeline_id] = timeline_chain_valid.get(timeline_id, True) and event_ok
                previous_by_timeline[timeline_id] = event["event_hash"]
                if event["kind"] == "parent.composition.published":
                    parent_id = payload.get("new_head") if isinstance(payload, dict) else None
                    if isinstance(parent_id, str) and parent_id:
                        publication_events.setdefault((timeline_id, parent_id), []).append({
                            "event_id": event["id"],
                            "payload": payload,
                            "chain_valid": timeline_chain_valid[timeline_id],
                        })
        timing.end("timeline_event_chain")
        timing.begin("relational_rows")
        relational_errors = []
        revision_errors = []
        found += [relational_errors, revision_errors]
        if run_deep and "task_specs" in actual_tables:
            for spec_row in self.conn.execute("SELECT digest, body_json FROM task_specs"):
                if hashlib.sha256(spec_row["body_json"].encode("utf-8")).hexdigest() != spec_row["digest"]:
                    relational_errors.append({"table": "task_specs", "digest": spec_row["digest"], "reason": "digest_mismatch"})
                elif self.conn.execute("SELECT json_type(?)", (spec_row["body_json"],)).fetchone()[0] != "object":
                    relational_errors.append({"table": "task_specs", "digest": spec_row["digest"], "reason": "spec_not_object"})
            for table in ("tasks", "runs"):
                if table in actual_tables:
                    bad = self.conn.execute(
                        f"SELECT id FROM {table} WHERE spec_digest IS NULL "
                        "AND status NOT IN ('completed','failed','cancelled') LIMIT 20"
                    ).fetchall()
                    relational_errors.extend(
                        {"table": table, "id": row["id"], "reason": "active_spec_retired"}
                        for row in bad
                    )

        timing.end("relational_rows")
        timing.begin("revision_closure")
        def revision_issue(table, identity, reason, **details):
            item = {"table": table, "identity": identity, "reason": reason}
            item.update(details)
            revision_errors.append(item)

        def revision_payload(row, table):
            try:
                payload = json.loads(row["payload_json"])
                encoded = canonical_json(payload)
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                revision_issue(table, row["id"], "payload_malformed", error=str(exc))
                return None
            expected = "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()
            if expected != row["content_digest"]:
                revision_issue(table, row["id"], "content_digest_mismatch", expected=expected, actual=row["content_digest"])
            return payload

        internal_payloads = {}
        shot_payloads = {}
        parent_payloads = {}
        if {"internal_timeline_revisions", "timelines", "projects"}.issubset(actual_tables):
            for row in self.conn.execute("SELECT * FROM internal_timeline_revisions"):
                internal_payloads[row["id"]] = revision_payload(row, "internal_timeline_revisions")
                timeline = self.conn.execute("SELECT project_id FROM timelines WHERE id=?", (row["timeline_id"],)).fetchone()
                project = self.conn.execute("SELECT id FROM projects WHERE id=?", (row["project_id"],)).fetchone()
                scoped_shot = str(row["timeline_id"]).removeprefix("shot:") if str(row["timeline_id"]).startswith("shot:") else None
                scoped = self.conn.execute("SELECT project_id FROM project_shots WHERE id=?", (scoped_shot,)).fetchone() if scoped_shot else None
                valid_timeline = timeline is not None and timeline["project_id"] == row["project_id"]
                valid_scoped = scoped is not None and scoped["project_id"] == row["project_id"]
                if project is None or not (valid_timeline or valid_scoped):
                    revision_issue("internal_timeline_revisions", row["id"], "project_timeline_identity", project_id=row["project_id"], timeline_id=row["timeline_id"])
        if {"shot_revisions", "internal_timeline_revisions", "project_shots", "projects"}.issubset(actual_tables):
            for row in self.conn.execute("SELECT * FROM shot_revisions"):
                shot_payloads[row["id"]] = revision_payload(row, "shot_revisions")
                shot = self.conn.execute("SELECT project_id FROM project_shots WHERE id=?", (row["shot_id"],)).fetchone()
                internal = self.conn.execute("SELECT project_id FROM internal_timeline_revisions WHERE id=?", (row["internal_timeline_revision_id"],)).fetchone()
                project = self.conn.execute("SELECT id FROM projects WHERE id=?", (row["project_id"],)).fetchone()
                if project is None or shot is None or shot["project_id"] != row["project_id"] or internal is None or internal["project_id"] != row["project_id"]:
                    revision_issue("shot_revisions", row["id"], "shot_internal_project_closure", project_id=row["project_id"], shot_id=row["shot_id"], internal_timeline_revision_id=row["internal_timeline_revision_id"])
                payload = shot_payloads.get(row["id"])
                if isinstance(payload, dict) and payload.get("internal_timeline_revision_id") != row["internal_timeline_revision_id"]:
                    revision_issue("shot_revisions", row["id"], "declared_internal_timeline_revision_mismatch", declared=payload.get("internal_timeline_revision_id"), row_value=row["internal_timeline_revision_id"])
        parent_rows = {}
        if {"parent_composition_revisions", "timelines", "projects"}.issubset(actual_tables):
            for row in self.conn.execute("SELECT * FROM parent_composition_revisions"):
                parent_rows[row["id"]] = row
                parent_payloads[row["id"]] = revision_payload(row, "parent_composition_revisions")
                timeline = self.conn.execute("SELECT project_id FROM timelines WHERE id=?", (row["timeline_id"],)).fetchone()
                project = self.conn.execute("SELECT id FROM projects WHERE id=?", (row["project_id"],)).fetchone()
                if project is None or timeline is None or timeline["project_id"] != row["project_id"]:
                    revision_issue("parent_composition_revisions", row["id"], "project_timeline_identity", project_id=row["project_id"], timeline_id=row["timeline_id"])

        if {"composition_revision_occurrences", "parent_composition_revisions", "shot_revisions", "project_shots"}.issubset(actual_tables):
            occurrence_fields = {
                "placement": "placement_json", "source_offset": "source_offset_json",
                "duration_ms": "duration_ms", "speed": "speed_json", "track": "track",
                "transform": "transform_json", "gain": "gain", "muted": "muted",
                "provenance": "provenance_json",
            }
            for parent_id, payload in parent_payloads.items():
                if not isinstance(payload, dict):
                    continue
                expected_sequence = [
                    (ordinal, item.get("occurrence_id"), item)
                    for ordinal, item in enumerate(payload.get("occurrences", []))
                    if isinstance(item, dict)
                ]
                expected_occurrences = {occurrence_id: item for _, occurrence_id, item in expected_sequence}
                stored_rows = self.conn.execute(
                    "SELECT * FROM composition_revision_occurrences WHERE parent_revision_id=? ORDER BY ordinal, occurrence_id",
                    (parent_id,),
                ).fetchall()
                stored_ids = {row["occurrence_id"] for row in stored_rows}
                for occurrence_id in sorted(set(expected_occurrences) - stored_ids):
                    revision_issue("composition_revision_occurrences", f"{parent_id}:{occurrence_id}", "occurrence_missing")
                for occurrence_id in sorted(stored_ids - set(expected_occurrences)):
                    revision_issue("composition_revision_occurrences", f"{parent_id}:{occurrence_id}", "occurrence_extra")
                parent = self.conn.execute("SELECT project_id FROM parent_composition_revisions WHERE id=?", (parent_id,)).fetchone()
                actual_sequence = []
                for row in stored_rows:
                    identity = f"{parent_id}:{row['occurrence_id']}"
                    expected = expected_occurrences.get(row["occurrence_id"])
                    shot = self.conn.execute("SELECT project_id, shot_id, internal_timeline_revision_id FROM shot_revisions WHERE id=?", (row["shot_revision_id"],)).fetchone()
                    project_shot = self.conn.execute("SELECT project_id FROM project_shots WHERE id=?", (row["shot_id"],)).fetchone()
                    if parent is None or shot is None or project_shot is None or row["project_id"] != (parent["project_id"] if parent else None) or shot["project_id"] != row["project_id"] or shot["shot_id"] != row["shot_id"] or project_shot["project_id"] != row["project_id"]:
                        revision_issue("composition_revision_occurrences", identity, "occurrence_identity_closure")
                    if shot is not None and not self.conn.execute("SELECT 1 FROM internal_timeline_revisions WHERE id=? AND project_id=?", (shot["internal_timeline_revision_id"], row["project_id"])).fetchone():
                        revision_issue("composition_revision_occurrences", identity, "occurrence_internal_timeline_missing", internal_timeline_revision_id=shot["internal_timeline_revision_id"])
                    if expected is None:
                        continue
                    values = {"ordinal": int(row["ordinal"]), "occurrence_id": row["occurrence_id"], "shot_id": row["shot_id"], "shot_revision_id": row["shot_revision_id"]}
                    for field, column in occurrence_fields.items():
                        try:
                            actual = json.loads(row[column]) if column.endswith("_json") else row[column]
                        except (TypeError, ValueError, json.JSONDecodeError) as exc:
                            revision_issue("composition_revision_occurrences", identity, "occurrence_field_malformed", field=field, error=str(exc))
                            continue
                        if field == "muted":
                            expected_value = int(bool(expected.get("muted", expected.get("mute", False))))
                            actual = int(actual)
                        elif field == "duration_ms":
                            expected_value = int(expected.get(field))
                        else:
                            default = 1 if field == "gain" else {} if field in {"transform", "provenance"} else None
                            expected_value = expected.get(field, default)
                        values[field] = actual
                        if actual != expected_value:
                            revision_issue("composition_revision_occurrences", identity, "occurrence_field_mismatch", field=field, expected=expected_value, actual=actual)
                    actual_sequence.append(values)
                expected_values = []
                for ordinal, occurrence_id, expected in expected_sequence:
                    placement = expected.get("placement")
                    expected_values.append({
                        "ordinal": ordinal,
                        "occurrence_id": occurrence_id,
                        "shot_id": expected.get("shot_id"),
                        "shot_revision_id": expected.get("shot_revision_id"),
                        "placement": placement,
                        "source_offset": expected.get("source_offset"),
                        "duration_ms": int(expected.get("duration_ms", expected.get("duration"))),
                        "speed": expected.get("speed", 1),
                        "track": expected.get("track", placement.get("track") if isinstance(placement, dict) else None),
                        "transform": expected.get("transform", {}),
                        "gain": expected.get("gain", 1),
                        "muted": bool(expected.get("muted", expected.get("mute", False))),
                        "provenance": expected.get("provenance", {}),
                    })
                if actual_sequence != expected_values:
                    revision_issue(
                        "composition_revision_occurrences",
                        parent_id,
                        "occurrence_sequence_mismatch",
                        expected=expected_values,
                        actual=actual_sequence,
                    )

        parent_ids_by_timeline = {}
        for parent_id, row in parent_rows.items():
            parent_ids_by_timeline.setdefault(row["timeline_id"], set()).add(parent_id)
        publication_commands = {}
        if "command_idempotency" in actual_tables:
            for timeline_id in parent_ids_by_timeline:
                for command in self.conn.execute(
                    "SELECT result_json, event_ids_json FROM command_idempotency WHERE command_kind=? AND aggregate_id=?",
                    ("parent_composition.publish", timeline_id),
                ):
                    result = json.loads(command["result_json"])
                    if isinstance(result, dict) and isinstance(result.get("data"), dict):
                        result = result["data"]
                    event_ids = json.loads(command["event_ids_json"]) if command["event_ids_json"] else []
                    published_id = (
                        result.get("parent_revision_id", result.get("revision_id", result.get("new_head")))
                        if isinstance(result, dict) else None
                    )
                    publication_commands.setdefault(timeline_id, []).append({
                        "result": result,
                        "published_id": published_id,
                        "event_ids": event_ids,
                    })

        if {"composition_revision_dependencies", "parent_composition_revisions", "shot_revisions", "internal_timeline_revisions", "objects", "project_objects"}.issubset(actual_tables):
            for row in self.conn.execute("SELECT * FROM composition_revision_dependencies"):
                parent = self.conn.execute("SELECT project_id FROM parent_composition_revisions WHERE id=?", (row["parent_revision_id"],)).fetchone()
                kind = row["dependency_kind"]
                if parent is None:
                    revision_issue("composition_revision_dependencies", row["parent_revision_id"], "parent_missing")
                    continue
                if kind == "shot_revision":
                    dependency = self.conn.execute("SELECT project_id, content_digest FROM shot_revisions WHERE id=?", (row["dependency_id"],)).fetchone()
                    valid = dependency is not None and dependency["project_id"] == parent["project_id"] and dependency["content_digest"] == row["content_digest"]
                elif kind == "internal_timeline_revision":
                    dependency = self.conn.execute("SELECT project_id, content_digest FROM internal_timeline_revisions WHERE id=?", (row["dependency_id"],)).fetchone()
                    valid = dependency is not None and dependency["project_id"] == parent["project_id"] and dependency["content_digest"] == row["content_digest"]
                elif kind == "media":
                    digest = str(row["dependency_id"]).removeprefix("sha256:")
                    dependency = self.conn.execute("SELECT 1 FROM objects WHERE digest=?", (digest,)).fetchone()
                    owned = self.conn.execute("SELECT 1 FROM project_objects WHERE project_id=? AND digest=?", (parent["project_id"], digest)).fetchone()
                    valid = dependency is not None and owned is not None and row["content_digest"] == "sha256:" + digest
                else:
                    valid = False
                if not valid:
                    revision_issue("composition_revision_dependencies", f"{row['parent_revision_id']}:{row['dependency_kind']}:{row['dependency_id']}:{row['ordinal']}", "dependency_closure", dependency_kind=kind, dependency_id=row["dependency_id"], content_digest=row["content_digest"])

        if {"parent_composition_revisions", "composition_revision_dependencies", "shot_revisions", "internal_timeline_revisions"}.issubset(actual_tables):
            def payload_media(value):
                found = set()
                if isinstance(value, dict):
                    for key, child in value.items():
                        # Match Runtime publication's authoritative media
                        # closure: record/content hashes are not necessarily
                        # CAS object identities.
                        if key in {"media_id", "object_id"} and isinstance(child, str):
                            bare = child.removeprefix("sha256:")
                            if re.fullmatch(r"[0-9a-f]{64}", bare):
                                found.add("sha256:" + bare)
                        found.update(payload_media(child))
                elif isinstance(value, list):
                    for child in value:
                        found.update(payload_media(child))
                return found

            def normalized_publication_media(manifest):
                if not isinstance(manifest, dict) or not isinstance(manifest.get("media"), list):
                    return None
                normalized = []
                seen = set()
                for item in manifest["media"]:
                    if not isinstance(item, dict):
                        return None
                    media_id = item.get("media_id")
                    content_digest = item.get("content_digest")
                    if (
                        not isinstance(media_id, str)
                        or not re.fullmatch(r"sha256:[0-9a-f]{64}", media_id)
                        or content_digest != media_id
                        or media_id in seen
                    ):
                        return None
                    normalized.append(("media", media_id, content_digest))
                    seen.add(media_id)
                return normalized

            for parent_id, parent in parent_payloads.items():
                if not isinstance(parent, dict):
                    continue
                shot_expected = []
                internal_expected = []
                child_payloads = []
                child_rows = []
                for occurrence in parent.get("occurrences", []):
                    if not isinstance(occurrence, dict):
                        continue
                    shot = self.conn.execute("SELECT * FROM shot_revisions WHERE id=? AND shot_id=?", (occurrence.get("shot_revision_id"), occurrence.get("shot_id"))).fetchone()
                    if shot is None:
                        continue
                    child_rows.append(shot)
                for shot in sorted(child_rows, key=lambda row: (str(row["shot_id"]), str(row["id"]))):
                    shot_expected.append(("shot_revision", shot["id"], shot["content_digest"]))
                    if shot["id"] in shot_payloads and isinstance(shot_payloads[shot["id"]], dict):
                        child_payloads.append(shot_payloads[shot["id"]])
                    internal = self.conn.execute("SELECT * FROM internal_timeline_revisions WHERE id=?", (shot["internal_timeline_revision_id"],)).fetchone()
                    if internal is not None:
                        internal_expected.append((str(internal["timeline_id"]), "internal_timeline_revision", internal["id"], internal["content_digest"]))
                        if internal["id"] in internal_payloads and isinstance(internal_payloads[internal["id"]], dict):
                            child_payloads.append(internal_payloads[internal["id"]])
                expected = shot_expected + [item[1:] for item in sorted(internal_expected, key=lambda item: (item[0], item[2]))]
                for media in sorted(payload_media(parent)):
                    expected.append(("media", media, media))
                for child in child_payloads:
                    for media in sorted(payload_media(child)):
                        expected.append(("media", media, media))
                parent_row = parent_rows.get(parent_id)
                if parent_row is not None:
                    timeline_id = parent_row["timeline_id"]
                    published_events = publication_events.get((timeline_id, parent_id), [])
                    event_ids = {str(item["event_id"]) for item in published_events}
                    command_records = [
                        item for item in publication_commands.get(timeline_id, [])
                        if item["published_id"] == parent_id
                        or (
                            isinstance(item["event_ids"], list)
                            and any(str(event_id) in event_ids for event_id in item["event_ids"])
                        )
                    ]
                    # Payload-only closure is valid for genuinely old revisions
                    # that have no publication ledger at all. Once either side
                    # of the modern event/receipt pair survives, require the
                    # complete pair so deleting evidence cannot turn a modern
                    # manifest into an apparently valid legacy revision.
                    if published_events or command_records:
                        paired_manifests = []
                        evidence_valid = True
                        event_by_id = {str(item["event_id"]): item for item in published_events}
                        commands_by_event = {}
                        for command_record in command_records:
                            ids = command_record["event_ids"]
                            if not isinstance(ids, list) or len(ids) != 1:
                                evidence_valid = False
                                continue
                            commands_by_event.setdefault(str(ids[0]), []).append(command_record)
                        for publication in published_events:
                            event_id = str(publication["event_id"])
                            matches = commands_by_event.get(event_id, [])
                            if len(matches) != 1:
                                evidence_valid = False
                                continue
                            command_record = matches[0]
                            command_result = command_record["result"]
                            event_payload = publication["payload"]
                            if (
                                not publication["chain_valid"]
                                or not isinstance(command_result, dict)
                                or event_payload.get("project_id") != parent_row["project_id"]
                                or event_payload.get("timeline_id") != timeline_id
                                or event_payload.get("new_head") != parent_id
                                or event_payload.get("content_digest") != parent_row["content_digest"]
                            ):
                                evidence_valid = False
                                continue
                            compacted = IDEMPOTENCY_RESULT_MARKER in command_result
                            result_payload = command_result.get("payload")
                            result_digest = (
                                "sha256:" + hashlib.sha256(canonical_json(result_payload).encode("utf-8")).hexdigest()
                                if isinstance(result_payload, dict) else None
                            )
                            manifest_digest = hashlib.sha256(
                                canonical_json(event_payload.get("dependency_manifest")).encode()
                            ).hexdigest()
                            command_valid = (
                                command_record["published_id"] == parent_id
                                and command_result.get("project_id") == parent_row["project_id"]
                                and command_result.get("timeline_id") == timeline_id
                                and command_result.get("parent_revision_id", command_result.get("revision_id")) == parent_id
                                and command_result.get("content_digest") == parent_row["content_digest"]
                                and (result_digest == parent_row["content_digest"] if not compacted
                                     else command_result.get("dependency_manifest_sha256") == manifest_digest)
                                and str(command_result.get("event_id")) == event_id
                                and command_record["event_ids"] == [event_id]
                                and (("dependency_manifest" in command_result) == ("dependency_manifest" in event_payload)
                                     if not compacted else "dependency_manifest" in event_payload)
                            )
                            if not command_valid:
                                evidence_valid = False
                                continue
                            if "dependency_manifest" in event_payload:
                                event_manifest = event_payload["dependency_manifest"]
                                if not compacted and canonical_json(command_result["dependency_manifest"]) != canonical_json(event_manifest):
                                    evidence_valid = False
                                    continue
                                media_dependencies = normalized_publication_media(event_manifest)
                                if media_dependencies is None:
                                    evidence_valid = False
                                    continue
                                paired_manifests.append((canonical_json(event_manifest), media_dependencies))
                        # A command can otherwise be silently orphaned, point at
                        # a missing event, or make a duplicate claim to one.
                        for command_record in command_records:
                            ids = command_record["event_ids"]
                            if (
                                not isinstance(ids, list)
                                or len(ids) != 1
                                or str(ids[0]) not in event_by_id
                                or len(commands_by_event.get(str(ids[0]), [])) != 1
                            ):
                                evidence_valid = False
                        if paired_manifests and len(paired_manifests) != len(published_events):
                            evidence_valid = False
                        if paired_manifests and any(value[0] != paired_manifests[0][0] for value in paired_manifests[1:]):
                            evidence_valid = False
                        if not evidence_valid:
                            revision_issue("parent_composition_revisions", parent_id, "publication_evidence_mismatch")
                        elif paired_manifests:
                            expected.extend(paired_manifests[0][1])
                # The publication canonicalizes each dependency family, but
                # older durable parents may retain valid declared media beyond
                # what can be rediscovered by walking the payload (for example,
                # media explicitly declared by a legacy caller). The row-level
                # checks above still require every media pin to name an owned
                # CAS object with the matching digest. Require the complete
                # payload-derived closure as a subset, while keeping child
                # revision pins exact so unrelated shots/timelines cannot be
                # smuggled into a parent graph.
                expected = list(dict.fromkeys(expected))
                actual_rows = self.conn.execute("SELECT dependency_kind, dependency_id, content_digest, ordinal FROM composition_revision_dependencies WHERE parent_revision_id=? ORDER BY ordinal", (parent_id,)).fetchall()
                actual = [(row["dependency_kind"], row["dependency_id"], row["content_digest"]) for row in actual_rows]
                expected_set = set(expected)
                actual_set = set(actual)
                missing_dependencies = expected_set - actual_set
                extra_dependencies = actual_set - expected_set
                invalid_extra = {item for item in extra_dependencies if item[0] != "media"}
                duplicate_dependencies = len(actual) != len(actual_set)
                if missing_dependencies or invalid_extra or duplicate_dependencies or [int(row["ordinal"]) for row in actual_rows] != list(range(len(actual_rows))):
                    revision_issue("composition_revision_dependencies", parent_id, "dependency_graph_mismatch", expected=expected, actual=actual, actual_ordinals=[int(row["ordinal"]) for row in actual_rows])
        timing.end("revision_closure")
        timing.begin("managed_outputs")
        if realm_identity["ok"] and {"realm", "realm_lifecycle"}.issubset(actual_tables):
            lifecycle_rows = self.conn.execute(
                "SELECT realm_id, state FROM realm_lifecycle"
            ).fetchall()
            if len(lifecycle_rows) != 1 or lifecycle_rows[0]["realm_id"] != realm_identity["realm_id"]:
                relational_errors.append({"table": "realm_lifecycle", "reason": "realm_lifecycle_identity"})
        if {"managed_output_associations", "managed_output_lifecycle", "objects", "attempts", "tasks"}.issubset(actual_tables):
            association_rows = self.conn.execute("SELECT * FROM managed_output_associations").fetchall()
            for association in association_rows:
                object_row = self.conn.execute(
                    "SELECT size FROM objects WHERE digest=?",
                    (association["object_digest"],),
                ).fetchone()
                if not object_row or int(object_row["size"]) != int(association["size"]):
                    relational_errors.append({"association_id": association["association_id"], "reason": "object_size"})
                attempt = self.conn.execute(
                    "SELECT task_id FROM attempts WHERE id=?", (association["attempt_id"],)
                ).fetchone()
                if not attempt or attempt["task_id"] != association["task_id"]:
                    relational_errors.append({"association_id": association["association_id"], "reason": "attempt_task_identity"})
                if association["manifest_digest"] is not None and not self.conn.execute(
                    "SELECT 1 FROM objects WHERE digest=?", (association["manifest_digest"],)
                ).fetchone():
                    relational_errors.append({"association_id": association["association_id"], "reason": "manifest_object_missing"})
                lifecycle_count = self.conn.execute(
                    "SELECT COUNT(*) FROM managed_output_lifecycle WHERE association_id=?",
                    (association["association_id"],),
                ).fetchone()[0]
                if lifecycle_count != 1:
                    relational_errors.append({"association_id": association["association_id"], "reason": "lifecycle_missing"})
        if {"managed_output_associations", "managed_output_lifecycle"}.issubset(actual_tables):
            orphan_lifecycle = self.conn.execute(
                "SELECT association_id FROM managed_output_lifecycle WHERE association_id NOT IN (SELECT association_id FROM managed_output_associations)"
            ).fetchall()
            relational_errors.extend(
                {"association_id": row["association_id"], "reason": "lifecycle_orphan"}
                for row in orphan_lifecycle
            )
        timing.end("managed_outputs")
        timing.begin("catalog")
        sqlite_ok = quick == "ok"
        catalog_check = {"status": "not_configured", "ok": True, "issues": []}
        activation_check = {"status": "not_configured", "ok": True, "issues": []}
        if catalog_path is not None and realm_identity["ok"]:
            catalog_check = self._catalog_check(Path(catalog_path))
            activation_check = self._activation_check(catalog_check)
        elif catalog_path is not None:
            catalog_check = {"status": "blocked", "ok": False, "issues": ["catalog_realm_unavailable"], "path": str(catalog_path)}
            activation_check = {"status": "blocked", "ok": False, "issues": ["activation_catalog_unavailable"]}
        identity_ok = realm_identity["ok"]
        history_incomplete = False
        # Do not permit a deferred owner when registration would need to
        # manufacture a baseline publication. This check precedes the budgeted
        # traversal so an interrupt cannot masquerade as baseline eligibility.
        legacy_baseline_pending = True
        if schema_ok and guard_check is not None and guard_check["ok"]:
            legacy_baseline_pending = self.conn.execute(
                "SELECT 1 FROM parent_composition_heads WHERE revision_id IS NOT NULL "
                "AND publication_id IS NULL LIMIT 1"
            ).fetchone() is not None
        timing.end("catalog")
        timing.begin("timeline_history")
        if {"timeline_commit_history", "timeline_document_input_contents", "timeline_document_input_links"}.issubset(actual_tables):
            from .timeline_commit_store import TimelineCommitStore
            history_errors = []
            try:
                history_progress = getattr(self, "_history_progress", None)
                TimelineCommitStore(
                    self, validate_prepared=None, snapshot_version=getattr(self, "_snapshot_version", None),
                ).integrity_errors(
                    deadline=deadline, errors=history_errors,
                    **({"progress": history_progress} if history_progress is not None else {}),
                )
            except IntegrityDeadlineExceeded:
                cancellation.check()
                history_incomplete = True
            except TimeoutError as exc:
                # A traversal-level I/O timeout has no particular row to
                # name. Keep prior row errors and refuse the revisions check.
                cancellation.check()
                history_errors.append({"table": "timeline_commit_history", "reason": str(exc)})
            except sqlite3.OperationalError as exc:
                cancellation.check()
                if (getattr(exc, "sqlite_errorcode", None) != sqlite3.SQLITE_INTERRUPT
                        or deadline is None or time.monotonic() < deadline):
                    raise
                history_incomplete = True
            revision_errors.extend(history_errors)
        timing.end("timeline_history")
        healthy = not history_incomplete and sqlite_ok and not fk and schema_ok and identity_ok and cas_ok and not event_errors and not relational_errors and not revision_errors and catalog_check["ok"] and activation_check["ok"]
        issues = []
        if not sqlite_ok: issues.append("sqlite_integrity")
        if fk: issues.append("foreign_keys")
        if not schema_ok: issues.append("schema")
        if guard_check is not None and not guard_check["ok"]: issues.append("history_guards")
        if index_check is not None and not index_check["ok"]: issues.append("revision_page_index")
        if not identity_ok: issues.append("realm_identity")
        if missing or cas_read_errors: issues.append("reachable_cas")
        if corrupt: issues.append("corrupt_cas")
        if event_errors: issues.append("event_chain")
        if relational_errors: issues.append("relational")
        if revision_errors: issues.append("revisions")
        issues.extend(catalog_check.get("issues", [])); issues.extend(activation_check.get("issues", []))
        recovery = "No recovery action required." if healthy else "Restore the realm from a verified backup, then re-run doctor."
        if (catalog_check["ok"] is False or activation_check["ok"] is False) and sqlite_ok and not fk and schema_ok and identity_ok and cas_ok:
            recovery = "Repair the catalog and activation manifest, then restart the runtime."
        if guard_check is not None and not guard_check["ok"]:
            recovery = HISTORY_GUARD_RECOVERY
        if index_check is not None and not index_check["ok"]:
            recovery = REVISION_PAGE_INDEX_RECOVERY
        if cas_read_errors and not missing and not corrupt and issues == ["reachable_cas"]:
            recovery = "Resolve the CAS storage read timeout, then re-run doctor and restart Runtime."
        incomplete_only = history_incomplete and not issues
        if incomplete_only:
            recovery = "Verification incomplete; rerun doctor with --timeout S."
        verified_at = None if history_incomplete else (
            now() if run_deep and healthy else previous_verification.get("deep_verified_at") if trusted_previous else None
        )
        return {
            "status": "not_checked" if incomplete_only else "ok" if healthy else "failed",
            "state": "not_checked" if incomplete_only else "uninitialized" if healthy and uninitialized else "ready" if healthy else "unhealthy", "ok": healthy,
            **({"verification_incomplete": True,
                "history_deferral_eligible": incomplete_only and not legacy_baseline_pending,
                "message": "Verification incomplete: accepted history scan timed out."} if history_incomplete else {}),
            "schema_version": SCHEMA_VERSION, "issues": issues,
            "recovery_action": recovery, "next_action": recovery,
            "checks": {
                "deep_verification": {"performed": run_deep, "verified_at": verified_at, "result": "incomplete" if incomplete_only else "ok" if healthy and verified_at else "failed" if run_deep or history_incomplete else "not_verified"},
                "sqlite_integrity": {"ok": sqlite_ok, "result": quick},
                "sqlite": {"ok": sqlite_ok, "result": quick},
                "sqlite_quick_check": quick,
                "foreign_keys": {"ok": not bool(fk), "violations": [list(row) for row in fk]},
                "foreign_key": {"ok": not bool(fk), "violations": [list(row) for row in fk]},
                "revisions": {"ok": False if revision_errors else None if history_incomplete else True, "errors": revision_errors,
                              **({"status": "failed" if revision_errors else "not_checked", "reason": "timeout"} if history_incomplete else {})},
                "schema": {
                    "ok": schema_ok,
                    "expected_format_id": CANONICAL_FORMAT_ID,
                    "actual_format_id": actual_format,
                    "expected_version": SCHEMA_VERSION,
                    "actual_version": actual_schema,
                    "missing_tables": missing_tables,
                    "missing_columns": missing_columns,
                    "extra_columns": extra_columns,
                    "unexpected_tables": unexpected_tables,
                },
                **({"history_guards": guard_check} if guard_check is not None else {}),
                **({"revision_page_index": index_check} if index_check is not None else {}),
                "realm_identity": realm_identity,
                "reachable_cas": {"ok": cas_ok, "missing": missing, "corrupt": corrupt, "orphaned": sorted(orphaned),
                                  **({"errors": cas_read_errors} if cas_read_errors else {})},
                "cas_missing": missing,
                "event_chain": {"ok": not bool(event_errors), "errors": event_errors},
                "event_chain_errors": event_errors,
                "relational": {"ok": not bool(relational_errors), "errors": relational_errors},
                "catalog": catalog_check,
                "activation": activation_check,
                "catalog_activation": {"ok": catalog_check["ok"] and activation_check["ok"], "catalog": catalog_check, "activation": activation_check},
            },
        }

    def _cas_digest(self, digest, *, deadline=None):
        """Hash one CAS entry, optionally beneath a pinned directory fd."""
        cas_root_fd = getattr(self, "_cas_root_fd", None)
        if cas_root_fd is not None:
            if cas_root_fd < 0:
                raise FileNotFoundError(digest)
            prefix_fd = os.open(
                digest[:2],
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=cas_root_fd,
            )
            try:
                fd = os.open(digest[2:], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=prefix_fd)
            finally:
                os.close(prefix_fd)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError("CAS entry is not a regular file")
                digest_value = hashlib.sha256()
                while True:
                    cancellation.check()
                    if deadline is not None and time.monotonic() >= deadline:
                        raise IntegrityDeadlineExceeded("realm inspection timed out")
                    block = os.read(fd, 1024 * 1024)
                    if not block:
                        return digest_value.hexdigest()
                    digest_value.update(block)
            finally:
                os.close(fd)

        path = self.cas_root / digest[:2] / digest[2:]
        # A reachable CAS entry is content-addressed, not merely a path.
        # ``is_file`` follows links and therefore cannot be the integrity
        # check on its own.
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(digest)
        digest_value = hashlib.sha256()
        with path.open("rb") as handle:
            while True:
                cancellation.check()
                if deadline is not None and time.monotonic() >= deadline:
                    raise IntegrityDeadlineExceeded("realm inspection timed out")
                block = handle.read(1024 * 1024)
                if not block:
                    return digest_value.hexdigest()
                digest_value.update(block)

    def _cas_size(self, digest):
        """Read the verified CAS entry size without following a link."""
        cas_root_fd = getattr(self, "_cas_root_fd", None)
        if cas_root_fd is not None:
            if cas_root_fd < 0:
                raise FileNotFoundError(digest)
            prefix_fd = os.open(
                digest[:2],
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=cas_root_fd,
            )
            try:
                fd = os.open(digest[2:], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=prefix_fd)
            finally:
                os.close(prefix_fd)
            try:
                metadata = os.fstat(fd)
                if not stat.S_ISREG(metadata.st_mode):
                    raise OSError("CAS entry is not a regular file")
                return int(metadata.st_size)
            finally:
                os.close(fd)
        path = self.cas_root / digest[:2] / digest[2:]
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(digest)
        metadata = path.stat()
        if not stat.S_ISREG(metadata.st_mode):
            raise OSError("CAS entry is not a regular file")
        return int(metadata.st_size)

    def _cas_orphans(self, reachable, *, deadline=None):
        cas_root_fd = getattr(self, "_cas_root_fd", None)
        if cas_root_fd is not None:
            if cas_root_fd < 0:
                return []
            orphaned = []
            for prefix in os.listdir(cas_root_fd):
                cancellation.check()
                if deadline is not None and time.monotonic() >= deadline:
                    raise IntegrityDeadlineExceeded("realm inspection timed out")
                try:
                    prefix_fd = os.open(
                        prefix,
                        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                        dir_fd=cas_root_fd,
                    )
                except OSError:
                    continue
                try:
                    for name in os.listdir(prefix_fd):
                        cancellation.check()
                        if deadline is not None and time.monotonic() >= deadline:
                            raise IntegrityDeadlineExceeded("realm inspection timed out")
                        try:
                            item = os.stat(name, dir_fd=prefix_fd, follow_symlinks=False)
                        except OSError:
                            continue
                        digest = prefix + name
                        if stat.S_ISREG(item.st_mode) and digest not in reachable:
                            orphaned.append(digest)
                finally:
                    os.close(prefix_fd)
            return sorted(orphaned)

        orphaned = []
        if self.cas_root.exists():
            for path in self.cas_root.glob("*/*"):
                cancellation.check()
                if deadline is not None and time.monotonic() >= deadline:
                    raise IntegrityDeadlineExceeded("realm inspection timed out")
                if path.is_file():
                    digest = path.parent.name + path.name
                    if digest not in reachable:
                        orphaned.append(digest)
        return sorted(orphaned)

    def _catalog_check(self, path):
        try:
            value = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {"status": "invalid", "ok": False, "issues": ["catalog_missing" if isinstance(exc, FileNotFoundError) else "catalog_invalid"], "path": str(path)}
        realm = self.realm
        selected = value.get("selected_realm_id")
        registered = [row for row in value.get("realms", []) if row.get("realm_id") == (realm or {}).get("id")]
        issues = []
        if selected != (realm or {}).get("id"): issues.append("catalog_selection")
        if not registered: issues.append("catalog_realm_missing")
        return {"status": "ready" if not issues else "invalid", "ok": not issues, "issues": issues, "path": str(path), "selected_realm_id": selected}

    def _activation_check(self, catalog_check):
        if catalog_check.get("status") == "not_configured":
            return catalog_check.copy()
        if not catalog_check.get("ok"):
            return {"status": "blocked", "ok": False, "issues": ["activation_catalog_unavailable"]}
        try:
            catalog = json.loads(Path(catalog_check["path"]).read_text(encoding="utf-8"))
            row = next(item for item in catalog.get("realms", []) if item.get("realm_id") == self.realm["id"])
            # A bare RuntimeDaemon may be launched without the optional
            # astrid-runtime activation layer.  In that mode catalog
            # registration is still authoritative, but activation is not
            # configured and therefore cannot be called broken.
            if not row.get("activation_manifest"):
                return {"status": "not_configured", "ok": True, "issues": []}
            activation_path = Path(str(row.get("activation_manifest", "")))
            if not activation_path.is_file():
                raise FileNotFoundError
            activation = json.loads(activation_path.read_text(encoding="utf-8"))
            issues = []
            if activation.get("realm_id") != self.realm["id"]: issues.append("activation_realm_mismatch")
            if Path(str(activation.get("destination_realm_root", ""))).resolve() != self.root.resolve(): issues.append("activation_root_mismatch")
            expected_digest = row.get("activation_digest")
            if expected_digest and hashlib.sha256(activation_path.read_bytes()).hexdigest() != expected_digest: issues.append("activation_digest_mismatch")
            return {"status": "ready" if not issues else "invalid", "ok": not issues, "issues": issues, "path": str(activation_path)}
        except (OSError, StopIteration, json.JSONDecodeError):
            return {"status": "invalid", "ok": False, "issues": ["activation_missing"]}


class _SnapshotObjectIdentities(dict):
    """Keep exact identities consumed by this read without copying the live CAS index."""

    def __init__(self, retained):
        super().__init__()
        self._retained = retained

    def get(self, key, default=None):
        if key not in self:
            retained = self._retained.get(key)
            if retained is not None:
                self[key] = retained
        return super().get(key, default)


_ATTRIBUTED_CHANGES = 64
_READ_PROOF_STATEMENTS = 4096
_READ_PROOF_ROWS = 100_000
_READ_PROOF_BYTES = 16 * 1024 * 1024
_PLAIN_SELECT = re.compile(r"\s*SELECT[\s(*]", re.IGNORECASE)


def _row_bytes(row):
    """Cheap upper-ish measure of one row, taken before anything is copied or hashed."""
    return sum(len(value) if isinstance(value, (str, bytes)) else 8 for value in row)


def _statement_proof(execute, statements, expected=None):
    """Digest each read-only statement's result within a bounded work budget.

    Returns ``(schema_version, {statement: (digest, rows, bytes)})`` or None
    when the work would exceed the budget. The budget is charged row by row,
    before a row is copied into a representation, so one oversized row never
    costs more than its single fetch. With ``expected`` (the snapshot's proof),
    each statement is also bounded by what the snapshot saw, so a replay on the
    live database cannot outgrow it. The same function runs on the pinned
    snapshot and on the live connection, so equal values prove equal inputs.
    """
    rows_left, bytes_left = _READ_PROOF_ROWS, _READ_PROOF_BYTES
    digests = {}
    try:
        schema = tuple(execute("PRAGMA schema_version").fetchone())
        for key in statements:
            max_rows, max_bytes = rows_left, bytes_left
            if expected is not None:
                max_rows, max_bytes = min(max_rows, expected[key][1]), min(max_bytes, expected[key][2])
            cursor = execute(key[0], key[1])
            try:
                digest, rows, size = hashlib.sha256(), 0, 0
                while (row := cursor.fetchone()) is not None:
                    rows += 1
                    size += _row_bytes(row)
                    if rows > max_rows or size > max_bytes:
                        return None
                    digest.update(repr(tuple(row)).encode("utf-8", "surrogatepass"))
            finally:
                cursor.close()
            rows_left -= rows
            bytes_left -= size
            digests[key] = (digest.digest(), rows, size)
    except sqlite3.Error:
        return None
    return schema, digests


class _RecordingCursor(sqlite3.Cursor):
    """A snapshot cursor whose every statement is observed by its connection."""

    def execute(self, sql, parameters=()):
        self.connection._record_read(sql, parameters)
        return super().execute(sql, parameters)

    def executemany(self, sql, parameters):
        self.connection._poison_reads()
        return super().executemany(sql, parameters)

    def executescript(self, script):
        self.connection._poison_reads()
        return super().executescript(script)

    def __setattr__(self, name, value):
        if name == "row_factory":
            self.connection._poison_reads()
        super().__setattr__(name, value)


class _ReadSnapshotConnection(sqlite3.Connection):
    """Observe continuity of a query-only transaction for exact prefix reads."""

    _watching_history_prefix = False
    _history_prefix_unchanged = False
    _custom_authorizer = False
    # Distinct (sql, parameters) statements this snapshot executed, in first-use
    # order; None until a caller opts in with record_reads(). A statement that
    # cannot be replayed exactly poisons the record (see read_proof).
    _recorded_reads = None
    _reads_complete = True

    def record_reads(self, limit=_READ_PROOF_STATEMENTS):
        """Start keeping the exact statements run on this snapshot."""
        self._recorded_reads = {}
        self._read_limit = limit
        self._read_key_bytes = 0
        self._reads_complete = True

    def _poison_reads(self):
        """Anything the record cannot replay exactly makes it unusable as a proof."""
        self._reads_complete = False

    def _record_read(self, sql, parameters):
        reads = self._recorded_reads
        if reads is None or not self._reads_complete:
            return
        # Only plain SELECTs with positional parameters are replayed. A PRAGMA,
        # transaction control, write or CTE could change what later statements
        # mean, or cannot be shown read-only from its text.
        if (not isinstance(sql, str) or not isinstance(parameters, (tuple, list))
                or _PLAIN_SELECT.match(sql) is None):
            self._poison_reads()
            return
        key = (sql, tuple(parameters))
        try:
            known = key in reads
        except TypeError:
            self._poison_reads()
            return
        if not known:
            self._read_key_bytes += len(sql) + sum(len(value) if isinstance(value, (str, bytes)) else 8
                                                   for value in key[1])
            if len(reads) >= self._read_limit or self._read_key_bytes > _READ_PROOF_BYTES:
                self._poison_reads()
                return
            reads[key] = None

    def execute(self, sql, parameters=()):
        # Connection.execute opens its own unobserved cursor; use an observed one.
        return self.cursor().execute(sql, parameters)

    def executemany(self, sql, parameters):
        self._poison_reads()
        return super().executemany(sql, parameters)

    def executescript(self, script):
        self._poison_reads()
        return super().executescript(script)

    def cursor(self, factory=None):
        if factory is not None:
            self._poison_reads()
            return super().cursor(factory)
        return super().cursor(_RecordingCursor)

    def commit(self):
        self._poison_reads()
        return super().commit()

    def rollback(self):
        self._poison_reads()
        return super().rollback()

    def create_function(self, *args, **kwargs):
        self._poison_reads()
        return super().create_function(*args, **kwargs)

    def create_aggregate(self, *args, **kwargs):
        self._poison_reads()
        return super().create_aggregate(*args, **kwargs)

    def create_window_function(self, *args, **kwargs):
        self._poison_reads()
        return super().create_window_function(*args, **kwargs)

    def create_collation(self, *args, **kwargs):
        self._poison_reads()
        return super().create_collation(*args, **kwargs)

    def read_proof(self):
        """Digest of every recorded statement's result in the pinned snapshot, or None.

        A later caller replays the same statements on the live database; equal
        digests mean those inputs did not change. None means the record is not
        provably complete, still one read-only transaction, or within budget.
        """
        if self._recorded_reads is None or not self._reads_complete or not self.in_transaction:
            return None
        return _statement_proof(super().execute, self._recorded_reads)

    def __setattr__(self, name, value):
        # A changed factory can affect a fetch and restore itself before the
        # next check. SQL's authorizer does not observe Python conversion.
        if name in ("row_factory", "text_factory", "isolation_level") and value is not getattr(self, name, None):
            if self._recorded_reads is not None:
                super().__setattr__("_reads_complete", False)
            if self._history_prefix_unchanged:
                super().__setattr__("_history_prefix_unchanged", False)
        super().__setattr__(name, value)

    def _watch_history_prefix(self):
        if not self._watching_history_prefix and not self._custom_authorizer:
            self._watching_history_prefix = True
            self._history_prefix_unchanged = self.in_transaction and self._has_default_result_factories()
            if self._history_prefix_unchanged:
                super().set_authorizer(self._observe_snapshot_statement)
        return self._history_prefix_is_fixed

    def set_authorizer(self, callback):
        self._custom_authorizer = True
        self._history_prefix_unchanged = False
        self._poison_reads()
        return super().set_authorizer(callback)

    def _observe_snapshot_statement(self, action, *_):
        # A callback can end and restart BEGIN: in_transaction alone cannot
        # distinguish the two snapshots. Also fall back if any statement
        # could change query semantics (for example a PRAGMA or TEMP schema).
        if action not in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION,
                          sqlite3.SQLITE_RECURSIVE):
            self._history_prefix_unchanged = False
        return sqlite3.SQLITE_OK

    def _history_prefix_is_fixed(self):
        return self._history_prefix_unchanged and self.in_transaction and self._has_default_result_factories()

    def _has_default_result_factories(self):
        return self.row_factory is sqlite3.Row and self.text_factory is str


class TimelineReadSnapshot:
    """Query-only store view for the timeline verifier and retained media reads."""

    def __init__(self, live, connection):
        self.conn = connection
        self.db_path = live.db_path
        self.cas_root = live.cas_root
        self._mutex = threading.RLock()
        self.verified_cas = _SnapshotObjectIdentities(live.verified_cas)

    get_project = RealmStore.get_project
    get_managed_output = RealmStore.get_managed_output
    _project = RealmStore._project
    _managed_output_value = RealmStore._managed_output_value
    _managed_output_select = staticmethod(RealmStore._managed_output_select)
    _generation_publish_output_key = staticmethod(RealmStore._generation_publish_output_key)


# ---------------------------------------------------------------------------
# Reserved typed requirements-operation store (S35-4j, Plan 90 RS1.5 §11).
#
# This owns the immutable admission envelope, the append-only event chain and
# the operation/conflict index for `astrid.requirements-admission` operations.
# It is deliberately unwired: no daemon, service, backup, HTTP route or CLI
# command reads it, and no existing grant, selection or app-state function
# changes.  It is also deliberately *not* part of the realm format: the realm
# is a pinned, fingerprinted v33 inventory, so the typed rows live in one
# dedicated, owner-provisioned database.
#
# Currentness is not proved by this file.  The retained witness in
# `requirements_custody` is the separate filesystem anchor, and the two stores
# never share one atomic transaction.  The ordered protocol is:
#
#   W-prepare  the pending transition and its reservation are durably recorded
#              in the retained witness before any typed row is written;
#   DB-commit  one SQLite transaction inserts or advances the typed record,
#              its event and its conflict keys;
#   W-finalize the exact prepared transition is committed in the witness, and
#              success is returned only once both stores agree.
#
# Every entry point refuses admission while the witness holds a pending
# transition it did not make itself, or disagrees with the typed rows, and no
# path lowers a sequence, repairs a torn record or falls back to an empty one.
# ---------------------------------------------------------------------------
REQUIREMENTS_OPERATION_DB_NAME = "operations.sqlite3"
REQUIREMENTS_OPERATION_LOCK_NAME = "operations.lock"
REQUIREMENTS_OPERATION_ADMISSION_DOMAIN = "astrid.requirements-admission.draft1"
REQUIREMENTS_OPERATION_EVENT_DOMAIN = "astrid.requirements-event.draft1"
REQUIREMENTS_OPERATION_LIMITS = {
    "envelope_bytes": 2_097_152,
    "plan_bytes": 1_048_576,
    "event_bytes": 65_536,
    "journal_bytes": 8_388_608,
    "events": 8_192,
    "actions": 256,
    "attempts_per_action": 16,
    "depth": 32,
    "members": 4_096,
    "string_bytes": 4_096,
    "identifier_bytes": 256,
    "counter": (1 << 53) - 1,
}
REQUIREMENTS_OPERATION_BINDING_FIELDS = ("home_id", "home_epoch", "realm_id", "issuer_policy")
REQUIREMENTS_OPERATION_HEADER_FIELDS = frozenset({
    "schema", "operation_id", "request_id", "issuer_id", "issuer_policy_version",
    "producer_adapter_identity", "home_id", "home_epoch", "realm_id", "actor_id",
    "original_plan", "original_digest", "source_capture", "selected_target_binding",
    "expected_entry_binding", "authority_basis", "required_grant_bindings",
    "action_mapping", "lookup_binding",
})
REQUIREMENTS_OPERATION_LOOKUP_FIELDS = (
    "home_id", "home_epoch", "realm_id", "actor_id", "original_digest",
    "source_capture", "selected_target_binding", "expected_entry_binding",
)
REQUIREMENTS_OPERATION_ACTION_FIELDS = frozenset({
    "action_ref", "original_index", "requirement_id", "kind", "descriptor", "dependencies",
})
REQUIREMENTS_OPERATION_EVENT_KINDS = frozenset({
    "admitted", "action_started", "action_verified", "action_failed",
    "action_indeterminate", "restart_required", "restart_observed",
    "recovery_observed", "publication_prepared", "publication_observed",
})
REQUIREMENTS_OPERATION_ACTION_KINDS = frozenset({
    "action_started", "action_verified", "action_failed", "action_indeterminate",
    "restart_required", "restart_observed", "recovery_observed",
})
REQUIREMENTS_OPERATION_TRANSITIONS = {
    "admitted": frozenset({"action_started", "action_indeterminate",
                           "restart_required", "publication_prepared"}),
    "action_started": frozenset({"action_verified", "action_failed", "action_indeterminate"}),
    "action_failed": frozenset({"action_started", "recovery_observed"}),
    "action_indeterminate": frozenset({"recovery_observed"}),
    "action_verified": frozenset({"action_started", "restart_required", "publication_prepared"}),
    "restart_required": frozenset({"restart_observed"}),
    "restart_observed": frozenset({"action_started", "publication_prepared"}),
    "recovery_observed": frozenset({"action_started", "restart_required", "publication_prepared"}),
    "publication_prepared": frozenset({"publication_observed"}),
    "publication_observed": frozenset(),
}
_REQUIREMENTS_SHA256_HEX = frozenset("0123456789abcdef")


def _requirements_canonical(value, *, field):
    """Canonical bytes for one operation record: ASCII escaping, finite numbers."""
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"requirements operation {field} is not canonical JSON") from exc
    return text.encode("utf-8")


def _requirements_text(value, field, *, limit=None):
    if not isinstance(value, str) or not value:
        raise ValidationError(f"requirements operation {field} must be a non-empty string")
    limit = REQUIREMENTS_OPERATION_LIMITS["identifier_bytes"] if limit is None else limit
    try:
        encoded = value.encode("utf-8")
    except UnicodeError as exc:
        raise ValidationError(f"requirements operation {field} is not valid UTF-8") from exc
    if len(encoded) > limit or "\ufeff" in value or any(ord(character) < 32 for character in value):
        raise ValidationError(f"requirements operation {field} is out of bounds")
    return value


def _requirements_sha256(value, field):
    value = _requirements_text(value, field, limit=64)
    if len(value) != 64 or not set(value) <= _REQUIREMENTS_SHA256_HEX:
        raise ValidationError(f"requirements operation {field} must be a lowercase SHA-256")
    return value


def _requirements_operation_id(value):
    value = _requirements_text(value, "operation id", limit=32)
    if len(value) != 32 or not set(value) <= _REQUIREMENTS_SHA256_HEX:
        raise ValidationError("requirements operation id must be 32 lowercase hexadecimal characters")
    return value


def _requirements_counter(value, field, *, minimum=0):
    if type(value) is not int or value < minimum or value > REQUIREMENTS_OPERATION_LIMITS["counter"]:
        raise ValidationError(f"requirements operation {field} must be a bounded JSON-safe integer")
    return value


def _requirements_measure(value, *, depth=1):
    """Depth, container and decoded-string bounds for one operation record."""
    limits = REQUIREMENTS_OPERATION_LIMITS
    if depth > limits["depth"]:
        raise ValidationError("requirements operation document is nested deeper than the profile allows")
    if isinstance(value, dict):
        if len(value) > limits["members"]:
            raise ValidationError("requirements operation object has too many members")
        for key, member in value.items():
            _requirements_text(key, "member name", limit=limits["string_bytes"])
            _requirements_measure(member, depth=depth + 1)
    elif isinstance(value, (list, tuple)):
        if len(value) > limits["members"]:
            raise ValidationError("requirements operation array has too many members")
        for member in value:
            _requirements_measure(member, depth=depth + 1)
    elif isinstance(value, str):
        if len(value.encode("utf-8", "surrogatepass")) > limits["string_bytes"]:
            raise ValidationError("requirements operation string is out of bounds")
    elif value is None or isinstance(value, bool):
        return
    elif isinstance(value, int):
        _requirements_counter(value, "number", minimum=-limits["counter"])
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValidationError("requirements operation number is not finite")
    else:
        raise ValidationError("requirements operation document contains an unsupported value")


def _requirements_document(value, field, *, limit):
    encoded = _requirements_canonical(value, field=field)
    if len(encoded) > limit:
        raise ValidationError(f"requirements operation {field} exceeds its byte bound")
    return encoded


def _requirements_binding(binding):
    if not isinstance(binding, dict) or set(binding) != set(REQUIREMENTS_OPERATION_BINDING_FIELDS):
        raise ValidationError("requirements operation binding is invalid")
    home_epoch = binding["home_epoch"]
    if type(home_epoch) is not int or home_epoch < 0:
        raise ValidationError("requirements operation home epoch is invalid")
    return {"home_id": _requirements_text(binding["home_id"], "home id"),
            "home_epoch": home_epoch,
            "realm_id": _requirements_text(binding["realm_id"], "realm id"),
            "issuer_policy": _requirements_text(binding["issuer_policy"], "issuer policy")}


def requirements_operation_action_refs(header):
    """The frozen original action identities, in their immutable declared order."""
    return [action["action_ref"] for action in header["action_mapping"]]


def requirements_operation_lookup_binding(header):
    """The full canonical lookup tuple (§11.3): home, actor, D0 and every binding."""
    return {field: header[field] for field in REQUIREMENTS_OPERATION_LOOKUP_FIELDS}


def requirements_operation_validate_header(header):
    """Validate and return one closed, bounded `astrid.requirements-admission.draft1`."""
    if not isinstance(header, dict) or set(header) != REQUIREMENTS_OPERATION_HEADER_FIELDS:
        raise ValidationError("requirements admission header is not the closed draft1 record")
    if header["schema"] != REQUIREMENTS_OPERATION_ADMISSION_DOMAIN:
        raise ValidationError("requirements admission header version is unsupported")
    normalized = dict(header)
    normalized["operation_id"] = _requirements_operation_id(header["operation_id"])
    for field in ("request_id", "issuer_id", "issuer_policy_version",
                  "producer_adapter_identity", "home_id", "realm_id", "actor_id"):
        normalized[field] = _requirements_text(header[field], field)
    normalized["home_epoch"] = _requirements_counter(header["home_epoch"], "home epoch")
    normalized["original_digest"] = _requirements_sha256(header["original_digest"], "original digest")
    for field in ("original_plan", "source_capture", "selected_target_binding",
                  "expected_entry_binding", "authority_basis", "lookup_binding"):
        if not isinstance(header[field], dict):
            raise ValidationError(f"requirements admission header {field} must be an object")
    for field in ("required_grant_bindings", "action_mapping"):
        if not isinstance(header[field], list):
            raise ValidationError(f"requirements admission header {field} must be an array")
    if len(header["action_mapping"]) > REQUIREMENTS_OPERATION_LIMITS["actions"]:
        raise ValidationError("requirements admission header declares too many actions")
    refs = []
    indexes = set()
    for action in header["action_mapping"]:
        if not isinstance(action, dict) or set(action) != REQUIREMENTS_OPERATION_ACTION_FIELDS:
            raise ValidationError("requirements admission action is not the closed draft1 record")
        ref = _requirements_text(action["action_ref"], "action reference")
        _requirements_counter(action["original_index"], "original action index")
        _requirements_text(action["requirement_id"], "requirement id")
        _requirements_text(action["kind"], "action kind", limit=64)
        if not isinstance(action["descriptor"], dict) or not isinstance(action["dependencies"], list):
            raise ValidationError("requirements admission action descriptor is invalid")
        if ref in refs or action["original_index"] in indexes:
            raise ValidationError("requirements admission action mapping is not one-to-one")
        refs.append(ref)
        indexes.add(action["original_index"])
    for action in header["action_mapping"]:
        for dependency in action["dependencies"]:
            dependency = _requirements_text(dependency, "action dependency")
            if dependency not in refs or dependency == action["action_ref"]:
                raise ValidationError("requirements admission action dependency is not a declared action")
    if header["lookup_binding"] != requirements_operation_lookup_binding(header):
        raise ValidationError("requirements admission lookup binding does not match the header")
    _requirements_measure(normalized)
    _requirements_document(normalized["original_plan"], "original plan",
                           limit=REQUIREMENTS_OPERATION_LIMITS["plan_bytes"])
    _requirements_document(normalized, "admission envelope",
                           limit=REQUIREMENTS_OPERATION_LIMITS["envelope_bytes"])
    return normalized


def requirements_operation_header_sha256(header):
    encoded = _requirements_canonical(header, field="admission header")
    return hashlib.sha256(REQUIREMENTS_OPERATION_ADMISSION_DOMAIN.encode("utf-8") + b"\0"
                          + encoded).hexdigest()


def requirements_operation_lookup_sha256(header):
    encoded = _requirements_canonical(requirements_operation_lookup_binding(header),
                                      field="lookup binding")
    return hashlib.sha256(encoded).hexdigest()


def requirements_operation_conflict_keys(header):
    """Stable conflict keys: the full lookup, the request, installation and entry."""
    installation = hashlib.sha256(_requirements_canonical(
        header["selected_target_binding"], field="installation binding")).hexdigest()
    entry = hashlib.sha256(_requirements_canonical(
        header["expected_entry_binding"], field="entry binding")).hexdigest()
    return (("lookup", requirements_operation_lookup_sha256(header)),
            ("request", header["request_id"]),
            ("installation", installation),
            ("entry", entry))


def requirements_operation_event_body(record, *, sequence, previous_event_sha256, kind,
                                      action_ref, attempt, phase, publication_ref,
                                      input_identity_ref, target_binding_ref, writer_ref,
                                      evidence_ref, known_effects, error_code, retry_disposition):
    """One closed, bounded `astrid.requirements-event.draft1` body."""
    return {
        "schema": REQUIREMENTS_OPERATION_EVENT_DOMAIN,
        "operation_id": record["operation_id"],
        "home_id": record["home_id"],
        "home_epoch": record["home_epoch"],
        "realm_id": record["realm_id"],
        "actor_id": record["actor_id"],
        "header_sha256": record["header_sha256"],
        "original_digest": record["original_digest"],
        "sequence": sequence,
        "previous_event_sha256": previous_event_sha256,
        "kind": kind,
        "action_ref": action_ref,
        "attempt": attempt,
        "phase": phase,
        "publication_ref": publication_ref,
        "input_identity_ref": input_identity_ref,
        "target_binding_ref": target_binding_ref,
        "writer_ref": writer_ref,
        "evidence_ref": evidence_ref,
        "known_effects": known_effects,
        "error_code": error_code,
        "retry_disposition": retry_disposition,
    }


def requirements_operation_event_sha256(body):
    encoded = _requirements_canonical(body, field="event")
    return hashlib.sha256(REQUIREMENTS_OPERATION_EVENT_DOMAIN.encode("utf-8") + b"\0"
                          + encoded).hexdigest()


def _requirements_event_body_checked(body):
    _requirements_measure(body)
    _requirements_document(body, "event", limit=REQUIREMENTS_OPERATION_LIMITS["event_bytes"])
    for field in ("input_identity_ref", "target_binding_ref", "writer_ref", "evidence_ref",
                  "error_code", "retry_disposition", "publication_ref"):
        if body[field] is not None:
            _requirements_text(body[field], field)
    if body["known_effects"] is not None and not isinstance(body["known_effects"], dict):
        raise ValidationError("requirements event known effects must be an object")
    return body


class RequirementsOperationStore:
    """The one typed writer for a requirements-operation store (§11.3-11.6).

    See the module comment above for the two-store protocol.  Nothing here
    claims that the retained witness and these rows share a transaction: a
    crash between them leaves the witness pending, and every later call refuses
    until the exact prepared transition is committed or recovered.
    """

    def __init__(self, root, *, support_root, binding, required_key_id=None):
        from . import requirements_custody as custody

        self._custody = custody
        self.root = Path(root)
        self.support_root = Path(support_root)
        self.binding = _requirements_binding(binding)
        if self.root.is_symlink() or not self.root.is_dir():
            raise ConflictError("requirements operation root is not an ordinary directory")
        self.db_path = self.root / REQUIREMENTS_OPERATION_DB_NAME
        self.lock_path = self.root / REQUIREMENTS_OPERATION_LOCK_NAME
        if self.db_path.is_symlink() or not self.db_path.is_file():
            raise ConflictError("requirements operation store is missing")
        if self.lock_path.is_symlink() or not self.lock_path.is_file():
            raise ConflictError("requirements operation lock is missing")
        self.required_key_id = required_key_id
        self._mutex = threading.RLock()
        self._verify_meta()
        self.key_id = self._custody_state()["key_id"]

    # -- provisioning ------------------------------------------------------

    @classmethod
    def initialize(cls, root, *, support_root, binding):
        """Create one fresh typed store beside an already enrolled witness."""
        from . import requirements_custody as custody

        root = Path(root)
        binding = _requirements_binding(binding)
        if root.is_symlink() or not root.is_dir():
            raise ConflictError("requirements operation root must be an existing ordinary directory")
        state = custody.read_witness(support_root, binding)
        db_path = root / REQUIREMENTS_OPERATION_DB_NAME
        lock_path = root / REQUIREMENTS_OPERATION_LOCK_NAME
        if (db_path.exists() or db_path.is_symlink()
                or lock_path.exists() or lock_path.is_symlink()):
            raise ConflictError("requirements operation store is already provisioned")
        try:
            for path in (db_path, lock_path):
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            connection = sqlite3.connect(str(db_path))
            try:
                connection.execute("PRAGMA foreign_keys=ON")
                connection.executescript(REQUIREMENTS_OPERATION_SCHEMA_SQL)
                connection.execute(
                    "INSERT INTO requirements_operation_meta(id, format_id, version, home_id, "
                    "home_epoch, realm_id, issuer_policy, created_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?)",
                    (REQUIREMENTS_OPERATION_FORMAT_ID, REQUIREMENTS_OPERATION_SCHEMA_VERSION,
                     binding["home_id"], binding["home_epoch"], binding["realm_id"],
                     binding["issuer_policy"], now()),
                )
                connection.commit()
            finally:
                connection.close()
            fd = os.open(db_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            platform.fsync_directory(root)
        except ConflictError:
            raise
        except (OSError, ValueError, TypeError, sqlite3.DatabaseError) as exc:
            raise ConflictError("requirements operation store cannot be provisioned safely") from exc
        store = cls(root, support_root=support_root, binding=binding)
        return {**store.binding, "key_id": state["key_id"], "format_id": store.format_id,
                "version": REQUIREMENTS_OPERATION_SCHEMA_VERSION, "store": store}

    # -- readers -----------------------------------------------------------

    def read(self, operation_id):
        """One admitted operation with its complete event chain, cross-checked."""
        operation_id = _requirements_operation_id(operation_id)
        row = self._row(operation_id)
        if row is None:
            raise ConflictError("requirements operation is not admitted")
        state = self._custody_state()
        self._assert_agrees(row, state)
        return {"record": row, "events": self._events(operation_id),
                "witness_sequence": state["sequence"], "pending": state["pending"]}

    def currentness(self):
        """The current custody view, refused unless both stores agree exactly."""
        state = self._custody_state()
        with self._connection() as connection:
            rows = [dict(row) for row in connection.execute(
                "SELECT * FROM requirements_operations ORDER BY operation_id").fetchall()]
        observed = {row["operation_id"]: [row["header_sha256"], row["witness_sequence"],
                                          row["head_event_sha256"], row["phase"], row["state"]]
                    for row in rows}
        retained = {operation_id: [record["header_sha256"], record["committed_sequence"],
                                   record["committed_event_sha256"], record["committed_phase"],
                                   record["state"]]
                    for operation_id, record in state["operations"].items()}
        if observed != retained:
            raise ConflictError("requirements operation custody disagrees with the retained witness")
        return {"home_id": self.binding["home_id"], "home_epoch": self.binding["home_epoch"],
                "realm_id": self.binding["realm_id"], "issuer_policy": self.binding["issuer_policy"],
                "key_id": state["key_id"], "witness_sequence": state["sequence"],
                "pending": state["pending"], "operations": observed}

    # -- the two-store write protocol --------------------------------------

    def admit(self, header, *, phase="admitted", publication_ref=None,
              input_identity_ref=None, target_binding_ref=None, writer_ref=None,
              evidence_ref=None, known_effects=None, error_code=None, retry_disposition=None):
        """Issue one immutable admission, or resolve an exact retained replay."""
        header = requirements_operation_validate_header(header)
        self._assert_binding(header)
        record = self._record(header)
        envelope = _requirements_canonical(header, field="admission envelope")
        conflicts = requirements_operation_conflict_keys(header)
        body = _requirements_event_body_checked(requirements_operation_event_body(
            record, sequence=0, previous_event_sha256=None, kind="admitted", action_ref=None,
            attempt=1, phase=_requirements_text(phase, "phase", limit=64),
            publication_ref=publication_ref, input_identity_ref=input_identity_ref,
            target_binding_ref=target_binding_ref, writer_ref=writer_ref,
            evidence_ref=evidence_ref, known_effects=known_effects, error_code=error_code,
            retry_disposition=retry_disposition))
        transition = self._transition(body, phase=body["phase"],
                                      publication_ref=publication_ref, terminal=False)
        with self._serializer():
            state = self._custody_state()
            committed = self._row(record["operation_id"])
            if committed is not None:
                if committed["envelope_json"] != envelope.decode("utf-8"):
                    raise ConflictError("requirements operation identity conflicts with the retained record")
                if state["pending"]:
                    # W-prepare and DB-commit both survived and only W-finalize was lost:
                    # finish that exact retained transition, never issue a second admission.
                    retained = state["operations"].get(record["operation_id"])
                    if retained is None or retained["prepared"] is None:
                        raise ConflictError("requirements operation custody has a pending transition")
                    self._assert_retained_prepared(retained, transition)
                    return self._witness_finalize(
                        record, transition, row=committed,
                        prepared_sequence=retained["prepared"]["sequence"])
                self._assert_agrees(committed, state)
                return self._receipt(committed, replay=True)
            retained = state["operations"].get(record["operation_id"])
            if retained is not None and retained["committed_phase"] != "reserved":
                raise ConflictError("requirements operation is retained but missing from the typed store")
            if state["pending"] and state["pending"] != [record["operation_id"]]:
                raise ConflictError("requirements operation custody has a pending transition")
            prepared = self._witness_prepare(record, transition, retained=retained, state=state)
            row = self._commit_admission(record, envelope, body, prepared, conflicts)
            return self._witness_finalize(record, transition, row=row,
                                          prepared_sequence=prepared["sequence"])

    def append_event(self, operation_id, *, kind, phase=None, action_ref=None, attempt=1,
                     publication_ref=None, input_identity_ref=None, target_binding_ref=None,
                     writer_ref=None, evidence_ref=None, known_effects=None, error_code=None,
                     retry_disposition=None):
        """Append one verified next event through the same three phases."""
        operation_id = _requirements_operation_id(operation_id)
        if kind not in REQUIREMENTS_OPERATION_EVENT_KINDS or kind == "admitted":
            raise ValidationError("requirements event kind is not an appendable transition")
        phase = _requirements_text(kind if phase is None else phase, "phase", limit=64)
        with self._serializer():
            state = self._custody_state()
            row = self._row(operation_id)
            if row is None:
                if state["pending"] and state["pending"] != [operation_id]:
                    raise ConflictError("requirements operation custody has a pending transition")
                retained = state["operations"].get(operation_id)
                if retained is None or retained["committed_phase"] == "reserved":
                    raise ConflictError("requirements operation is not admitted")
                raise ConflictError(
                    "requirements operation is retained but missing from the typed store")
            self._assert_agrees(row, state)
            if row["state"] == "terminal":
                raise ConflictError("requirements operation is already terminal")
            header = json.loads(row["envelope_json"])
            refs = requirements_operation_action_refs(header)
            if kind in REQUIREMENTS_OPERATION_ACTION_KINDS:
                action_ref = _requirements_text(action_ref, "action reference")
                if action_ref not in refs:
                    raise ConflictError("requirements event names an action outside the admission")
            elif action_ref is not None:
                raise ConflictError("requirements event kind does not bind an action")
            attempt = _requirements_counter(attempt, "attempt", minimum=1)
            replayed = self._existing_event(row["operation_id"], kind=kind, action_ref=action_ref,
                                            attempt=attempt)
            if replayed is not None:
                if requirements_operation_event_sha256(replayed) != requirements_operation_event_sha256(
                        _requirements_event_body_checked(requirements_operation_event_body(
                            row, sequence=replayed["sequence"],
                            previous_event_sha256=replayed["previous_event_sha256"], kind=kind,
                            action_ref=action_ref, attempt=attempt, phase=phase,
                            publication_ref=publication_ref, input_identity_ref=input_identity_ref,
                            target_binding_ref=target_binding_ref, writer_ref=writer_ref,
                            evidence_ref=evidence_ref, known_effects=known_effects,
                            error_code=error_code, retry_disposition=retry_disposition))):
                    raise ConflictError("requirements event conflicts with the committed event")
                return self._receipt(row, replay=True)
            if (kind not in REQUIREMENTS_OPERATION_ACTION_KINDS
                    and self._existing_event(row["operation_id"], kind=kind, action_ref=None,
                                             attempt=attempt) is not None):
                raise ConflictError("requirements event transition is already committed")
            if kind not in REQUIREMENTS_OPERATION_TRANSITIONS[row["phase"]]:
                raise ConflictError("requirements event is not a legal successor of the committed phase")
            attempt = self._attempt(row, action_ref=action_ref, attempt=attempt)
            terminal = kind == "publication_observed"
            body = _requirements_event_body_checked(requirements_operation_event_body(
                row, sequence=row["journal_sequence"] + 1,
                previous_event_sha256=row["head_event_sha256"], kind=kind, action_ref=action_ref,
                attempt=attempt, phase=phase, publication_ref=publication_ref,
                input_identity_ref=input_identity_ref, target_binding_ref=target_binding_ref,
                writer_ref=writer_ref, evidence_ref=evidence_ref, known_effects=known_effects,
                error_code=error_code, retry_disposition=retry_disposition))
            transition = self._transition(body, phase=phase, publication_ref=publication_ref,
                                          terminal=terminal)
            self._assert_journal_room(row["operation_id"], body)
            prepared = self._witness_prepare(row, transition, retained=state["operations"].get(
                row["operation_id"]), state=state)
            committed = self._commit_event(row, body, prepared, terminal=terminal)
            return self._witness_finalize(row, transition, row=committed,
                                          prepared_sequence=prepared["sequence"])

    def _witness_prepare(self, record, transition, *, retained, state):
        if state["pending"] and state["pending"] != [record["operation_id"]]:
            raise ConflictError("requirements operation custody has a pending transition")
        if retained is None:
            reservation = self._custody.reserve_operation(
                self.support_root, self.binding, operation_id=record["operation_id"],
                header_sha256=record["header_sha256"], lookup_sha256=record["lookup_sha256"],
                request_id=record["request_id"], resource_key=record["resource_key"],
                required_key_id=self.required_key_id)
            sequence = reservation["sequence"]
        elif retained["state"] == "terminal":
            raise ConflictError("requirements operation is terminal in the retained witness")
        else:
            if (retained["header_sha256"] != record["header_sha256"]
                    or retained["lookup_sha256"] != record["lookup_sha256"]
                    or retained["request_id"] != record["request_id"]
                    or retained["resource_key"] != record["resource_key"]):
                raise ConflictError("requirements operation reservation does not match the retained witness")
            sequence = retained["committed_sequence"]
            self._assert_retained_prepared(retained, transition)
        prepared = self._custody.prepare_transition(
            self.support_root, self.binding, operation_id=record["operation_id"],
            transition=transition, expected_sequence=sequence, required_key_id=self.required_key_id)
        return {"sequence": prepared["sequence"], "transition": transition}

    def _witness_finalize(self, record, transition, *, row, prepared_sequence):
        committed = self._custody.finalize_transition(
            self.support_root, self.binding, operation_id=record["operation_id"],
            transition=transition, expected_sequence=prepared_sequence,
            required_key_id=self.required_key_id)
        if (committed["sequence"] != row["witness_sequence"]
                or committed["event_sha256"] != row["head_event_sha256"]
                or committed["phase"] != row["phase"]
                or committed["state"] != row["state"]):
            raise ConflictError("requirements operation custody does not match the committed record")
        return self._receipt(row, replay=False)

    @staticmethod
    def _assert_retained_prepared(retained, transition):
        """A retained successor, when present, must be exactly the one being committed."""
        prepared = retained["prepared"]
        if prepared is None:
            return
        saved = prepared["transition"]
        for field in ("event_sha256", "phase", "publication_ref", "terminal"):
            if saved[field] != transition[field]:
                raise ConflictError("requirements operation has a different prepared transition")

    def _commit_admission(self, record, envelope, body, prepared, conflicts):
        event_sha256 = prepared["transition"]["event_sha256"]
        stamp = now()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                clash = connection.execute(
                    "SELECT operation_id FROM requirements_operations WHERE operation_id=? "
                    "OR request_id=? OR lookup_sha256=?",
                    (record["operation_id"], record["request_id"], record["lookup_sha256"])).fetchone()
                if clash is not None:
                    raise ConflictError("requirements operation is already admitted")
                for kind, key in conflicts:
                    claimed = connection.execute(
                        "SELECT operation_id FROM requirements_operation_conflicts "
                        "WHERE kind=? AND key=? AND resolved_at IS NULL", (kind, key)).fetchone()
                    if claimed is not None:
                        raise ConflictError(f"requirements operation {kind} is already reserved")
                connection.execute(
                    "INSERT INTO requirements_operations(operation_id, request_id, lookup_sha256, "
                    "header_sha256, original_digest, envelope_json, envelope_bytes, home_id, home_epoch, "
                    "realm_id, actor_id, issuer_id, resource_key, witness_sequence, journal_sequence, "
                    "head_event_sha256, phase, publication_ref, state, admitted_at, updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (record["operation_id"], record["request_id"], record["lookup_sha256"],
                     record["header_sha256"], record["original_digest"], envelope.decode("utf-8"),
                     len(envelope), record["home_id"], record["home_epoch"], record["realm_id"],
                     record["actor_id"], record["issuer_id"], record["resource_key"],
                     prepared["sequence"], 0, event_sha256, body["phase"], body["publication_ref"],
                     "active", stamp, stamp))
                self._insert_event(connection, record["operation_id"], body, event_sha256, stamp)
                for kind, key in conflicts:
                    connection.execute(
                        "INSERT INTO requirements_operation_conflicts(kind, key, operation_id, "
                        "resolved_at, created_at) VALUES (?, ?, ?, NULL, ?)",
                        (kind, key, record["operation_id"], stamp))
                self._insert_transition(connection, record["operation_id"], prepared, 0, stamp)
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
        row = self._row(record["operation_id"])
        if row is None:
            raise ConflictError("requirements operation commit did not persist")
        return row

    def _commit_event(self, previous, body, prepared, *, terminal):
        event_sha256 = prepared["transition"]["event_sha256"]
        stamp = now()
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                updated = connection.execute(
                    "UPDATE requirements_operations SET journal_sequence=?, head_event_sha256=?, "
                    "phase=?, publication_ref=?, state=?, witness_sequence=?, updated_at=? "
                    "WHERE operation_id=? AND journal_sequence=? AND head_event_sha256=?",
                    (body["sequence"], event_sha256, body["phase"], body["publication_ref"],
                     "terminal" if terminal else "active", prepared["sequence"],
                     stamp, previous["operation_id"], previous["journal_sequence"],
                     previous["head_event_sha256"]))
                if updated.rowcount != 1:
                    raise ConflictError("requirements operation advanced under a stale predecessor")
                self._insert_event(connection, previous["operation_id"], body, event_sha256, stamp)
                if terminal:
                    connection.execute(
                        "UPDATE requirements_operation_conflicts SET resolved_at=? "
                        "WHERE operation_id=? AND kind IN ('installation', 'entry') "
                        "AND resolved_at IS NULL", (stamp, previous["operation_id"]))
                self._insert_transition(connection, previous["operation_id"], prepared,
                                        body["sequence"], stamp)
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
        row = self._row(previous["operation_id"])
        if row is None:
            raise ConflictError("requirements operation commit did not persist")
        return row

    # -- internals ---------------------------------------------------------

    @property
    def format_id(self):
        return REQUIREMENTS_OPERATION_FORMAT_ID

    def _record(self, header):
        return {"operation_id": header["operation_id"], "request_id": header["request_id"],
                "lookup_sha256": requirements_operation_lookup_sha256(header),
                "header_sha256": requirements_operation_header_sha256(header),
                "original_digest": header["original_digest"], "home_id": header["home_id"],
                "home_epoch": header["home_epoch"], "realm_id": header["realm_id"],
                "actor_id": header["actor_id"], "issuer_id": header["issuer_id"],
                "resource_key": dict(requirements_operation_conflict_keys(header))["installation"]}

    def _transition(self, body, *, phase, publication_ref, terminal):
        event_sha256 = requirements_operation_event_sha256(body)
        transition = {"event_sha256": event_sha256, "phase": phase,
                      "publication_ref": publication_ref, "terminal": bool(terminal)}
        return transition

    def _attempt(self, row, *, action_ref, attempt):
        attempt = _requirements_counter(attempt, "attempt", minimum=1)
        if attempt > REQUIREMENTS_OPERATION_LIMITS["attempts_per_action"]:
            raise ValidationError("requirements action attempt exceeds the profile bound")
        if action_ref is None:
            return attempt
        with self._connection() as connection:
            highest = connection.execute(
                "SELECT MAX(attempt) FROM requirements_operation_events "
                "WHERE operation_id=? AND action_ref=?", (row["operation_id"], action_ref)).fetchone()[0]
        if highest is not None and not 0 <= attempt - highest <= 1:
            raise ConflictError("requirements action attempt is not monotone")
        return attempt

    def _existing_event(self, operation_id, *, kind, action_ref, attempt):
        """The committed event with this action/attempt identity, if one exists."""
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM requirements_operation_events WHERE operation_id=? AND kind=? "
                "AND attempt=? AND action_ref IS ?",
                (operation_id, kind, attempt, action_ref)).fetchall()
        if not rows:
            return None
        return json.loads(rows[0]["body_json"])

    def _assert_journal_room(self, operation_id, body):
        with self._connection() as connection:
            used, count = connection.execute(
                "SELECT COALESCE(SUM(event_bytes), 0), COUNT(*) FROM requirements_operation_events "
                "WHERE operation_id=?", (operation_id,)).fetchone()
        size = len(_requirements_canonical(body, field="event")) + 1
        if (count + 1 > REQUIREMENTS_OPERATION_LIMITS["events"]
                or used + size > REQUIREMENTS_OPERATION_LIMITS["journal_bytes"]):
            raise ConflictError("requirements operation journal is at its bound")

    def _insert_event(self, connection, operation_id, body, event_sha256, stamp):
        connection.execute(
            "INSERT INTO requirements_operation_events(operation_id, sequence, event_sha256, "
            "previous_event_sha256, kind, attempt, action_ref, body_json, event_bytes, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (operation_id, body["sequence"], event_sha256, body["previous_event_sha256"],
             body["kind"], body["attempt"], body["action_ref"],
             _requirements_canonical(body, field="event").decode("utf-8"),
             len(_requirements_canonical(body, field="event")), stamp))

    def _insert_transition(self, connection, operation_id, prepared, journal_sequence, stamp):
        transition = prepared["transition"]
        transition_sha256 = hashlib.sha256(canonical_json(transition).encode("utf-8")).hexdigest()
        receipt = {"operation_id": operation_id, "event_sha256": transition["event_sha256"],
                   "phase": transition["phase"], "publication_ref": transition["publication_ref"],
                   "terminal": transition["terminal"], "journal_sequence": journal_sequence,
                   "witness_sequence": prepared["sequence"]}
        connection.execute(
            "INSERT INTO requirements_operation_transitions(operation_id, transition_sha256, "
            "witness_sequence, journal_sequence, phase, receipt_json, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (operation_id, transition_sha256, prepared["sequence"], journal_sequence,
             transition["phase"], _requirements_canonical(receipt, field="receipt").decode("utf-8"),
             stamp))

    def _assert_binding(self, header):
        for field in ("home_id", "home_epoch", "realm_id"):
            if header[field] != self.binding[field]:
                raise ConflictError("requirements operation belongs to a different home")
        if header["issuer_policy_version"] != self.binding["issuer_policy"]:
            raise ConflictError("requirements operation issuer policy is not the enrolled policy")

    def _assert_agrees(self, row, state):
        record = state["operations"].get(row["operation_id"])
        if record is None:
            raise ConflictError("requirements operation is missing from the retained witness")
        if (record["header_sha256"] != row["header_sha256"]
                or record["committed_sequence"] != row["witness_sequence"]
                or record["committed_event_sha256"] != row["head_event_sha256"]
                or record["committed_phase"] != row["phase"]
                or record["state"] != row["state"]
                or record["lookup_sha256"] != row["lookup_sha256"]
                or record["request_id"] != row["request_id"]
                or record["resource_key"] != row["resource_key"]):
            raise ConflictError("requirements operation custody disagrees with the retained witness")

    def _receipt(self, row, *, replay):
        return {"operation_id": row["operation_id"], "state": row["state"],
                "witness_sequence": row["witness_sequence"],
                "journal_sequence": row["journal_sequence"],
                "event_sha256": row["head_event_sha256"], "phase": row["phase"],
                "publication_ref": row["publication_ref"], "replay": replay}

    def _custody_state(self):
        return self._custody.read_witness(self.support_root, self.binding,
                                          required_key_id=self.required_key_id)

    @contextmanager
    def _serializer(self):
        """The distinct short-home serializer: never holds a database transaction open."""
        with self._mutex, platform.file_lock(self.lock_path):
            yield

    @contextmanager
    def _connection(self):
        connection = sqlite3.connect(str(self.db_path))
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")
        try:
            yield connection
        finally:
            connection.close()

    def _row(self, operation_id):
        with self._connection() as connection:
            row = connection.execute("SELECT * FROM requirements_operations WHERE operation_id=?",
                                     (operation_id,)).fetchone()
        return dict(row) if row is not None else None

    def _events(self, operation_id):
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM requirements_operation_events WHERE operation_id=? ORDER BY sequence",
                (operation_id,)).fetchall()
        return [dict(row) for row in rows]

    def _verify_meta(self):
        with self._connection() as connection:
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if set(REQUIREMENTS_OPERATION_TABLES) - tables:
                raise ConflictError("requirements operation store format is incomplete")
            for table, columns in REQUIREMENTS_OPERATION_TABLES.items():
                actual = {row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')}
                if columns - actual:
                    raise ConflictError("requirements operation store format is incomplete")
            rows = connection.execute(
                "SELECT format_id, version, home_id, home_epoch, realm_id, issuer_policy "
                "FROM requirements_operation_meta WHERE id=1").fetchall()
        if len(rows) != 1:
            raise ConflictError("requirements operation store identity is invalid")
        identity = tuple(rows[0])
        if identity[:2] != (REQUIREMENTS_OPERATION_FORMAT_ID,
                            REQUIREMENTS_OPERATION_SCHEMA_VERSION):
            raise ConflictError("requirements operation store version is unsupported")
        if identity[2:] != tuple(self.binding[field]
                                 for field in REQUIREMENTS_OPERATION_BINDING_FIELDS):
            raise ConflictError("requirements operation store belongs to a different home")

    def close(self):
        """No long-lived connection is retained; present for symmetry."""
        return None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
