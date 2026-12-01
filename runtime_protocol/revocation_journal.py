"""Protected, monotone revocation floor outside the realm backup.

The support root and its journal integrity key are operator custody, not
part of a realm restore or backup-authentication key rotation. Keep only the highest revoked generation for each
realm/actor/exact grant; a later approval never erases that evidence. Retain
hashed reapproval retry identities so a rolled-back command receipt cannot
turn a historical request into a new approval. The
atomic file and its persistent lock must survive realm replacement together.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import stat
from contextlib import contextmanager
from pathlib import Path

from . import platform
from .dirfd import (filesystem as os, absolute_path, capture_parent, close_pinned,
                    ensure_parent_at, open_directory_chain, validate_created_parent,
                    write_bytes_at)
from .errors import ConflictError
from .util import canonical_json

JOURNAL_NAME = "grant-revocations.json"
LOCK_NAME = "grant-revocations.lock"
KEY_NAME = "grant-revocations.key"
BACKUP_KEY_NAME = "backup-auth.key"
_FIELDS = {"grant_id", "kind", "subject", "digest", "generation"}


def _read_regular(parent_fd, name):
    fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                 getattr(os, "O_NONBLOCK", 0), dir_fd=parent_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ConflictError("revocation journal entry is not a regular file")
        with os.fdopen(os.dup(fd), "rb") as stream:
            return stream.read()
    finally:
        os.close(fd)


def _exists(parent_fd, name):
    try:
        os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _entry(entry):
    if not isinstance(entry, dict) or set(entry) != _FIELDS:
        raise ConflictError("invalid revocation journal entry")
    kind, subject, digest, generation = (entry["kind"], entry["subject"],
                                         entry["digest"], entry["generation"])
    if (kind not in ("pack", "model", "node") or not isinstance(subject, str)
            or not subject or len(subject) > 96 or not isinstance(digest, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            or type(generation) is not int or generation < 1):
        raise ConflictError("invalid revocation journal identity or generation")
    expected = kind + "-" + hashlib.sha256(
        canonical_json([kind, subject, digest]).encode("utf-8")).hexdigest()[:24]
    if entry["grant_id"] != expected:
        raise ConflictError("revocation journal grant identity mismatch")
    return dict(entry)


def _validate(payload):
    if (not isinstance(payload, dict) or set(payload) != {"format_version", "realms"}
            or payload["format_version"] != 1 or not isinstance(payload["realms"], dict)):
        raise ConflictError("invalid revocation journal format")
    for realm_id, snapshot in payload["realms"].items():
        if (not isinstance(realm_id, str) or not realm_id or not isinstance(snapshot, dict)
                or set(snapshot) not in ({"sequence", "actors"}, {"sequence", "actors", "reapprovals"})
                or type(snapshot["sequence"]) is not int or snapshot["sequence"] < 0
                or not isinstance(snapshot["actors"], dict)):
            raise ConflictError("invalid revocation journal realm")
        for actor, grants in snapshot["actors"].items():
            if not isinstance(actor, str) or not actor or not isinstance(grants, dict):
                raise ConflictError("invalid revocation journal actor")
            for grant_id, entry in grants.items():
                if _entry(entry)["grant_id"] != grant_id:
                    raise ConflictError("revocation journal entry key mismatch")
        retries = snapshot.get("reapprovals", {})
        if not isinstance(retries, dict):
            raise ConflictError("invalid revocation journal reapproval identities")
        for actor, kinds in retries.items():
            if not isinstance(actor, str) or not actor or not isinstance(kinds, dict):
                raise ConflictError("invalid revocation journal reapproval actor")
            for kind, keys in kinds.items():
                if kind not in ("pack", "model", "node") or not isinstance(keys, dict):
                    raise ConflictError("invalid revocation journal reapproval kind")
                for digest, grant_id in keys.items():
                    if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                            or not isinstance(grant_id, str)
                            or not re.fullmatch(kind + r"-[0-9a-f]{24}", grant_id)):
                        raise ConflictError("invalid revocation journal reapproval identity")


def _mac(payload, key):
    return hmac.new(key, canonical_json(payload).encode("utf-8"), hashlib.sha256).hexdigest()


def _load(parent_fd, key):
    envelope = json.loads(_read_regular(parent_fd, JOURNAL_NAME).decode("utf-8"))
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "hmac"}:
        raise ConflictError("invalid revocation journal envelope")
    payload, signature = envelope["payload"], envelope["hmac"]
    if not isinstance(signature, str) or not hmac.compare_digest(signature, _mac(payload, key)):
        raise ConflictError("revocation journal authentication failed")
    _validate(payload)
    return payload


def _key(parent_fd, *, initialize=False):
    try:
        key = _read_regular(parent_fd, KEY_NAME)
    except FileNotFoundError:
        if not initialize:
            raise ConflictError("revocation journal authentication key is missing")
        key = os.urandom(32)
        write_bytes_at(parent_fd, KEY_NAME, key)
    if len(key) < 32:
        raise ConflictError("revocation journal authentication key is too short")
    return key


@contextmanager
def _locked(parent_fd, *, create):
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    created = False
    if create:
        if not _exists(parent_fd, LOCK_NAME) and (
                _exists(parent_fd, JOURNAL_NAME) or _exists(parent_fd, KEY_NAME)):
            raise ConflictError("revocation journal lock was missing")
        try:
            fd = os.open(LOCK_NAME, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent_fd)
            created = True
        except FileExistsError:
            fd = os.open(LOCK_NAME, flags, dir_fd=parent_fd)
    else:
        fd = os.open(LOCK_NAME, flags, dir_fd=parent_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ConflictError("invalid revocation journal lock")
        platform.lock_file(fd)
        try:
            yield created
        finally:
            platform.unlock_file(fd)
    finally:
        os.close(fd)


def _check_root(root, parent_fd):
    observed_fd = open_directory_chain(root)
    try:
        if not os.path.samestat(os.fstat(parent_fd), os.fstat(observed_fd)):
            raise ConflictError("revocation journal support root changed")
    finally:
        os.close(observed_fd)


def read_revocations(support_root, realm_id, *, required_sequence=None, required_key_id=None, require_root=False):
    """Read the current authenticated floor; never initialize on a read."""
    root = absolute_path(support_root)
    fd = -1
    try:
        try:
            fd = open_directory_chain(root)
        except FileNotFoundError:
            if require_root or required_sequence is not None:
                raise ConflictError("revocation journal support root is missing")
            return None
        try:
            with _locked(fd, create=False):
                key = _key(fd)
                snapshot = _load(fd, key)["realms"].get(realm_id)
                if snapshot is not None:
                    snapshot = {**snapshot, "key_id": "sha256:" + hashlib.sha256(key).hexdigest()}
                _check_root(root, fd)
        except FileNotFoundError as exc:
            # A persistent lock without its journal, or vice versa, is not
            # an empty ledger. A failed initialization also stays fail closed.
            if any(_exists(fd, name) for name in (LOCK_NAME, JOURNAL_NAME, KEY_NAME)):
                raise ConflictError("revocation journal or lock is missing") from exc
            snapshot = None
        if required_sequence is not None and (
                snapshot is None or snapshot["sequence"] < required_sequence
                or snapshot["key_id"] != required_key_id):
            raise ConflictError("revocation journal is missing or older than the backup floor")
        return snapshot
    except (OSError, ValueError, UnicodeError, TypeError) as exc:
        raise ConflictError("revocation journal cannot be read safely") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def record_revocations(support_root, realm_id, additions, *, required_sequence=None, required_key_id=None,
                       reapproval=None):
    """Merge a validated actor->entries batch before the realm transaction commits."""
    root = absolute_path(support_root)
    path = root / LOCK_NAME
    identity = capture_parent(path)
    fd = -1
    try:
        fd, _ = ensure_parent_at(path, identity)
        if required_sequence is not None and not _exists(fd, LOCK_NAME):
            raise ConflictError("previously observed revocation journal is missing")
        with _locked(fd, create=True) as created:
            if created:
                # A pre-existing journal whose lock vanished is uncertainty,
                # not permission to reinitialize or overwrite it.
                if _exists(fd, JOURNAL_NAME):
                    raise ConflictError("revocation journal lock was missing")
                payload = {"format_version": 1, "realms": {}}
                key = _key(fd, initialize=True)
            else:
                key = _key(fd)
                payload = _load(fd, key)
            if required_sequence is not None:
                prior_snapshot = payload["realms"].get(realm_id)
                if (prior_snapshot is None or prior_snapshot["sequence"] < required_sequence
                        or "sha256:" + hashlib.sha256(key).hexdigest() != required_key_id):
                    raise ConflictError("previously observed revocation journal identity or sequence changed")
            new_realm = realm_id not in payload["realms"]
            snapshot = payload["realms"].setdefault(realm_id, {"sequence": 0, "actors": {}})
            changed = False
            for actor, entries in additions.items():
                if not isinstance(actor, str) or not actor:
                    raise ConflictError("invalid revocation journal actor")
                if not entries:
                    continue
                grants = snapshot["actors"].setdefault(actor, {})
                for entry in entries:
                    entry = _entry(entry)
                    prior = grants.get(entry["grant_id"])
                    if prior is None or prior["generation"] < entry["generation"]:
                        grants[entry["grant_id"]] = entry
                        changed = True
            if reapproval is not None:
                actor, kind, retry_digest, grant_id, require_new = reapproval
                keys = snapshot.setdefault("reapprovals", {}).setdefault(actor, {}).setdefault(kind, {})
                if retry_digest in keys:
                    if keys[retry_digest] != grant_id:
                        raise ConflictError("idempotency key already used for a different reapproval")
                    if require_new:
                        raise ConflictError("historical reapproval receipt is unavailable after restore; explicit reapproval requires a fresh key")
                else:
                    keys[retry_digest] = grant_id
                    changed = True
            if changed:
                snapshot["sequence"] += 1
            _validate(payload)
            if created or new_realm or changed:
                envelope = {"payload": payload, "hmac": _mac(payload, key)}
                write_bytes_at(fd, JOURNAL_NAME, (canonical_json(envelope) + "\n").encode("utf-8"))
            validate_created_parent(path, identity, fd)
            _check_root(root, fd)
            return {**snapshot, "key_id": "sha256:" + hashlib.sha256(key).hexdigest()}
    except (OSError, ValueError, UnicodeError, TypeError) as exc:
        raise ConflictError("revocation journal cannot be committed safely") from exc
    finally:
        if fd >= 0 and fd != identity.get("_parent_fd"):
            os.close(fd)
        close_pinned(identity)
