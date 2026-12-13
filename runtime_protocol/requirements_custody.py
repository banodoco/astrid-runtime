"""Managed retained witness for requirements custody.

This is the narrow filesystem primitive described by Plan 90 RS1.5: one
dedicated ledger below the explicit Runtime support root, with its own
HMAC-SHA256 key and persistent lock.  It is deliberately separate from the
realm, its backups, the grant journal and every issuer credential.

The witness is only a currentness anchor.  It proves that a retained record
was written by the provisioned home key and that its monotone sequence has
not been lowered by a caller that supplies the required floor.  It does not
prove issuer identity, grant authority, effect completion, power-loss
durability or rollback detection when the key and ledger are lost together.
No admission or apply path is wired here.

Only :func:`provision_witness` creates a key, lock or ledger.  Every other
entry point fails closed on a missing or substituted root, key, lock or
ledger and never initializes anything.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
from contextlib import contextmanager

from . import platform
from .dirfd import (absolute_path, filesystem as os, open_directory_chain,
                    read_bytes_at, write_bytes_at)
from .errors import ConflictError
from .util import canonical_json

CUSTODY_DIR_NAME = "requirements-custody"
LEDGER_NAME = "witness.json"
KEY_NAME = "witness.key"
LOCK_NAME = "witness.lock"
SCHEMA = "astrid.requirements-custody.draft1"
_FORMAT_VERSION = 1
_KEY_BYTES = 32
_STATES = ("reserved", "active", "terminal")
_BINDING_FIELDS = ("home_id", "home_epoch", "realm_id", "issuer_policy")
_PAYLOAD_FIELDS = {"schema", "format_version", "key_id", "sequence",
                   "operations", "index_sha256", *_BINDING_FIELDS}
_OPERATION_FIELDS = {"operation_id", "header_sha256", "lookup_sha256",
                     "request_id", "resource_key", "reserved_sequence",
                     "state", "prepared", "committed_sequence",
                     "committed_event_sha256", "committed_phase"}
_PREPARED_FIELDS = {"sequence", "transition", "transition_sha256"}
_TRANSITION_FIELDS = {"event_sha256", "phase", "publication_ref", "terminal"}
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_NOFOLLOW_FLAGS = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


def _identifier(value, field, *, limit=256):
    if not isinstance(value, str) or not value:
        raise ConflictError("requirements custody %s is invalid" % field)
    try:
        encoded = value.encode("utf-8")
    except UnicodeError as exc:
        raise ConflictError("requirements custody %s is invalid" % field) from exc
    if len(encoded) > limit or any(ord(character) < 32 for character in value):
        raise ConflictError("requirements custody %s is invalid" % field)
    return value


def _digest(value):
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _binding(binding):
    if not isinstance(binding, dict) or set(binding) != set(_BINDING_FIELDS):
        raise ConflictError("requirements custody binding is invalid")
    home_epoch = binding["home_epoch"]
    if type(home_epoch) is not int or home_epoch < 0:
        raise ConflictError("requirements custody home epoch is invalid")
    return {"home_id": _identifier(binding["home_id"], "home id"),
            "home_epoch": home_epoch,
            "realm_id": _identifier(binding["realm_id"], "realm id"),
            "issuer_policy": _identifier(binding["issuer_policy"], "issuer policy")}


def _operation_id(value):
    value = _identifier(value, "operation id", limit=32)
    if len(value) != 32 or any(character not in "0123456789abcdef" for character in value):
        raise ConflictError("requirements custody operation id is invalid")
    return value


def _sha256(value, field):
    value = _identifier(value, field, limit=64)
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise ConflictError("requirements custody %s is invalid" % field)
    return value


def _transition(transition):
    if not isinstance(transition, dict) or set(transition) != _TRANSITION_FIELDS:
        raise ConflictError("requirements custody transition is invalid")
    if type(transition["terminal"]) is not bool:
        raise ConflictError("requirements custody transition is invalid")
    publication_ref = transition["publication_ref"]
    if publication_ref is not None:
        publication_ref = _identifier(publication_ref, "publication reference")
    return {"event_sha256": _sha256(transition["event_sha256"], "event digest"),
            "phase": _identifier(transition["phase"], "phase", limit=64),
            "publication_ref": publication_ref,
            "terminal": transition["terminal"]}


def _mac(payload, key):
    return hmac.new(key, canonical_json(payload).encode("utf-8"), hashlib.sha256).hexdigest()


def _key_id(key):
    return "sha256:" + hashlib.sha256(key).hexdigest()


def _index(operations):
    entries = sorted([operation_id, record["header_sha256"]]
                     for operation_id, record in operations.items())
    return _digest(entries)


def _initial_payload(binding, key):
    return {"schema": SCHEMA, "format_version": _FORMAT_VERSION,
            "key_id": _key_id(key), "sequence": 0, "operations": {},
            "index_sha256": _index({}), **binding}


def _validate_operation(operation_id, record, sequence):
    if not isinstance(record, dict) or set(record) != _OPERATION_FIELDS:
        raise ConflictError("requirements custody operation is invalid")
    if record["operation_id"] != operation_id:
        raise ConflictError("requirements custody operation identity mismatch")
    header_sha256 = _sha256(record["header_sha256"], "header digest")
    _sha256(record["lookup_sha256"], "lookup digest")
    _identifier(record["request_id"], "request id")
    _identifier(record["resource_key"], "resource key")
    reserved_sequence, committed_sequence = record["reserved_sequence"], record["committed_sequence"]
    if (type(reserved_sequence) is not int or reserved_sequence < 1
            or type(committed_sequence) is not int
            or not reserved_sequence <= committed_sequence <= sequence):
        raise ConflictError("requirements custody operation sequence is invalid")
    if record["state"] not in _STATES:
        raise ConflictError("requirements custody operation state is invalid")
    _sha256(record["committed_event_sha256"], "committed event digest")
    _identifier(record["committed_phase"], "committed phase", limit=64)
    prepared = record["prepared"]
    if prepared is not None:
        if not isinstance(prepared, dict) or set(prepared) != _PREPARED_FIELDS:
            raise ConflictError("requirements custody prepared transition is invalid")
        if type(prepared["sequence"]) is not int or prepared["sequence"] != sequence + 1:
            raise ConflictError("requirements custody prepared sequence is invalid")
        transition = _transition(prepared["transition"])
        if prepared["transition_sha256"] != _digest(transition):
            raise ConflictError("requirements custody prepared transition digest mismatch")
    if record["state"] == "reserved" and (
            record["committed_sequence"] != reserved_sequence
            or record["committed_phase"] != "reserved"
            or record["committed_event_sha256"] != header_sha256):
        raise ConflictError("requirements custody reserved operation is inconsistent")
    return record


def _validate_payload(payload, binding, key_id):
    if not isinstance(payload, dict) or set(payload) != _PAYLOAD_FIELDS:
        raise ConflictError("requirements custody ledger format is invalid")
    if payload["schema"] != SCHEMA or payload["format_version"] != _FORMAT_VERSION:
        raise ConflictError("requirements custody ledger version is unsupported")
    if payload["key_id"] != key_id:
        raise ConflictError("requirements custody ledger key identity mismatch")
    if any(payload[field] != binding[field] for field in _BINDING_FIELDS):
        raise ConflictError("requirements custody ledger belongs to a different home")
    sequence = payload["sequence"]
    if type(sequence) is not int or sequence < 0:
        raise ConflictError("requirements custody sequence is invalid")
    operations = payload["operations"]
    if not isinstance(operations, dict):
        raise ConflictError("requirements custody operation index is invalid")
    prepared_count = 0
    active_resources = set()
    for operation_id, record in operations.items():
        _operation_id(operation_id)
        _validate_operation(operation_id, record, sequence)
        if record["prepared"] is not None:
            prepared_count += 1
        if record["state"] != "terminal":
            if record["resource_key"] in active_resources:
                raise ConflictError("requirements custody resource is reserved twice")
            active_resources.add(record["resource_key"])
    if prepared_count > 1:
        raise ConflictError("requirements custody has more than one prepared transition")
    if payload["index_sha256"] != _index(operations):
        raise ConflictError("requirements custody index commitment mismatch")
    return payload


def _read_key(parent_fd):
    fd = os.open(KEY_NAME, os.O_RDONLY | _NOFOLLOW_FLAGS, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ConflictError("requirements custody key is not an ordinary file")
        chunks = []
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        key = b"".join(chunks)
        if len(key) != _KEY_BYTES:
            raise ConflictError("requirements custody key length is invalid")
        return key
    finally:
        os.close(fd)


def _load(parent_fd, key):
    envelope = json.loads(read_bytes_at(parent_fd, LEDGER_NAME).decode("utf-8"))
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "hmac"}:
        raise ConflictError("requirements custody ledger envelope is invalid")
    if not isinstance(envelope["hmac"], str) or not hmac.compare_digest(
            envelope["hmac"], _mac(envelope["payload"], key)):
        raise ConflictError("requirements custody ledger authentication failed")
    return envelope["payload"]


def _write_ledger(parent_fd, payload, key):
    envelope = {"payload": payload, "hmac": _mac(payload, key)}
    write_bytes_at(parent_fd, LEDGER_NAME, (canonical_json(envelope) + "\n").encode("utf-8"))


def _exists(parent_fd, name):
    try:
        os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _same_entry(parent_fd, name, info):
    try:
        current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError as exc:
        raise ConflictError("requirements custody entry disappeared") from exc
    if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
        raise ConflictError("requirements custody entry was substituted")


@contextmanager
def _locked(parent_fd, *, create):
    flags = os.O_RDWR | _NOFOLLOW_FLAGS
    if create:
        try:
            fd = os.open(LOCK_NAME, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent_fd)
            created = True
        except FileExistsError:
            fd = os.open(LOCK_NAME, flags, dir_fd=parent_fd)
            created = False
    else:
        fd = os.open(LOCK_NAME, flags, dir_fd=parent_fd)
        created = False
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ConflictError("requirements custody lock is not an ordinary file")
        platform.lock_file(fd)
        _same_entry(parent_fd, LOCK_NAME, info)
        try:
            yield created
        finally:
            platform.unlock_file(fd)
    finally:
        os.close(fd)


def _open_root(support_root):
    try:
        return open_directory_chain(absolute_path(support_root))
    except FileNotFoundError as exc:
        raise ConflictError("requirements custody support root is missing") from exc
    except OSError as exc:
        raise ConflictError("requirements custody support root cannot be opened safely") from exc


def _open_custody(root_fd, *, create):
    try:
        fd = os.open(CUSTODY_DIR_NAME, _DIR_FLAGS, dir_fd=root_fd)
    except FileNotFoundError:
        if not create:
            raise ConflictError("requirements custody root is missing")
        try:
            os.mkdir(CUSTODY_DIR_NAME, 0o700, dir_fd=root_fd)
        except FileExistsError:
            pass
        fd = os.open(CUSTODY_DIR_NAME, _DIR_FLAGS, dir_fd=root_fd)
        os.fsync(root_fd)
    except OSError as exc:
        raise ConflictError("requirements custody root cannot be opened safely") from exc
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise ConflictError("requirements custody root is not an ordinary directory")
        return fd
    except Exception:
        os.close(fd)
        raise


def _check_custody(root_fd, custody_fd):
    observed = _open_custody(root_fd, create=False)
    try:
        if not os.path.samestat(os.fstat(custody_fd), os.fstat(observed)):
            raise ConflictError("requirements custody root changed")
    finally:
        os.close(observed)


def _write_new_key(parent_fd, key):
    fd = os.open(KEY_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW_FLAGS,
                 0o600, dir_fd=parent_fd)
    try:
        view = memoryview(key)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(parent_fd)


def provision_witness(support_root, binding):
    """Explicitly provision a fresh managed witness; never overwrite one."""
    binding = _binding(binding)
    root_fd = _open_root(support_root)
    try:
        custody_fd = _open_custody(root_fd, create=True)
        try:
            with _locked(custody_fd, create=True) as created:
                entries = set(os.listdir(custody_fd))
                if not created or entries - {LOCK_NAME}:
                    raise ConflictError("requirements custody is already provisioned or incomplete")
                key = os.urandom(_KEY_BYTES)
                _write_new_key(custody_fd, key)
                payload = _initial_payload(binding, key)
                _write_ledger(custody_fd, payload, key)
                _check_custody(root_fd, custody_fd)
                return {"home_id": binding["home_id"], "home_epoch": binding["home_epoch"],
                        "realm_id": binding["realm_id"], "issuer_policy": binding["issuer_policy"],
                        "key_id": _key_id(key), "sequence": 0}
        finally:
            os.close(custody_fd)
    except ConflictError:
        raise
    except (OSError, ValueError, UnicodeError, TypeError) as exc:
        raise ConflictError("requirements custody cannot be provisioned safely") from exc
    finally:
        os.close(root_fd)


def _read_state(support_root, binding, *, required_sequence=None, required_key_id=None):
    binding = _binding(binding)
    if required_sequence is not None and (type(required_sequence) is not int
                                          or required_sequence < 0):
        raise ConflictError("requirements custody required sequence is invalid")
    if required_key_id is not None:
        required_key_id = _identifier(required_key_id, "required key id")
    root_fd = _open_root(support_root)
    try:
        custody_fd = _open_custody(root_fd, create=False)
        try:
            with _locked(custody_fd, create=False):
                key = _read_key(custody_fd)
                key_id = _key_id(key)
                if required_key_id is not None and key_id != required_key_id:
                    raise ConflictError("requirements custody key identity changed")
                payload = _validate_payload(_load(custody_fd, key), binding, key_id)
                if required_sequence is not None and payload["sequence"] < required_sequence:
                    raise ConflictError("requirements custody is older than the required sequence")
                _check_custody(root_fd, custody_fd)
                return {"home_id": binding["home_id"], "home_epoch": binding["home_epoch"],
                        "realm_id": binding["realm_id"],
                        "issuer_policy": binding["issuer_policy"],
                        "key_id": key_id, "sequence": payload["sequence"],
                        "index_sha256": payload["index_sha256"],
                        "operations": json.loads(canonical_json(payload["operations"])),
                        "pending": sorted(operation_id for operation_id, record
                                          in payload["operations"].items()
                                          if record["prepared"] is not None)}
        finally:
            os.close(custody_fd)
    except ConflictError:
        raise
    except (OSError, ValueError, UnicodeError, TypeError) as exc:
        raise ConflictError("requirements custody cannot be read safely") from exc
    finally:
        os.close(root_fd)


def read_witness(support_root, binding, *, required_sequence=None, required_key_id=None):
    """Read and authenticate the retained witness; never initialize it."""
    return _read_state(support_root, binding, required_sequence=required_sequence,
                       required_key_id=required_key_id)


def _mutate(support_root, binding, required_key_id, change):
    binding = _binding(binding)
    if required_key_id is not None:
        required_key_id = _identifier(required_key_id, "required key id")
    root_fd = _open_root(support_root)
    try:
        custody_fd = _open_custody(root_fd, create=False)
        try:
            with _locked(custody_fd, create=False):
                key = _read_key(custody_fd)
                key_id = _key_id(key)
                if required_key_id is not None and key_id != required_key_id:
                    raise ConflictError("requirements custody key identity changed")
                payload = _validate_payload(_load(custody_fd, key), binding, key_id)
                result, changed = change(payload)
                if changed:
                    _validate_payload(payload, binding, key_id)
                    _write_ledger(custody_fd, payload, key)
                _check_custody(root_fd, custody_fd)
                return {**result, "key_id": key_id}
        finally:
            os.close(custody_fd)
    except ConflictError:
        raise
    except (OSError, ValueError, UnicodeError, TypeError) as exc:
        raise ConflictError("requirements custody cannot be updated safely") from exc
    finally:
        os.close(root_fd)


def _operation_receipt(record, *, replay):
    return {"operation_id": record["operation_id"], "state": record["state"],
            "sequence": record["committed_sequence"],
            "event_sha256": record["committed_event_sha256"],
            "phase": record["committed_phase"], "replay": replay}


def reserve_operation(support_root, binding, *, operation_id, header_sha256, lookup_sha256,
                     request_id, resource_key, required_key_id=None):
    """Reserve one operation and its lookup/request binding.

    An exact replay returns the retained reservation without advancing the
    sequence.  Any different operation for the same lookup or request refuses,
    as does a second live reservation of the same resource.
    """
    operation_id = _operation_id(operation_id)
    header_sha256 = _sha256(header_sha256, "header digest")
    lookup_sha256 = _sha256(lookup_sha256, "lookup digest")
    request_id = _identifier(request_id, "request id")
    resource_key = _identifier(resource_key, "resource key")

    def change(payload):
        record = payload["operations"].get(operation_id)
        if record is not None:
            if (record["header_sha256"] == header_sha256
                    and record["lookup_sha256"] == lookup_sha256
                    and record["request_id"] == request_id
                    and record["resource_key"] == resource_key):
                return _operation_receipt(record, replay=True), False
            raise ConflictError("requirements custody operation identity conflicts with the retained witness")
        for existing in payload["operations"].values():
            if existing["prepared"] is not None:
                raise ConflictError("requirements custody already has a prepared transition")
            if existing["lookup_sha256"] == lookup_sha256 or existing["request_id"] == request_id:
                raise ConflictError("requirements custody lookup or request is already reserved")
            if existing["resource_key"] == resource_key and existing["state"] != "terminal":
                raise ConflictError("requirements custody resource is already reserved")
        payload["sequence"] += 1
        sequence = payload["sequence"]
        record = {"operation_id": operation_id, "header_sha256": header_sha256,
                  "lookup_sha256": lookup_sha256, "request_id": request_id,
                  "resource_key": resource_key, "reserved_sequence": sequence,
                  "state": "reserved", "prepared": None,
                  "committed_sequence": sequence,
                  "committed_event_sha256": header_sha256,
                  "committed_phase": "reserved"}
        payload["operations"][operation_id] = record
        payload["index_sha256"] = _index(payload["operations"])
        return _operation_receipt(record, replay=False), True

    return _mutate(support_root, binding, required_key_id, change)


def prepare_transition(support_root, binding, *, operation_id, transition,
                       expected_sequence, required_key_id=None):
    """Durably record at most one pending successor transition."""
    operation_id = _operation_id(operation_id)
    transition = _transition(transition)
    transition_sha256 = _digest(transition)
    if type(expected_sequence) is not int or expected_sequence < 1:
        raise ConflictError("requirements custody expected sequence is invalid")

    def change(payload):
        record = payload["operations"].get(operation_id)
        if record is None:
            raise ConflictError("requirements custody operation is missing")
        if record["state"] == "terminal":
            raise ConflictError("requirements custody operation is terminal")
        if record["committed_sequence"] != expected_sequence:
            raise ConflictError("requirements custody operation sequence changed")
        prepared = record["prepared"]
        if prepared is not None:
            if prepared["transition_sha256"] == transition_sha256:
                return {"operation_id": operation_id, "state": "prepared",
                        "sequence": prepared["sequence"],
                        "transition_sha256": transition_sha256, "replay": True}, False
            raise ConflictError("requirements custody has a different prepared transition")
        for other_id, other in payload["operations"].items():
            if other_id != operation_id and other["prepared"] is not None:
                raise ConflictError("requirements custody already has a prepared transition")
        sequence = payload["sequence"] + 1
        record["prepared"] = {"sequence": sequence, "transition": transition,
                              "transition_sha256": transition_sha256}
        return {"operation_id": operation_id, "state": "prepared", "sequence": sequence,
                "transition_sha256": transition_sha256, "replay": False}, True

    return _mutate(support_root, binding, required_key_id, change)


def finalize_transition(support_root, binding, *, operation_id, transition,
                        expected_sequence, required_key_id=None):
    """Commit the exact prepared transition and advance the witness sequence."""
    operation_id = _operation_id(operation_id)
    transition = _transition(transition)
    transition_sha256 = _digest(transition)
    if type(expected_sequence) is not int or expected_sequence < 1:
        raise ConflictError("requirements custody expected sequence is invalid")

    def change(payload):
        record = payload["operations"].get(operation_id)
        if record is None:
            raise ConflictError("requirements custody operation is missing")
        prepared = record["prepared"]
        if prepared is None:
            if (record["committed_sequence"] == expected_sequence
                    and record["committed_event_sha256"] == transition["event_sha256"]
                    and record["committed_phase"] == transition["phase"]):
                return _operation_receipt(record, replay=True), False
            raise ConflictError("requirements custody has no prepared transition")
        if (prepared["sequence"] != expected_sequence
                or prepared["transition_sha256"] != transition_sha256):
            raise ConflictError("requirements custody prepared transition does not match")
        if payload["sequence"] != prepared["sequence"] - 1:
            raise ConflictError("requirements custody sequence changed before finalization")
        payload["sequence"] = prepared["sequence"]
        record["prepared"] = None
        record["state"] = "terminal" if transition["terminal"] else "active"
        record["committed_sequence"] = prepared["sequence"]
        record["committed_event_sha256"] = transition["event_sha256"]
        record["committed_phase"] = transition["phase"]
        return _operation_receipt(record, replay=False), True

    return _mutate(support_root, binding, required_key_id, change)
