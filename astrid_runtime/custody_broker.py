"""Role-bound native custody for the long-lived local Runtime owner.

The launcher owns the broker only until admission is sealed.  The durable
owner-only sidecar and hash-chained ledger record the final-ready incarnation.
Linux and Windows signaling additionally require retained native authority;
serialized observations cannot reconstruct it. Darwin keeps its audit-token
and exec-continuity contract.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import ctypes
import errno
import hashlib
import json
import math
from runtime_protocol.dirfd import filesystem as os
from runtime_protocol import platform
from runtime_protocol import process_control
from runtime_protocol import process_binding
from runtime_protocol import linux_process_binding
from runtime_protocol.errors import ConflictError
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import weakref
from typing import Callable, Mapping, Sequence


_windows_registration_channels = []

PROTOCOL_VERSION = 1
CAPABILITY_VERSION = "runtime.role-bound-custody/v2"
ACTIVE_CAPABILITY_NAME = "runtime-custody-active.json"
SOL_LOCAL = 0
LOCAL_PEERTOKEN = 0x006
TOKEN_BYTES = 32
TASK_AUDIT_TOKEN = 15
TASK_AUDIT_TOKEN_COUNT = 8
FRAME_LIMIT = 16 * 1024
DARWIN_UNIX_SOCKET_PATH_MAX_BYTES = 103
AUTHORITY_SCOPE_LOCK = "admission.lock"
AUTHORITY_SCOPE_CLOSED = "admission.closed.json"
PENDING_AUTHORITY_VERSION = "astrid.plan-a.authority-admission-pending/v1"
RESOLVED_AUTHORITY_VERSION = "astrid.plan-a.authority-admission-resolved/v1"
DESIGNATION_VERSION = "runtime.role-custody-designation/v1"
ROLE_REFERENCE_VERSION = "runtime.role-custody-reference/v1"


class CustodyError(RuntimeError):
    """The exact registered Runtime incarnation cannot be proved or signalled."""


class _TaskNameUnavailable(CustodyError):
    """The Darwin task-name lookup was denied before a task port was acquired."""


def _create_compact_socket_root() -> Path:
    """Create an owner-only socket directory below the native short temp parent."""

    parent = platform.handoff_socket_parent()
    try:
        parent_stat = os.lstat(parent)
    except OSError as exc:
        raise CustodyError("custody socket parent is unavailable") from exc
    if (
        not parent.is_absolute()
        or stat.S_ISLNK(parent_stat.st_mode)
        or not stat.S_ISDIR(parent_stat.st_mode)
        or (parent_stat.st_mode & stat.S_IWOTH and not parent_stat.st_mode & stat.S_ISVTX)
    ):
        raise CustodyError("custody socket parent is unsafe")
    root = Path(tempfile.mkdtemp(prefix="runtime-cb-", dir=parent))
    if process_binding.backend() == "darwin":
        try:
            platform.owner_only(root)
            if len(os.fsencode(str(root / "s"))) > DARWIN_UNIX_SOCKET_PATH_MAX_BYTES:
                raise CustodyError("custody socket path exceeds AF_UNIX limit")
        except BaseException as primary:
            # mkdtemp already transferred this directory to us. Consume the
            # one removal attempt even if its outcome is uncertain; preserve
            # the original setup/cancellation rather than masking it.
            try:
                root.rmdir()
            except BaseException as cleanup:
                if cleanup is not primary:
                    primary.native_release_errors = (*getattr(primary, "native_release_errors", ()), cleanup)
                    primary.add_note("Additional Darwin socket-root release failed: " + str(cleanup))
            raise
        return root
    platform.owner_only(root)
    if len(os.fsencode(str(root / "s"))) > DARWIN_UNIX_SOCKET_PATH_MAX_BYTES:
        try:
            root.rmdir()
        finally:
            raise CustodyError("custody socket path exceeds AF_UNIX limit")
    return root


class _AuditToken(ctypes.Structure):
    _fields_ = [("value", ctypes.c_uint32 * 8)]


def _admitted_signals() -> set[int]:
    admitted = {int(platform.TERM), int(platform.KILL)}
    if platform.USER1 is not None:
        admitted.add(platform.USER1)
    return admitted


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _digest_bytes(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def _send_frame(connection: socket.socket, value: Mapping[str, object]) -> None:
    encoded = _canonical(dict(value)) + b"\n"
    if len(encoded) > FRAME_LIMIT:
        raise CustodyError("custody frame exceeds its hard limit")
    connection.sendall(encoded)


def _read_frame(connection: socket.socket, *, deadline: float | None = None) -> dict[str, object]:
    if deadline is None:
        timeout = connection.gettimeout()
        if timeout is not None:
            deadline = time.monotonic() + timeout
    raw = bytearray()
    while not raw.endswith(b"\n"):
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CustodyError("custody frame timed out")
            connection.settimeout(remaining)
        part = connection.recv(min(4096, FRAME_LIMIT + 1 - len(raw)))
        if not part:
            raise CustodyError("custody peer closed before a complete frame")
        raw.extend(part)
        if len(raw) > FRAME_LIMIT:
            raise CustodyError("custody frame exceeds its hard limit")
    if b"\n" in raw[:-1]:
        raise CustodyError("custody frame contains trailing data")
    value = json.loads(bytes(raw[:-1]).decode("utf-8"))
    if not isinstance(value, dict):
        raise CustodyError("custody frame is not an object")
    if deadline is not None and time.monotonic() >= deadline:
        raise CustodyError("custody frame timed out")
    return value


def _token_from_words(words: Sequence[int]) -> _AuditToken:
    if len(words) != 8 or any(
        isinstance(value, bool) or not isinstance(value, int)
        or value < 0 or value > 0xFFFFFFFF
        for value in words
    ):
        raise CustodyError("registered audit token is invalid")
    token = _AuditToken()
    for index, value in enumerate(words):
        token.value[index] = value
    return token


def audit_token_details(words: Sequence[int]) -> dict[str, object]:
    if process_binding.backend() in ("linux", "windows"):
        return process_binding.details(words)
    if sys.platform != "darwin":
        raise CustodyError("Darwin audit-token custody is unavailable")
    token = _token_from_words(words)
    libbsm = ctypes.CDLL("/usr/lib/libbsm.0.dylib", use_errno=True)
    libbsm.audit_token_to_pid.argtypes = [_AuditToken]
    libbsm.audit_token_to_pid.restype = ctypes.c_int
    libbsm.audit_token_to_pidversion.argtypes = [_AuditToken]
    libbsm.audit_token_to_pidversion.restype = ctypes.c_int
    raw = bytes(token)
    return {
        "pid": int(libbsm.audit_token_to_pid(token)),
        "pidversion": int(libbsm.audit_token_to_pidversion(token)),
        "uid": int(token.value[1]),
        "sha256": _digest_bytes(raw),
    }


def _peer_token(connection: socket.socket) -> dict[str, object]:
    if process_binding.backend() in ("linux", "windows"):
        return process_binding.peer_token(connection)
    if sys.platform != "darwin":
        raise CustodyError("Darwin audit-token custody is unavailable")
    raw = connection.getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN, TOKEN_BYTES)
    if len(raw) != TOKEN_BYTES:
        raise CustodyError("LOCAL_PEERTOKEN returned an invalid token size")
    token = _AuditToken.from_buffer_copy(raw)
    details = audit_token_details([int(value) for value in token.value])
    return {**details, "words": [int(value) for value in token.value]}


def current_process_audit_token(pid: int) -> dict[str, object]:
    """Read a live Darwin audit token or native Windows creation identity."""
    if process_binding.backend() in ("linux", "windows"):
        return process_binding.token(pid)
    if sys.platform != "darwin" or int(pid) <= 0:
        raise CustodyError("Darwin audit-token custody is unavailable")
    library = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    library.task_name_for_pid.argtypes = [
        ctypes.c_uint32, ctypes.c_int, ctypes.POINTER(ctypes.c_uint32),
    ]
    library.task_name_for_pid.restype = ctypes.c_int
    library.task_info.argtypes = [
        ctypes.c_uint32, ctypes.c_int,
        ctypes.POINTER(ctypes.c_int32), ctypes.POINTER(ctypes.c_uint32),
    ]
    library.task_info.restype = ctypes.c_int
    library.pid_for_task.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_int)]
    library.pid_for_task.restype = ctypes.c_int
    library.mach_port_deallocate.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    library.mach_port_deallocate.restype = ctypes.c_int
    task_self = ctypes.c_uint32.in_dll(library, "mach_task_self_").value
    task_name = ctypes.c_uint32(0)
    if int(library.task_name_for_pid(task_self, int(pid), ctypes.byref(task_name))) != 0:
        raise _TaskNameUnavailable("final-ready Runtime task-name port is unavailable")

    def read_token() -> list[int]:
        token = _AuditToken()
        count = ctypes.c_uint32(TASK_AUDIT_TOKEN_COUNT)
        result = int(library.task_info(
            task_name.value,
            TASK_AUDIT_TOKEN,
            ctypes.cast(ctypes.byref(token), ctypes.POINTER(ctypes.c_int32)),
            ctypes.byref(count),
        ))
        if result != 0 or count.value != TASK_AUDIT_TOKEN_COUNT:
            raise CustodyError("final-ready Runtime audit token is unavailable")
        return [int(value) for value in token.value]

    try:
        first = read_token()
        bound_pid = ctypes.c_int(0)
        if (
            int(library.pid_for_task(task_name.value, ctypes.byref(bound_pid))) != 0
            or bound_pid.value != int(pid)
        ):
            raise CustodyError("final-ready Runtime task port changed process")
        second = read_token()
        if first != second:
            raise CustodyError("final-ready Runtime audit token changed while binding")
        return {**audit_token_details(first), "words": first}
    finally:
        if int(library.mach_port_deallocate(task_self, task_name.value)) != 0:
            raise CustodyError("final-ready Runtime task-name port release failed")


def signal_audit_token(words: Sequence[int], signum: int, *, authority=None) -> None:
    if isinstance(signum, bool) or not isinstance(signum, int) or signum not in _admitted_signals():
        raise CustodyError("custody signal is outside the admitted set")
    if process_binding.backend() in ("linux", "windows", "darwin"):
        try:
            return process_binding.signal(words, signum, authority=authority)
        except process_binding.ProcessBindingError as exc:
            raise CustodyError(str(exc)) from exc
    raise CustodyError("native process custody is unavailable")


def _write_all(descriptor: int, value: bytes) -> None:
    offset = 0
    while offset < len(value):
        written = os.write(descriptor, value[offset:])
        if written <= 0:
            raise CustodyError("custody write was incomplete")
        offset += written


def _mkdir_owner_only(path: Path, *, parents: bool = False, exist_ok: bool = False) -> None:
    """Create directories one at a time and restrict only directories we made."""
    path = Path(path)
    if not parents:
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            if not exist_ok:
                raise
        else:
            platform.owner_only(path, directory=True)
        return

    missing: list[Path] = []
    current = path
    while not current.exists():
        missing.append(current)
        parent = current.parent
        if parent == current:
            break
        current = parent
    if current.exists() and not current.is_dir():
        raise NotADirectoryError(str(current))
    if not missing and not exist_ok:
        raise FileExistsError(str(path))
    for directory in reversed(missing):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            # Another creator won the race. It is not ours to chmod.
            if directory == path and not exist_ok:
                raise
            continue
        platform.owner_only(directory, directory=True)


def _validate_private_directory(path: Path, *, label: str = "custody directory") -> None:
    """Reject unsafe existing parents without changing permissions we do not own."""
    try:
        observed = os.lstat(path)
    except OSError as exc:
        raise CustodyError(f"{label} is unavailable") from exc
    if stat.S_ISLNK(observed.st_mode) or not stat.S_ISDIR(observed.st_mode):
        raise CustodyError(f"{label} is not a real directory")
    if os.name == "nt":
        if not platform.is_owner_only(path):
            raise CustodyError(f"{label} is not owner-only")
        return
    if observed.st_uid != platform.current_user() or observed.st_mode & 0o022:
        raise CustodyError(f"{label} is not privately owned")


def _atomic_owner_json(path: Path, value: Mapping[str, object]) -> None:
    if platform.sys.platform == "win32":
        from .io import atomic_write_json
        atomic_write_json(path, dict(value))
        return
    _mkdir_owner_only(path.parent, parents=True, exist_ok=True)
    _validate_private_directory(path.parent, label="custody file parent")
    descriptor, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(name)
    try:
        platform.owner_only(descriptor)
        _write_all(descriptor, _canonical(dict(value)) + b"\n")
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        platform.durable_replace(temporary, path)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)


def _append_owner_jsonl(path: Path, value: Mapping[str, object]) -> None:
    """Durably append one owner-only authority record without replacing peers."""

    if not path.is_absolute() or path.is_symlink():
        raise CustodyError("custody authority journal path is unsafe")
    _mkdir_owner_only(path.parent, parents=True, exist_ok=True)
    parent = os.lstat(path.parent)
    if (
        stat.S_ISLNK(parent.st_mode)
        or not stat.S_ISDIR(parent.st_mode)
        or not platform.is_owner_only(path.parent if sys.platform == "win32" else parent)
    ):
        raise CustodyError("custody authority journal parent is not owner-only")
    encoded = _canonical(dict(value)) + b"\n"
    if len(encoded) > FRAME_LIMIT:
        raise CustodyError("custody authority journal record exceeds its hard limit")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        observed = os.fstat(descriptor)
        if (
            not stat.S_ISREG(observed.st_mode)
            or not platform.is_owner_only(descriptor if sys.platform == "win32" else observed)
        ):
            raise CustodyError("custody authority journal is not owner-only")
        if os.write(descriptor, encoded) != len(encoded):
            raise CustodyError("custody authority journal append was incomplete")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _open_authority_scope_lock(scope_root: Path) -> int:
    root = Path(os.path.abspath(scope_root))
    if not root.is_absolute() or root.is_symlink():
        raise CustodyError("custody authority scope is unsafe")
    if sys.platform == "win32":
        _mkdir_owner_only(root, parents=True, exist_ok=True)
    else:
        _mkdir_owner_only(root, parents=True, exist_ok=True)
    observed_root = os.lstat(root)
    if (
        not stat.S_ISDIR(observed_root.st_mode)
        or not platform.is_owner_only(root if sys.platform == "win32" else observed_root)
    ):
        raise CustodyError("custody authority scope is not owner-only")
    darwin = process_binding.backend() == "darwin"
    descriptor = os.open(
        root / AUTHORITY_SCOPE_LOCK,
        os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600,
    )
    try:
        os.set_inheritable(descriptor, False)
        observed = os.fstat(descriptor)
        if (
            not stat.S_ISREG(observed.st_mode)
            or not platform.is_owner_only(descriptor if sys.platform == "win32" else observed)
        ):
            if not darwin:
                os.close(descriptor)
            raise CustodyError("custody authority scope lock is not owner-only")
    except BaseException as primary:
        if darwin:
            # Until successful return this helper owns the fd; neither the
            # caller nor a scope lock has taken ownership. Consume one close
            # attempt, even if its native outcome is uncertain.
            try:
                os.close(descriptor)
            except BaseException as cleanup:
                if cleanup is not primary and not any(
                        existing is cleanup for existing in getattr(primary, "native_release_errors", ())):
                    primary.native_release_errors = (*getattr(primary, "native_release_errors", ()), cleanup)
                    primary.add_note("Additional Darwin scope-open descriptor release failed: " + str(cleanup))
        raise
    return descriptor


def _acquire_scope_admission(scope_root: Path, *, timeout: float) -> int:
    darwin = process_binding.backend() == "darwin"
    descriptor = _open_authority_scope_lock(scope_root)
    if not darwin:
        deadline = time.monotonic() + timeout
    try:
        if darwin:
            deadline = time.monotonic() + timeout
        while True:
            try:
                platform.lock_file(descriptor, exclusive=False, blocking=False)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise CustodyError("custody authority scope admission timed out")
                time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))
        if (Path(scope_root) / AUTHORITY_SCOPE_CLOSED).exists():
            raise CustodyError("custody authority scope is closed")
        return descriptor
    except BaseException as primary:
        if darwin:
            # The descriptor was acquired but never returned. Unlock and
            # consume close independently, retaining the actual primary and
            # every secondary failure. Do not retry an uncertain fd number.
            for release in (platform.unlock_file, os.close):
                try:
                    release(descriptor)
                except BaseException as cleanup:
                    if cleanup is not primary and not any(
                            existing is cleanup for existing in getattr(primary, "native_release_errors", ())):
                        primary.native_release_errors = (*getattr(primary, "native_release_errors", ()), cleanup)
                        primary.add_note("Additional Darwin admission scope release failed: " + str(cleanup))
            raise
        try:
            platform.unlock_file(descriptor)
        finally:
            os.close(descriptor)
        raise


def close_authority_scope(scope_root: Path, *, deadline: float) -> dict[str, object]:
    """Deny later admissions and drain every admission begun before the close."""

    root = Path(os.path.abspath(scope_root))
    darwin = process_binding.backend() == "darwin"

    def release_descriptor(fd, primary, *, unlock=False):
        if not darwin:
            # Preserve the existing non-Darwin release ordering and error
            # behavior for the scope, marker and directory descriptors.
            if unlock:
                try:
                    platform.unlock_file(fd)
                finally:
                    os.close(fd)
            else:
                os.close(fd)
            return
        first = primary
        for release in ((platform.unlock_file, os.close) if unlock else (os.close,)):
            try:
                release(fd)
            except BaseException as cleanup:
                if first is None:
                    first = cleanup
                elif cleanup is not first and not any(
                        existing is cleanup for existing in getattr(first, "native_release_errors", ())):
                    first.native_release_errors = (*getattr(first, "native_release_errors", ()), cleanup)
                    first.add_note("Additional Darwin authority scope release failed: " + str(cleanup))
        # A successful body cannot return a drained receipt after an
        # uncertain release. An already failing body retains its primary.
        if primary is None and first is not None:
            raise first

    scope_primary = None
    descriptor = _open_authority_scope_lock(root)
    if not darwin:
        marker = root / AUTHORITY_SCOPE_CLOSED
        errors: list[dict[str, object]] = []
    try:
        if darwin:
            marker = root / AUTHORITY_SCOPE_CLOSED
            errors = []
        try:
            marker_descriptor = os.open(
                marker,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
        except FileExistsError:
            marker_descriptor = -1
        if marker_descriptor >= 0:
            marker_primary = None
            try:
                payload = _canonical({
                    "version": "astrid.plan-a.authority-scope-close/v1",
                    "closed": True,
                }) + b"\n"
                _write_all(marker_descriptor, payload)
                os.fsync(marker_descriptor)
            except BaseException as error:
                marker_primary = error
                raise
            finally:
                release_descriptor(marker_descriptor, marker_primary)
            directory_primary = None
            directory = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            except BaseException as error:
                directory_primary = error
                raise
            finally:
                release_descriptor(directory, directory_primary)
        drained = False
        while time.monotonic() < deadline:
            try:
                platform.lock_file(descriptor, blocking=False)
                drained = True
                break
            except BlockingIOError:
                time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))
        if not drained:
            errors.append({
                "stage": "drain", "type": "TimeoutError",
                "message": "custody authority scope admission drain exceeded its deadline",
            })
        return {
            "version": "astrid.plan-a.authority-scope-close/v1",
            "closed": True, "drained": drained, "errors": errors,
            "deadline_monotonic": deadline,
        }
    except BaseException as error:
        scope_primary = error
        raise
    finally:
        release_descriptor(descriptor, scope_primary, unlock=True)


def _read_owner_file(path: Path) -> tuple[bytes, os.stat_result]:
    if path.is_symlink():
        raise CustodyError("custody file must not be a symlink")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        observed = os.fstat(descriptor)
        if (
            not stat.S_ISREG(observed.st_mode)
            or not platform.is_owner_only(descriptor)
        ):
            raise CustodyError("custody file is not an owner-only regular file")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks), observed
    finally:
        os.close(descriptor)


def _incarnation(identity: Mapping[str, object], token: Mapping[str, object]) -> dict[str, object]:
    pid, uid, birth = identity.get("pid"), identity.get("uid"), identity.get("birth_id")
    if (
        isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0
        or isinstance(uid, bool) or not isinstance(uid, int) or uid < 0
        or not isinstance(birth, str) or not birth
        or token.get("pid") != pid or token.get("uid") != uid
        or isinstance(token.get("pidversion"), bool) or not isinstance(token.get("pidversion"), int)
        or not isinstance(token.get("sha256"), str)
    ):
        raise CustodyError("custody incarnation lacks authenticated identity")
    return {"pid": pid, "uid": uid, "birth_id": birth,
            "audit_token_sha256": token["sha256"], "audit_token_pidversion": token["pidversion"]}


def _retained_peer_token(authority, expected=None):
    """Verify the retained object without obtaining a new process reference."""
    try:
        return authority.verify(expected)
    except (process_binding.ProcessBindingError, ConflictError) as exc:
        # WindowsBindingError preserves the transport's ConflictError ABI;
        # retained methods do not pass through the provider call dispatcher.
        raise CustodyError(str(exc)) from exc


class AuthenticatedCleanupActor:
    """An actor pinned from our own kernel identity or a retained private peer.

    RPC payloads never construct this object. The retained native reference,
    Darwin private channel, or our own process supplies the token at each use.
    """

    def __init__(self, token_reader: Callable[[], Mapping[str, object]],
                 identity_provider: Callable[[int], Mapping[str, object] | None]) -> None:
        self._token_reader = token_reader
        self._identity_provider = identity_provider
        token = dict(token_reader())
        identity = identity_provider(int(token.get("pid", 0)))
        if identity is None:
            raise CustodyError("cleanup actor incarnation is unavailable")
        self._pinned = _incarnation(identity, token)

    @classmethod
    def current(cls, *, identity_provider: Callable[[int], Mapping[str, object] | None] | None = None) -> AuthenticatedCleanupActor:
        return cls(lambda: current_process_audit_token(os.getpid()),
                   identity_provider or default_process_identity)

    @classmethod
    def private_peer(cls, channel: socket.socket,
                     *, identity_provider: Callable[[int], Mapping[str, object] | None] | None = None) -> AuthenticatedCleanupActor:
        if (process_binding.backend() == "darwin"
                and (identity_provider is None or identity_provider is default_process_identity)):
            try:
                authority = process_binding.retain_peer(channel)
            except process_binding.ProcessBindingError as exc:
                raise CustodyError(str(exc)) from exc
            try:
                actor = cls(lambda: _retained_peer_token(authority), default_process_identity)
                _retained_peer_token(authority, actor._pinned)
                actor._close_native = weakref.finalize(actor, authority.close)
                return actor
            except BaseException as primary:
                try:
                    authority.close()
                except BaseException as cleanup:
                    primary.native_release_error = cleanup
                    primary.add_note("Darwin peer release failed: " + str(cleanup))
                raise
        if process_binding.backend() in ("linux", "windows"):
            try:
                authority = process_binding.retain_peer(channel)
            except process_binding.ProcessBindingError as exc:
                raise CustodyError(str(exc)) from exc
            return cls._from_native(authority, identity_provider or default_process_identity)
        return cls(lambda: _peer_token(channel), identity_provider or default_process_identity)

    @classmethod
    def _from_native(cls, authority, identity_provider):
        try:
            actor = cls(lambda: _retained_peer_token(authority), identity_provider)
            # Compare the independently observed birth with the native pin,
            # including an exit or replacement during actor construction.
            _retained_peer_token(authority, actor._pinned)
            # Explicit close/context management is the normal lifetime. The
            # finalizer also covers legacy temporary callers.
            actor._close_native = weakref.finalize(actor, authority.close)
            return actor
        except BaseException:
            authority.close()
            raise

    def close(self) -> None:
        previous = getattr(self, "_native_close_error", None)
        if previous is not None:
            raise previous
        closer = getattr(self, "_close_native", None)
        if closer is not None:
            try:
                closer()
            except BaseException as exc:
                if process_binding.backend() != "darwin":
                    raise
                if isinstance(exc, process_binding.ProcessBindingError):
                    self._native_close_error = CustodyError(str(exc))
                    raise self._native_close_error from exc
                self._native_close_error = exc
                raise

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    @classmethod
    def retained_child(cls, child: subprocess.Popen[bytes], *,
                       reap_guard: threading.RLock,
                       identity_provider=None, token_provider=None) -> AuthenticatedCleanupActor:
        """Bind a directly owned launch, never an inherited socket's creator.

        The owning launch must route every poll/wait/reap through reap_guard
        and must be the sole waiter. Popen's own waitpid lock additionally
        excludes its concurrent waiters while the initial token is captured.
        No arbitrary waitpid or SIGCHLD auto-reaper may own this child.
        """
        if (process_binding.backend() == "darwin"
                and (identity_provider is None or identity_provider is default_process_identity)
                and (token_provider is None or token_provider is current_process_audit_token)):
            try:
                authority = process_binding.retain_child(child, reap_guard=reap_guard)
            except process_binding.ProcessBindingError as exc:
                raise CustodyError(str(exc)) from exc
            try:
                actor = cls(lambda: _retained_peer_token(authority), default_process_identity)
                _retained_peer_token(authority, actor._pinned)
                actor._close_native = weakref.finalize(actor, authority.close)
                return actor
            except BaseException as primary:
                try:
                    authority.close()
                except BaseException as cleanup:
                    primary.native_release_error = cleanup
                    primary.add_note("Darwin child release failed: " + str(cleanup))
                raise
        if (process_binding.backend() in ("linux", "windows")
                and identity_provider is None and token_provider is None):
            try:
                authority = process_binding.retain_child(child, reap_guard=reap_guard)
            except process_binding.ProcessBindingError as exc:
                raise CustodyError(str(exc)) from exc
            return cls._from_native(authority, default_process_identity)
        identity_provider = identity_provider or default_process_identity
        token_provider = token_provider or current_process_audit_token
        try:
            wait_guard = platform.validate_child_reaper(child)
        except OSError as exc:
            raise CustodyError(str(exc)) from exc
        with reap_guard, wait_guard:
            if child.returncode is not None:
                raise CustodyError("retained child already has an exit observation")
            observed_before = identity_provider(child.pid)
            before = dict(observed_before) if observed_before is not None else None
            if sys.platform == "win32":
                launched = platform.handoff_child_identity(child)
                if before is None or any(before.get(key) != launched.get(key) for key in ("pid", "uid", "birth_id")):
                    raise CustodyError("retained child creation identity differs from launch")
            if before is None or before.get("parent_pid") != os.getpid():
                availability = "absent" if before is None else "available"
                fields = "none" if before is None else "parent_pid"
                raise CustodyError("retained child launch lineage is unavailable "
                                   f"[stage=retained_child.before; identity={availability}; mismatched_fields={fields}]")
            actor = cls(lambda: token_provider(child.pid), identity_provider)
            after = identity_provider(child.pid)
            if after != before or actor._pinned["pid"] != child.pid:
                # Report names from the existing identity DTO, never its values
                # (or arbitrary keys supplied by an observation provider).
                fields = [key for key in ("pid", "uid", "birth_id", "parent_pid", "process_group", "session_id")
                          if after is not None and after.get(key) != before.get(key)]
                if actor._pinned["pid"] != child.pid and "pid" not in fields:
                    fields.append("pid")
                availability = "absent" if after is None else "available"
                raise CustodyError("retained child changed during kernel identity binding "
                                   f"[stage=retained_child.after; identity={availability}; mismatched_fields={','.join(fields) or 'none'}]")
        return actor

    def verify(self) -> dict[str, object]:
        # These diagnostics travel through existing exception reporting. Do not
        # include provider exceptions: they may contain token/credential values.
        try:
            token = dict(self._token_reader())
        except (CustodyError, OSError) as error:
            if sys.platform == "darwin":
                try:
                    # Only fixed class and stage labels; do not emit provider text.
                    provider = error.__cause__ if error.__cause__ is not None else error
                    allowed_classes = {"CustodyError", "OSError", "PermissionError",
                                       "ProcessLookupError", "DarwinBindingError",
                                       "NativeTokenCaptureError", "TaskNameUnavailable",
                                       "ProcessBindingError", "ConflictError"}
                    kind = type(provider).__name__
                    kind = kind if kind in allowed_classes else "other"
                    stage = "verify.token"
                    native_sites = {
                        ("read_process_info", 161): "process_info_abi",
                        ("read_process_info", 173): "process_info_unavailable",
                        ("read_process_info", 175): "process_info_malformed",
                        ("_live", 211): "process_absent_or_exited",
                        ("_check_expected", 226): "expected_incarnation",
                        ("__init__", 272): "task_name_for_pid",
                        ("_read_token", 283): "task_info",
                        ("read", 291): "mach_authority_closed",
                        ("read", 296): "pid_for_task",
                        ("read", 302): "token_consistency",
                        ("read", 308): "token_pid_mismatch",
                        ("_verify_locked", 400): "retained_authority_closed",
                        ("_verify_locked", 405): "incarnation_changed",
                        ("_verify_locked", 407): "credentials_changed",
                        ("_verify_locked", 409): "token_rotated",
                        ("_check_child_locked", 493): "wait_ownership",
                        ("_check_child_locked", 496): "child_incarnation",
                    }
                    trace = provider.__traceback__
                    for _ in range(32):
                        if trace is None:
                            break
                        frame = trace.tb_frame
                        if frame.f_globals.get("__name__") == "runtime_protocol.darwin_process_binding":
                            substage = native_sites.get((frame.f_code.co_name, trace.tb_lineno))
                            if substage is not None:
                                stage = "verify.token." + substage
                        trace = trace.tb_next
                    if kind in {"NativeTokenCaptureError", "TaskNameUnavailable"}:
                        capture = getattr(provider, "capture_failure", None)
                        substage = capture.get("substage") if type(capture) is dict else None
                        if substage in {"task_name_for_pid", "task_info_first", "task_info_second",
                                        "pid_for_task", "token_consistency", "mach_port_deallocate"}:
                            stage = "verify.token." + substage
                    print(json.dumps({"event": "host_spawn_diagnostic_custody",
                                      "exception_class": kind, "stage": stage},
                                     sort_keys=True), file=sys.stderr, flush=True)
                except Exception:
                    pass  # Keep the original refusal and cleanup path.
            raise CustodyError("cleanup actor token observation is unavailable "
                               "[stage=verify.token; identity=unobserved; mismatched_fields=none]") from None
        try:
            identity = self._identity_provider(int(self._pinned["pid"]))
        except (CustodyError, OSError):
            raise CustodyError("cleanup actor identity observation is unavailable "
                               "[stage=verify.identity; identity=unavailable; mismatched_fields=none]") from None
        if identity is None:
            raise CustodyError("designated cleanup actor incarnation changed or is unknown "
                               "[stage=verify.identity; identity=absent; mismatched_fields=none]")
        try:
            observed = _incarnation(identity, token)
        except CustodyError:
            raise CustodyError("custody incarnation lacks authenticated identity "
                               "[stage=verify.incarnation; identity=available; mismatched_fields=none]") from None
        if observed != self._pinned:
            # _incarnation supplies the bounded field names for both mappings.
            fields = ",".join(key for key in self._pinned if observed[key] != self._pinned[key])
            raise CustodyError("designated cleanup actor incarnation changed or is unknown "
                               f"[stage=verify.compare; identity=available; mismatched_fields={fields}]")
        return dict(self._pinned)


class RetainedChildActor:
    """Positive exit proof only from a handle retained while its peer was live.

    PID absence/reuse, socket EOF and ps failures cannot create exit evidence.
    Nonchild recovery must instead replay an explicit durable relinquishment.
    """

    def __init__(self, child: subprocess.Popen[bytes], actor: AuthenticatedCleanupActor) -> None:
        pinned = actor.verify()
        if child.pid != pinned["pid"] or child.poll() is not None:
            raise CustodyError("cleanup actor is not this live retained child")
        self._child = child
        self._pinned = pinned

    def prove_exit(self, expected: Mapping[str, object]) -> None:
        if dict(expected) != self._pinned or self._child.poll() is None:
            raise CustodyError("designated cleanup actor has no positive retained-child exit proof")


class RoleCustodyAuthority:
    """Protected per-role designation, fenced through every destructive call.

    The atomic designation contains its bounded transition history, so one
    fsynced rename is the commit point and a lost ACK has an exact replay.
    Runtime ownership epochs are metadata; only a role transition advances its
    custody generation. No operation sweeps or invalidates delegated roles.
    """

    def __init__(self, scope_root: Path, role: str, *, timeout: float = 5.0) -> None:
        if not role or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for c in role):
            raise CustodyError("custody role is invalid")
        if not scope_root.is_absolute() or scope_root.is_symlink():
            raise CustodyError("custody scope is unsafe")
        if not math.isfinite(timeout) or timeout <= 0 or timeout > 60:
            raise CustodyError("custody guard timeout is invalid")
        descriptor = _open_authority_scope_lock(scope_root)
        os.close(descriptor)
        self.root, self.role, self.timeout = scope_root, role, timeout
        self.path = scope_root / ("designation-" + role + ".json")

    @contextmanager
    def _guard(self, *, exclusive: bool):
        darwin = process_binding.backend() == "darwin"
        primary = None
        descriptor = os.open(self.root / "cleanup.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            observed = os.fstat(descriptor)
            if not stat.S_ISREG(observed.st_mode) or not platform.is_owner_only(descriptor if sys.platform == "win32" else observed):
                raise CustodyError("custody cleanup guard is unsafe")
            deadline = time.monotonic() + self.timeout
            while True:
                try:
                    platform.lock_file(descriptor, exclusive=exclusive, blocking=False)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise CustodyError("custody cleanup guard timed out; authority unresolved")
                    time.sleep(min(0.005, max(0.0, deadline - time.monotonic())))
            yield
        except BaseException as error:
            primary = error
            raise
        finally:
            if darwin:
                # The guard owns this fd from open until its one close
                # attempt. Unlock failure cannot suppress that attempt or
                # replace the role body's original refusal/cancellation.
                first = primary
                for release in (platform.unlock_file, os.close):
                    try:
                        release(descriptor)
                    except BaseException as cleanup:
                        if first is None:
                            first = cleanup
                        elif cleanup is not first and not any(
                                existing is cleanup for existing in getattr(first, "native_release_errors", ())):
                            first.native_release_errors = (*getattr(first, "native_release_errors", ()), cleanup)
                            first.add_note("Additional Darwin role guard release failed: " + str(cleanup))
                if primary is None and first is not None:
                    raise first
            else:
                platform.unlock_file(descriptor)
                os.close(descriptor)

    def _read(self) -> dict[str, object]:
        raw, _ = _read_owner_file(self.path)
        if len(raw) > 256 * 1024:
            raise CustodyError("custody designation exceeds its bound")
        try:
            record = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise CustodyError("custody designation is malformed") from exc
        if (
            not isinstance(record, dict)
            or set(record) != {"version", "role", "generation", "owner_epoch", "state", "actor", "target", "transitions", "digest"}
            or record["version"] != DESIGNATION_VERSION or record["role"] != self.role
            or isinstance(record["generation"], bool) or not isinstance(record["generation"], int) or record["generation"] < 1
            or record["state"] not in ({"pending", "active", "relinquished"} if self.role == "runtime_owner" else {"pending", "active"})
            or not isinstance(record["actor"], dict) or not isinstance(record["target"], dict)
            or not isinstance(record["transitions"], list)
            or record["digest"] != _digest_bytes(_canonical({k: v for k, v in record.items() if k != "digest"}))
        ):
            raise CustodyError("custody designation is invalid")
        return record

    def _write(self, record: dict[str, object]) -> None:
        record = {k: v for k, v in record.items() if k != "digest"}
        record["digest"] = _digest_bytes(_canonical(record))
        if len(_canonical(record)) > 256 * 1024:
            raise CustodyError("custody transition history exceeds its bound")
        _atomic_owner_json(self.path, record)

    def designate_pending(self, *, actor: AuthenticatedCleanupActor, identity: Mapping[str, object],
                          token: Mapping[str, object], owner_epoch: str) -> None:
        if not isinstance(owner_epoch, str) or not owner_epoch or len(owner_epoch) > 256:
            raise CustodyError("custody owner epoch is invalid")
        with self._guard(exclusive=True):
            if self.path.exists():
                raise CustodyError("custody role already has a designation")
            self._write({"version": DESIGNATION_VERSION, "role": self.role, "generation": 1,
                         "owner_epoch": owner_epoch, "state": "pending", "actor": actor.verify(),
                         "target": _incarnation(identity, token), "transitions": []})

    def reserve_before_spawn(self, *, actor: AuthenticatedCleanupActor, owner_epoch: str,
                             admission_id: str) -> None:
        """Record the owner of an unbound launch obligation before Popen."""
        if not isinstance(owner_epoch, str) or not owner_epoch or len(owner_epoch) > 256 or not admission_id:
            raise CustodyError("pending launch custody binding is invalid")
        with self._guard(exclusive=True):
            if self.path.exists():
                raise CustodyError("custody role already has a designation")
            self._write({"version": DESIGNATION_VERSION, "role": self.role, "generation": 1,
                         "owner_epoch": owner_epoch, "state": "pending", "actor": actor.verify(),
                         "target": {"admission_id": admission_id}, "transitions": []})

    def bind_pending(self, *, actor: AuthenticatedCleanupActor, admission_id: str,
                     identity: Mapping[str, object], token: Mapping[str, object]) -> None:
        with self._guard(exclusive=True):
            record = self._read()
            self._check_actor(record, actor, 1)
            if record["state"] != "pending" or record["target"] != {"admission_id": admission_id}:
                raise CustodyError("pending launch obligation differs from registration")
            record["target"] = _incarnation(identity, token)
            self._write(record)

    def bind_target(self, *, actor: AuthenticatedCleanupActor, generation: int,
                    identity: Mapping[str, object], token: Mapping[str, object]) -> dict[str, object]:
        with self._guard(exclusive=True):
            record = self._read()
            self._check_actor(record, actor, generation)
            target = _incarnation(identity, token)
            if any(record["target"].get(k) != target.get(k) for k in ("pid", "birth_id", "uid")):
                raise CustodyError("custody target incarnation changed during exec binding")
            words = token.get("words")
            if not isinstance(words, list) or audit_token_details(words) != {k: token[k] for k in ("pid", "uid", "pidversion", "sha256")}:
                raise CustodyError("custody target kernel token is invalid")
            record.update(state="active", target={**target, "audit_token_words": words})
            self._write(record)
            return self._reference(record)

    def _check_actor(self, record: Mapping[str, object], actor: AuthenticatedCleanupActor, generation: int) -> None:
        if isinstance(generation, bool) or record["generation"] != generation or record["actor"] != actor.verify():
            raise CustodyError("stale cleanup actor or custody generation")

    def _reference(self, record: Mapping[str, object]) -> dict[str, object]:
        return {"version": ROLE_REFERENCE_VERSION, "scope_root": str(self.root), "role": self.role,
                "generation": record["generation"], "target": {k: v for k, v in record["target"].items() if k != "audit_token_words"}}

    def reference(self) -> dict[str, object]:
        with self._guard(exclusive=False):
            return self._reference(self._read())

    def verify_reference(self, reference: Mapping[str, object], *,
                         expected_actor: Mapping[str, object], owner_epoch: str,
                         identity_provider=None, token_provider=None) -> dict[str, object]:
        """Read-only independent proof; a reference never grants authority."""
        identity_provider = identity_provider or default_process_identity
        token_provider = token_provider or current_process_audit_token
        with self._guard(exclusive=False):
            record = self._read()
            if record["state"] != "active" or self._reference(record) != dict(reference) or record["actor"] != dict(expected_actor) or record["owner_epoch"] != owner_epoch:
                raise CustodyError("custody designation differs from selected owner/reference")
            for role, identity in (("actor", record["actor"]), ("target", reference["target"])):
                try:
                    observed = identity_provider(int(identity["pid"]))
                except (CustodyError, OSError):
                    raise CustodyError("custody designation identity observation is unavailable "
                                       f"[role={role}; stage=verify_reference.identity; identity=unavailable; mismatched_fields=none]") from None
                if observed is None:
                    raise CustodyError("custody designation has unavailable or changed kernel identity "
                                       f"[role={role}; stage=verify_reference.identity; identity=absent; mismatched_fields=none]")
                try:
                    token = token_provider(int(identity["pid"]))
                except (CustodyError, OSError):
                    raise CustodyError("custody designation token observation is unavailable "
                                       f"[role={role}; stage=verify_reference.token; identity=available; mismatched_fields=none]") from None
                try:
                    incarnation = _incarnation(observed, token)
                except CustodyError:
                    raise CustodyError("custody incarnation lacks authenticated identity "
                                       f"[role={role}; stage=verify_reference.incarnation; identity=available; mismatched_fields=none]") from None
                if incarnation != dict(identity):
                    # Only these fixed incarnation fields may enter diagnostics;
                    # full mapping equality above also rejects unknown keys.
                    fields = ",".join(key for key in ("pid", "uid", "birth_id", "audit_token_sha256", "audit_token_pidversion")
                                      if incarnation[key] != identity.get(key))
                    raise CustodyError("custody designation has unavailable or changed kernel identity "
                                       f"[role={role}; stage=verify_reference.compare; identity=available; mismatched_fields={fields or 'none'}]")
            return self._reference(record)

    def signal(self, *, actor: AuthenticatedCleanupActor, generation: int,
               expected_target: Mapping[str, object], signum: int,
               identity_provider: Callable[[int], Mapping[str, object] | None],
               signal_provider: Callable[[Sequence[int], int], None] = signal_audit_token,
               request_authorizer: Callable[[], None] | None = None) -> None:
        if isinstance(signum, bool) or int(signum) not in _admitted_signals():
            raise CustodyError("custody signal is outside the admitted set")
        # This guard deliberately spans observation AND the kernel signal. Exit
        # waits and RPCs belong outside it; TERM and KILL each reacquire it.
        with self._guard(exclusive=False):
            record = self._read()
            self._check_actor(record, actor, generation)
            if request_authorizer is not None:
                request_authorizer()
            target = record["target"]
            if record["state"] != "active" or {k: v for k, v in target.items() if k != "audit_token_words"} != dict(expected_target):
                raise CustodyError("custody target is pending, stale or differs from selected role")
            observed = identity_provider(int(target["pid"]))
            if observed is None or any(observed.get(k) != target[k] for k in ("pid", "birth_id", "uid")):
                raise CustodyError("custody target identity is unknown, absent or replaced")
            signal_provider(target["audit_token_words"], signum)

    def transfer(self, *, actor: AuthenticatedCleanupActor, next_actor: AuthenticatedCleanupActor,
                 generation: int, transition_id: str, owner_epoch: str,
                 dead_actor: RetainedChildActor | None = None) -> dict[str, object]:
        if not isinstance(transition_id, str) or not transition_id or len(transition_id) > 256:
            raise CustodyError("custody transfer identity is invalid")
        if not isinstance(owner_epoch, str) or not owner_epoch or len(owner_epoch) > 256:
            raise CustodyError("custody owner epoch is invalid")
        with self._guard(exclusive=True):
            record = self._read()
            requester, successor = actor.verify(), next_actor.verify()
            intent = {"transition_id": transition_id, "from_generation": generation,
                      "requester": requester, "next_actor": successor, "owner_epoch": owner_epoch}
            for transition in record["transitions"]:
                if transition["transition_id"] == transition_id:
                    if transition["intent"] != intent:
                        raise CustodyError("custody transfer replay conflicts with durable intent")
                    return dict(transition["ack"])
            if isinstance(generation, bool) or record["generation"] != generation or record["state"] != "active":
                raise CustodyError("custody transfer has a stale generation or pending target")
            if dead_actor is None:
                if record["actor"] != requester:
                    raise CustodyError("only the designated live actor may relinquish custody")
            else:
                if requester != successor:
                    raise CustodyError("dead-actor recovery must name the authenticated recovering actor")
                dead_actor.prove_exit(record["actor"])
            ack = {"version": DESIGNATION_VERSION, "transition_id": transition_id,
                   "role": self.role, "generation": generation + 1, "owner_epoch": owner_epoch,
                   "actor": successor, "target": {k: v for k, v in record["target"].items() if k != "audit_token_words"}}
            record["transitions"].append({"transition_id": transition_id, "intent": intent, "ack": ack})
            record.update(generation=generation + 1, owner_epoch=owner_epoch, actor=successor)
            self._write(record)  # Durable commit BEFORE reply/ACK; replay uses this exact record.
            return ack

    def _runtime_intent(self, *, kind: str, actor: AuthenticatedCleanupActor, generation: int,
                        transition_id: str, owner_epoch: str,
                        sealed: Mapping[str, object] | None = None) -> dict[str, object]:
        if (self.role != "runtime_owner" or kind not in {"relinquish", "claim"}
                or isinstance(generation, bool) or not isinstance(generation, int) or generation < 1
                or not isinstance(transition_id, str) or not transition_id or len(transition_id) > 256
                or not isinstance(owner_epoch, str) or not owner_epoch or len(owner_epoch) > 256):
            raise CustodyError("Runtime custody transition binding is invalid")
        requester = actor.verify()
        intent = {"kind": kind, "transition_id": transition_id, "from_generation": generation,
                  "requester": requester, "owner_epoch": owner_epoch}
        if kind == "claim":
            intent.update(next_actor=requester, sealed=dict(sealed or {}))
        return intent

    @staticmethod
    def _replay_runtime(record: Mapping[str, object], transition_id: str,
                        intent: Mapping[str, object]) -> dict[str, object] | None:
        matches = [t for t in record["transitions"] if isinstance(t, dict) and t.get("transition_id") == transition_id]
        if len(matches) > 1:
            raise CustodyError("Runtime custody transition is duplicated")
        if matches:
            transition = matches[0]
            if transition.get("intent") != dict(intent) or not isinstance(transition.get("ack"), dict):
                raise CustodyError("Runtime custody replay conflicts with durable intent")
            expected = {"version": DESIGNATION_VERSION, "transition_id": transition_id,
                        "role": "runtime_owner", "generation": intent["from_generation"] + 1,
                        "owner_epoch": intent["owner_epoch"], "actor": intent["requester"],
                        "target": {k: v for k, v in record["target"].items() if k != "audit_token_words"},
                        "state": "relinquished" if intent["kind"] == "relinquish" else "active"}
            if transition["ack"] != expected:
                raise CustodyError("Runtime custody replay ACK differs from durable intent")
            return dict(transition["ack"])
        return None

    def committed(self, transition_id: str, intent: Mapping[str, object]) -> dict[str, object] | None:
        """Read back a specific commit; its historical ACK is never signal authority."""
        with self._guard(exclusive=False):
            record = self._read()
            ack = self._replay_runtime(record, transition_id, intent)
            if ack is not None:
                return ack
            if record["owner_epoch"] != intent.get("owner_epoch") or record["generation"] != intent.get("from_generation"):
                raise CustodyError("Runtime custody commit outcome is unknown")
            if intent.get("kind") == "relinquish" and (record["state"] != "active" or record["actor"] != intent.get("requester")):
                raise CustodyError("Runtime custody relinquish outcome is unknown")
            return None

    def _continuity(self, record: Mapping[str, object], sealed: Mapping[str, object], owner_epoch: str) -> None:
        """Check a bounded explicit handoff lineage, not permission by token possession."""
        target = {k: v for k, v in record["target"].items() if k != "audit_token_words"}
        anchor = sealed.get("generation")
        if (set(sealed) != {"version", "scope_root", "role", "generation", "target"}
                or sealed.get("version") != ROLE_REFERENCE_VERSION or sealed.get("role") != "runtime_owner"
                or sealed.get("scope_root") != str(self.root) or isinstance(anchor, bool)
                or not isinstance(anchor, int) or anchor < 1 or sealed.get("target") != target
                or record["owner_epoch"] != owner_epoch or not isinstance(record["target"].get("audit_token_words"), list)):
            raise CustodyError("Runtime custody lineage anchor differs")
        history = record["transitions"]
        # Runtime launch creates a new scope at the sealed generation. Do not
        # reinterpret generic transfers or invent an earlier baseline.
        if record["generation"] != anchor + len(history):
            raise CustodyError("Runtime custody lineage generation differs")
        previous_actor = None
        seen = set()
        for offset, transition in enumerate(history):
            if not isinstance(transition, dict) or set(transition) != {"transition_id", "intent", "ack"}:
                raise CustodyError("Runtime custody lineage entry is invalid")
            intent, ack = transition["intent"], transition["ack"]
            kind = "relinquish" if offset % 2 == 0 else "claim"
            if not isinstance(intent, dict) or not isinstance(ack, dict):
                raise CustodyError("Runtime custody lineage entry is malformed")
            identifier = transition["transition_id"]
            if (not isinstance(identifier, str) or not identifier or identifier in seen
                    or set(intent) != ({"kind", "transition_id", "from_generation", "requester", "owner_epoch"} if kind == "relinquish" else {"kind", "transition_id", "from_generation", "requester", "owner_epoch", "next_actor", "sealed"})
                    or intent.get("kind") != kind or intent.get("transition_id") != identifier
                    or intent.get("from_generation") != anchor + offset or intent.get("owner_epoch") != owner_epoch
                    or ack != {"version": DESIGNATION_VERSION, "transition_id": identifier, "role": self.role,
                               "generation": anchor + offset + 1, "owner_epoch": owner_epoch,
                               "actor": intent.get("requester"), "target": target,
                               "state": "relinquished" if kind == "relinquish" else "active"}
                    or (kind == "relinquish" and previous_actor is not None and intent.get("requester") != previous_actor)
                    or (kind == "claim" and (intent.get("next_actor") != intent.get("requester") or intent.get("sealed") != dict(sealed)))):
                raise CustodyError("Runtime custody lineage continuity differs")
            seen.add(identifier)
            previous_actor = ack["actor"]
        expected_state = "relinquished" if len(history) % 2 else "active"
        if record["state"] != expected_state or (history and record["actor"] != previous_actor):
            raise CustodyError("Runtime custody lineage terminal state differs")

    def relinquish(self, *, actor: AuthenticatedCleanupActor, generation: int,
                   transition_id: str, owner_epoch: str) -> dict[str, object]:
        intent = self._runtime_intent(kind="relinquish", actor=actor, generation=generation,
                                      transition_id=transition_id, owner_epoch=owner_epoch)
        with self._guard(exclusive=True):
            record = self._read()
            replay = self._replay_runtime(record, transition_id, intent)
            if replay is not None:
                return replay
            self._check_actor(record, actor, generation)
            if record["state"] != "active" or record["owner_epoch"] != owner_epoch or not isinstance(record["target"].get("audit_token_words"), list):
                raise CustodyError("Runtime custody cannot relinquish this designation")
            ack = {"version": DESIGNATION_VERSION, "transition_id": transition_id, "role": self.role,
                   "generation": generation + 1, "owner_epoch": owner_epoch, "actor": intent["requester"],
                   "target": {k: v for k, v in record["target"].items() if k != "audit_token_words"}, "state": "relinquished"}
            record["transitions"].append({"transition_id": transition_id, "intent": intent, "ack": ack})
            record.update(generation=generation + 1, state="relinquished")
            self._write(record)
            return ack

    def claim(self, *, actor: AuthenticatedCleanupActor, generation: int, transition_id: str,
              sealed: Mapping[str, object], owner_epoch: str,
              identity_provider: Callable[[int], Mapping[str, object] | None]) -> dict[str, object]:
        intent = self._runtime_intent(kind="claim", actor=actor, generation=generation,
                                      transition_id=transition_id, owner_epoch=owner_epoch, sealed=sealed)
        with self._guard(exclusive=True):
            record = self._read()
            self._continuity(record, sealed, owner_epoch)
            replay = self._replay_runtime(record, transition_id, intent)
            if replay is not None:
                return replay
            if record["state"] != "relinquished" or record["generation"] != generation:
                raise CustodyError("Runtime custody is not relinquished at the selected generation")
            target = record["target"]
            observed = identity_provider(int(target["pid"]))
            if (observed is None or any(observed.get(k) != target[k] for k in ("pid", "birth_id", "uid"))
                    or intent["requester"]["uid"] != target["uid"]):
                raise CustodyError("Runtime custody target incarnation or claimant uid differs")
            ack = {"version": DESIGNATION_VERSION, "transition_id": transition_id, "role": self.role,
                   "generation": generation + 1, "owner_epoch": owner_epoch, "actor": intent["requester"],
                   "target": {k: v for k, v in target.items() if k != "audit_token_words"}, "state": "active"}
            record["transitions"].append({"transition_id": transition_id, "intent": intent, "ack": ack})
            record.update(generation=generation + 1, state="active", actor=intent["requester"])
            self._write(record)
            return ack


class RoleBoundCustodyBroker:
    """One-role broker whose sealed durable ledger is later signal authority."""

    def __init__(
        self,
        *,
        role: str,
        identity_provider: Callable[[int], Mapping[str, object] | None],
        ledger_root: Path,
        timeout: float = 5.0,
        authority_journal: Path | None = None,
        authority_scope_root: Path | None = None,
        owner_epoch: str | None = None,
        launch_parent: AuthenticatedCleanupActor | None = None,
        retain_post_exec_connection: bool = False,
    ) -> None:
        if not role or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for c in role):
            raise CustodyError("custody role is invalid")
        if not process_binding.supported():
            raise CustodyError("Darwin audit-token custody is unavailable")
        self.role = role
        self.identity_provider = identity_provider
        self.timeout = timeout
        self.authority_journal = (
            Path(os.path.abspath(authority_journal))
            if authority_journal is not None else None
        )
        self.authority_scope_root = (
            Path(os.path.abspath(authority_scope_root))
            if authority_scope_root is not None else None
        )
        if (self.authority_journal is None) != (self.authority_scope_root is None):
            raise CustodyError("custody authority journal and scope must be configured together")
        self._authority_scope_descriptor: int | None = None
        self._authority_scope_guard = threading.Lock()
        self.run_id = _digest_bytes(os.urandom(32))
        if sys.platform == "win32":
            _mkdir_owner_only(ledger_root.parent, parents=True, exist_ok=True)
            if not platform.is_owner_only(ledger_root.parent):
                raise CustodyError("custody ledger parent is not owner-only")
        else:
            _mkdir_owner_only(ledger_root.parent, parents=True, exist_ok=True)
            _validate_private_directory(ledger_root.parent, label="custody ledger parent")
        _mkdir_owner_only(ledger_root, parents=True, exist_ok=False)
        platform.owner_only(ledger_root)
        self.root = ledger_root
        self.journal_path = ledger_root / "custody.journal.jsonl"
        self.ledger_path = ledger_root / "custody.ledger.json"
        self.cleanup_actor = None
        self.socket_root = None
        try:
            self.cleanup_actor = AuthenticatedCleanupActor.current()
            self.launch_parent = launch_parent or self.cleanup_actor
            self.role_authority = RoleCustodyAuthority(self.authority_scope_root or (ledger_root / "authority"), role, timeout=timeout)
            self.owner_epoch = owner_epoch or self.run_id
            self.custody_generation = 1
            self.role_authority.reserve_before_spawn(actor=self.cleanup_actor, owner_epoch=self.owner_epoch,
                                                     admission_id=self.run_id)
            self.socket_root = (Path(tempfile.mkdtemp(prefix="runtime-cb-"))
                                if sys.platform == "win32" else _create_compact_socket_root())
            platform.owner_only(self.socket_root)
            self.socket_path = self.socket_root / "s"
        except BaseException as primary:
            if process_binding.backend() == "darwin":
                # Keep the durable role reservation. Only resources actually
                # acquired by this constructor may be released here.
                for closer in (self.socket_root.rmdir if self.socket_root is not None else None,
                               self.cleanup_actor.close if self.cleanup_actor is not None else None):
                    if closer is None:
                        continue
                    try:
                        closer()
                    except BaseException as error:
                        if error is not primary:
                            primary.native_release_errors = (*getattr(primary, "native_release_errors", ()), error)
                            primary.add_note("Additional Darwin broker setup release failed: " + str(error))
            raise
        listener: socket.socket | None = None

        def cleanup_darwin_construction(primary, listener):
            self._darwin_listener_close_attempted = listener is not None
            self._darwin_actor_close_attempted = True
            def remove_root():
                try:
                    self.socket_root.rmdir()
                except FileNotFoundError:
                    pass
            for closer in (listener.close if listener is not None else None,
                           lambda: self.socket_path.unlink(missing_ok=True),
                           remove_root, self._release_authority_scope,
                           self.cleanup_actor.close):
                if closer is None:
                    continue
                try:
                    closer()
                except BaseException as error:
                    if error is not primary:
                        primary.native_release_errors = (*getattr(primary, "native_release_errors", ()), error)
                        primary.add_note("Darwin broker construction release failed: " + str(error))

        try:
            listener = platform.handoff_listener(timeout=timeout)
            if listener is None:
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                listener.bind(str(self.socket_path))
                platform.owner_only(self.socket_path)
                listener.listen(8)
                listener.settimeout(timeout)
            else:
                _atomic_owner_json(self.socket_path, {"endpoint": listener.endpoint})
        except BaseException as primary:
            if process_binding.backend() == "darwin":
                cleanup_darwin_construction(primary, listener)
                raise
            if listener is not None:
                listener.close()
            self.socket_path.unlink(missing_ok=True)
            try:
                self.socket_root.rmdir()
            except OSError:
                pass
            if self._authority_scope_descriptor is not None:
                platform.unlock_file(self._authority_scope_descriptor)
                os.close(self._authority_scope_descriptor)
                self._authority_scope_descriptor = None
            raise
        self.listener = listener
        try:
            self._authority_scope_descriptor = (
                _acquire_scope_admission(self.authority_scope_root, timeout=timeout)
                if self.authority_scope_root is not None else None
            )
        except BaseException as primary:
            if process_binding.backend() == "darwin":
                cleanup_darwin_construction(primary, self.listener)
                raise
            self.listener.close()
            self.socket_path.unlink(missing_ok=True)
            try:
                self.socket_root.rmdir()
            except OSError:
                pass
            raise
        self.sequence = 0
        self.chain_head: str | None = None
        self.state = "accepting"
        self.registration: dict[str, object] | None = None
        self.ack: dict[str, object] | None = None
        self.error: BaseException | None = None
        self._post_exec_authority_validated = False
        self._native_peer = None
        self._close_native_peer = None
        self._original_child = None
        self._original_child_reap_guard = None
        self._original_child_lock = threading.RLock()
        self._original_child_ready = threading.Event()
        self._custody_closed = False
        self._custody_close_error = None
        self._post_exec_close_error = None
        self._scope_release_error = None
        self._darwin_listener_close_attempted = False
        self._darwin_pre_release_token = None
        self._darwin_pre_release_invalidated = False
        self._darwin_resume_attempted = False
        self._retain_post_exec_connection = bool(retain_post_exec_connection and sys.platform == "darwin")
        self._post_exec_connection: socket.socket | None = None
        self._cleanup_deadline: float | None = None
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        try:
            self._thread.start()
        except BaseException as primary:
            if process_binding.backend() == "darwin":
                cleanup_darwin_construction(primary, self.listener)
                raise
            self.listener.close()
            self.socket_path.unlink(missing_ok=True)
            try:
                self.socket_root.rmdir()
            except OSError:
                pass
            self._release_authority_scope()
            raise

    def bind_original_child(self, child: subprocess.Popen, *, reap_guard) -> None:
        """Bind the actual launch and its sole reaper before registration ACK.

        Capture waits for the wrapper's session setup. A PID or a retained
        socket is never a substitute for this independently owned child.
        """
        if process_binding.backend() != "darwin" or reap_guard is None:
            raise CustodyError("Darwin original child requires its shared reap guard")
        with self._original_child_lock:
            if (self._original_child is not None or self.state != "accepting"
                    or self._ready.is_set() or getattr(self, "_custody_closed", False)):
                raise CustodyError("Darwin original child handoff is already closed")
            self._original_child = child
            self._original_child_reap_guard = reap_guard
            self._original_child_ready.set()

    def _retain_darwin_registration(self, connection, frame, *, deadline):
        """Compare independent peer and child rights; keep only the child."""
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not self._original_child_ready.wait(remaining):
            raise CustodyError("Darwin custody requires the original child and shared reap guard")
        with self._original_child_lock:
            child = self._original_child
            if (getattr(self, "_custody_closed", False) or child is None
                    or child.pid != frame["pid"] or self._native_peer is not None):
                raise CustodyError("Darwin registration differs from the original child")
            peer = native = None
            try:
                expected = self.identity_provider(child.pid)
                if expected is None or expected.get("parent_pid") != self.launch_parent.verify()["pid"]:
                    raise CustodyError("Darwin original child incarnation is unavailable")
                peer = process_binding.retain_peer(connection, expected=expected)
                pre = _retained_peer_token(peer, expected)
                native = process_binding.retain_child(
                    child, reap_guard=self._original_child_reap_guard, expected=expected)
                if (_retained_peer_token(native, expected) != pre
                        or _retained_peer_token(peer, expected) != pre):
                    raise CustodyError("Darwin peer and original child native tokens differ")
                # Consume the peer close even on failure. Never retry a native
                # release whose outcome is uncertain, and never ACK that case.
                closing, peer = peer, None
                try:
                    closing.close()
                except BaseException as cleanup:
                    first = getattr(self, "_custody_close_error", None)
                    if first is None:
                        self._custody_close_error = cleanup
                    elif first is not cleanup and not any(
                            existing is cleanup for existing in getattr(first, "native_release_errors", ())):
                        first.native_release_errors = (*getattr(first, "native_release_errors", ()), cleanup)
                    raise
                closer = weakref.finalize(self, native.close)
                self._native_peer, self._close_native_peer = native, closer
                return native
            except BaseException as primary:
                release_error = getattr(primary, "port_release_error", None)
                if release_error is not None:
                    first = getattr(self, "_custody_close_error", None)
                    if first is None:
                        self._custody_close_error = release_error
                    elif first is not release_error and not any(
                            existing is release_error for existing in getattr(first, "native_release_errors", ())):
                        first.native_release_errors = (*getattr(first, "native_release_errors", ()), release_error)
                for reference in (peer, native):
                    if reference is not None:
                        try:
                            reference.close()
                        except BaseException as cleanup:
                            first = getattr(self, "_custody_close_error", None)
                            if first is None:
                                self._custody_close_error = cleanup
                            elif first is not cleanup and not any(
                                    existing is cleanup for existing in getattr(first, "native_release_errors", ())):
                                first.native_release_errors = (*getattr(first, "native_release_errors", ()), cleanup)
                            errors = getattr(primary, "native_release_errors", ())
                            primary.native_release_errors = (*errors, cleanup)
                            primary.add_note("Darwin registration release failed: " + str(cleanup))
                if isinstance(primary, process_binding.ProcessBindingError):
                    raise CustodyError(str(primary)) from primary
                raise

    def _darwin_owned_target(self):
        from runtime_protocol.darwin_process_binding import OwnedChildHandle
        native = getattr(self, "_native_peer", None)
        if (getattr(self, "_custody_closed", False) or not isinstance(native, OwnedChildHandle)
                or self._original_child is None or self._original_child.returncode is not None
                or getattr(native, "_child", None) is not self._original_child
                or getattr(native, "_reap_guard", None) is not self._original_child_reap_guard):
            raise CustodyError("Darwin target requires retained original-child authority")
        return native

    def _refresh_darwin_target(self, expected, *, peer_token=None):
        native = self._darwin_owned_target()
        was_closed = getattr(native, "_closed", False)
        try:
            native.refresh_after_exec()
        except BaseException as exc:
            # Refresh can consume an old Mach right before its release fails.
            # The backend then closes the handle; its no-op close cannot prove
            # that the previously consumed right was actually released.
            release_error = getattr(exc, "port_release_error", None)
            if release_error is None and not was_closed and getattr(native, "_closed", False):
                release_error = exc
            if release_error is not None:
                with self._original_child_lock:
                    first = getattr(self, "_custody_close_error", None)
                    if first is None:
                        self._custody_close_error = release_error
                    elif first is not release_error and not any(
                            existing is release_error for existing in getattr(first, "native_release_errors", ())):
                        first.native_release_errors = (*getattr(first, "native_release_errors", ()), release_error)
            if isinstance(exc, process_binding.ProcessBindingError):
                raise CustodyError(str(exc)) from exc
            raise
        token = _retained_peer_token(native, expected)
        if peer_token is not None and token != peer_token:
            raise CustodyError("Darwin exec peer differs from retained original child")
        return token

    def _resume_registered_once(self):
        with self._original_child_lock:
            native = self._darwin_owned_target()
            if (self.registration is None or self.registration.get("suspended_release") is not None
                    or getattr(self, "_darwin_pre_release_invalidated", False)):
                raise CustodyError("Darwin suspended release is unavailable or already consumed")
            # A failed write, failed signal, or lost completion never replays
            # release. The native handle consumes its separate one-shot latch.
            try:
                suspended = native.verify_suspended()
            except process_binding.ProcessBindingError as exc:
                raise CustodyError(str(exc)) from exc
            if (suspended.get("words") != self.registration.get("audit_token_words")
                    or suspended.get("sha256") != self.registration.get("audit_token_sha256")
                    or suspended.get("pidversion") != self.registration.get("audit_token_pidversion")):
                raise CustodyError("Darwin suspended launch differs from registered original")
            self._darwin_pre_release_token = list(suspended["words"])
            self.registration["suspended_release"] = "intent"
            self._persist("suspended_release_intent")
            # Consume BEFORE crossing the provider boundary. Any exception
            # from that call (including cancellation) is delivery-uncertain.
            self._darwin_resume_attempted = True
            try:
                process_binding.resume_once(native)
            except process_binding.ProcessBindingError as exc:
                raise CustodyError(str(exc)) from exc
            self.registration["suspended_release"] = "completed"
            self._persist("suspended_release_completed")

    def failed_admission_never_released(self, child, *, reap_guard, invalidate=False) -> bool:
        """Narrow local witness, never reconstructed from a journal or PID.

        The trusted wrapper entered suspended SETEXEC, independent peer/child
        tokens matched after exec, the active designation was bound, and the
        broker verified suspension before release intent. Its serving thread
        must have finished without crossing the one-shot resume boundary.
        A caller still needs the role-checked signal path and its own wait.
        This relies on the trusted wrapper and exclusive release contract,
        not on an ability to prevent arbitrary external signal delivery.
        A refused no-ACK cleanup consumes this historical witness permanently.
        """
        if process_binding.backend() != "darwin":
            return False
        with self._original_child_lock:
            if self._original_child is not child or self._original_child_reap_guard is not reap_guard:
                return False
            if (invalidate or getattr(child, "_runtime_retained_wait_ownership_lost", False)
                    or (getattr(self, "_darwin_pre_release_token", None) is not None
                        and (self.registration is None
                             or self.registration.get("audit_token_words") != self._darwin_pre_release_token))):
                self._darwin_pre_release_invalidated = True
            return (
                not getattr(self, "_darwin_pre_release_invalidated", False)
                and self.error is not None and self._ready.is_set()
                and not self._thread.is_alive()
                and self._post_exec_authority_validated
                and getattr(self, "_darwin_resume_attempted", None) is False
                and getattr(self, "_darwin_pre_release_token", None) is not None
                and self.registration is not None
                and self.registration.get("suspended_release") == "intent"
                and self.registration.get("audit_token_words") == self._darwin_pre_release_token
                and self._original_child is child
                and self._original_child_reap_guard is reap_guard
            )


    def _release_authority_scope(self) -> None:
        if process_binding.backend() == "darwin":
            with self._authority_scope_guard:
                previous = getattr(self, "_scope_release_error", None)
                if previous is not None:
                    raise previous
                descriptor = self._authority_scope_descriptor
                self._authority_scope_descriptor = None
                if descriptor is None:
                    return
                primary = None
                try:
                    platform.unlock_file(descriptor)
                except BaseException as error:
                    primary = error
                try:
                    os.close(descriptor)
                except BaseException as error:
                    if primary is None:
                        primary = error
                    elif primary is not error:
                        primary.native_release_errors = (*getattr(primary, "native_release_errors", ()), error)
                        primary.add_note("Darwin scope close failed: " + str(error))
                if primary is not None:
                    self._scope_release_error = primary
                    raise primary
            return
        with self._authority_scope_guard:
            descriptor = self._authority_scope_descriptor
            self._authority_scope_descriptor = None
        if descriptor is not None:
            try:
                platform.unlock_file(descriptor)
            finally:
                os.close(descriptor)

    def abort_before_spawn(self) -> None:
        """Release an admission that never reached a workload Popen call."""

        if self.registration is not None:
            raise CustodyError("registered custody cannot use pre-spawn abort")
        if process_binding.backend() == "darwin":
            with self._original_child_lock:
                if self._original_child is not None:
                    raise CustodyError("original child exists; pre-spawn abort refused")
                if not getattr(self, "_custody_closed", False):
                    self._custody_closed = True
                    def finish(callback):
                        try:
                            callback()
                        except BaseException as error:
                            first = getattr(self, "_custody_close_error", None)
                            if first is None:
                                self._custody_close_error = error
                            elif first is not error and not any(
                                    existing is error for existing in getattr(first, "native_release_errors", ())):
                                first.native_release_errors = (*getattr(first, "native_release_errors", ()), error)

                    if not getattr(self, "_darwin_listener_close_attempted", False):
                        self._darwin_listener_close_attempted = True
                        finish(self.listener.close)
                    finish(lambda: self.socket_path.unlink(missing_ok=True))
                    def remove_root():
                        try:
                            self.socket_root.rmdir()
                        except FileNotFoundError:
                            pass
                    finish(remove_root)
                    finish(self._release_authority_scope)
                    if not getattr(self, "_darwin_actor_close_attempted", False):
                        self._darwin_actor_close_attempted = True
                        finish(self.cleanup_actor.close)
            # The serving thread may still own a rejected connection. Do not
            # claim complete pre-spawn cleanup until its finalizer has run.
            try:
                self._thread.join(timeout=self.timeout)
                if self._thread.is_alive():
                    raise CustodyError("Darwin admission thread did not stop after pre-spawn abort")
            except BaseException as error:
                with self._original_child_lock:
                    first = getattr(self, "_custody_close_error", None)
                    if first is None:
                        self._custody_close_error = error
                    elif first is not error and not any(
                            existing is error for existing in getattr(first, "native_release_errors", ())):
                        first.native_release_errors = (*getattr(first, "native_release_errors", ()), error)
            with self._original_child_lock:
                previous = getattr(self, "_custody_close_error", None)
                if previous is not None:
                    raise previous
            return
        self.listener.close()
        self.socket_path.unlink(missing_ok=True)
        try:
            self.socket_root.rmdir()
        except OSError:
            pass
        self._release_authority_scope()

    def child_environment(self, argv: Sequence[str], *, start_new_session: bool) -> dict[str, str]:
        candidate = Path(argv[0])
        if not candidate.is_absolute():
            located = shutil.which(argv[0])
            if located is None:
                raise CustodyError("custodied executable is unavailable")
            candidate = Path(located)
        lexical_executable = str(Path(os.path.abspath(candidate)))
        resolved = candidate.resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise CustodyError("custodied executable is not executable")
        # Preserve the validated lexical venv executable for exec. Resolving a
        # venv symlink here would silently leave its installed environment.
        normalized = [lexical_executable, *list(argv[1:])]
        return {
            "ASTRID_RUNTIME_CUSTODY_SOCKET": str(self.socket_path),
            "ASTRID_RUNTIME_CUSTODY_RUN_ID": self.run_id,
            "ASTRID_RUNTIME_CUSTODY_ROLE": self.role,
            "ASTRID_RUNTIME_CUSTODY_START_SESSION": "1" if start_new_session else "0",
            "ASTRID_RUNTIME_CUSTODY_TIMEOUT_SECONDS": repr(self.timeout),
            "ASTRID_RUNTIME_CUSTODY_TARGET_B64": base64.b64encode(
                _canonical(normalized)
            ).decode("ascii"),
        }

    def wait_until_sealed(self) -> None:
        if not self._ready.wait(self.timeout):
            if process_binding.backend() == "darwin" and self.error is not None:
                raise self.error
            raise CustodyError("custody registration timed out")
        self._thread.join(timeout=self.timeout)
        if self.error is not None:
            if process_binding.backend() == "darwin":
                raise self.error
            raise CustodyError(f"custody registration failed: {self.error}") from self.error
        if process_binding.backend() == "darwin":
            previous = getattr(self, "_custody_close_error", None)
            if previous is not None:
                raise previous
            if getattr(self, "_custody_closed", False):
                raise CustodyError("Darwin custody is closed")
        if (
            self._thread.is_alive()
            or self.state not in {"sealed", "ready-bound"}
            or self.registration is None
        ):
            raise CustodyError("custody admission did not seal")

    def set_cleanup_deadline(self, deadline: float) -> None:
        self._cleanup_deadline = deadline

    def _observe_registered_identity(self, pid: int) -> Mapping[str, object] | None:
        if self.identity_provider is default_process_identity:
            remaining = (
                1.0 if self._cleanup_deadline is None
                else self._cleanup_deadline - time.monotonic()
            )
            return default_process_identity(pid, timeout=min(1.0, remaining))
        return self.identity_provider(pid)

    def signal(self, signum: int, *, expected_pid: int) -> None:
        """Signal only the sealed role and exact process incarnation."""

        if int(signum) not in _admitted_signals():
            raise CustodyError("custody signal is outside the admitted set")
        if self.state not in {"sealed", "ready-bound"} or self.registration is None:
            raise CustodyError("custody admission is not sealed")
        identity = self.registration.get("identity")
        if not isinstance(identity, dict) or identity.get("pid") != expected_pid:
            raise CustodyError("registered custody PID differs from the process handle")
        self.role_authority.signal(
            actor=self.cleanup_actor, generation=self.custody_generation,
            expected_target=self.role_authority.reference()["target"], signum=signum,
            identity_provider=self._observe_registered_identity,
            signal_provider=self._signal_registered,
        )

    def signal_failed_admission(self, signum: int, *, expected_pid: int) -> None:
        """Clean up only a failed admission with authenticated post-exec authority.

        A persistence or final-seal failure must not discard the live child.  This
        path does not admit that child: it is available only after the broker has
        authenticated the post-exec audit token and current process incarnation.
        """

        darwin = process_binding.backend() == "darwin"
        try:
            if darwin:
                # The native signal callback takes role guard -> original
                # child lock -> reap lock. Do not hold the original-child
                # lock across role_authority.signal (reverse lock order).
                with self._original_child_lock:
                    if getattr(self, "_darwin_pre_release_invalidated", False):
                        raise CustodyError("Darwin never-released witness is invalidated")
            if int(signum) not in _admitted_signals():
                raise CustodyError("custody signal is outside the admitted set")
            if (
                self.error is None
                or not self._post_exec_authority_validated
                or self.registration is None
            ):
                raise CustodyError("failed admission has no validated post-exec authority")
            identity = self.registration.get("identity")
            if not isinstance(identity, dict) or identity.get("pid") != expected_pid:
                raise CustodyError("registered custody PID differs from the process handle")
            self.role_authority.signal(
                actor=self.cleanup_actor, generation=self.custody_generation,
                expected_target=self.role_authority.reference()["target"], signum=signum,
                identity_provider=self._observe_registered_identity,
                signal_provider=self._signal_registered,
            )
        except BaseException:
            if darwin:
                # Covers refusals before _signal_registered as well: stale
                # actor/generation, target observation, malformed request,
                # cancellation, etc. A later successful root wait cannot
                # undo this known refusal of the no-ACK cleanup route.
                with self._original_child_lock:
                    if (getattr(self, "_darwin_resume_attempted", None) is False
                            and getattr(self, "_darwin_pre_release_token", None) is not None):
                        self._darwin_pre_release_invalidated = True
            raise


    def signal_from_launch_parent(self, *, requester: AuthenticatedCleanupActor,
                                  generation: int, expected_target: Mapping[str, object], signum: int) -> None:
        """Execute a child's signal request as its designated host owner.

        The engine's retained private identity authorizes a request to its host;
        it receives no token possession or active cleanup designation itself.
        """
        if self.role != "engine_listener" or int(signum) not in {int(platform.TERM), int(platform.KILL)}:
            raise CustodyError("delegated engine signal is outside the listener contract")

        def authenticate_request() -> None:
            if requester.verify() != self.launch_parent.verify():
                raise CustodyError("listener signal requester differs from authenticated engine parent")

        self.role_authority.signal(actor=self.cleanup_actor, generation=generation,
                                   expected_target=expected_target, signum=signum,
                                   identity_provider=self._observe_registered_identity,
                                   signal_provider=self._signal_registered,
                                   request_authorizer=authenticate_request)

    def _signal_registered(self, words, signum) -> None:
        if process_binding.backend() == "darwin":
            # RoleCustodyAuthority retains its own guard across this delivery.
            # Serialize the historical witness with the original-child lock;
            # native delivery then takes reap -> Popen wait -> native locks.
            with self._original_child_lock:
                narrow = (self.error is not None
                          and getattr(self, "_darwin_resume_attempted", None) is False
                          and getattr(self, "_darwin_pre_release_token", None) is not None)
                try:
                    if narrow and getattr(self, "_darwin_pre_release_invalidated", False):
                        raise CustodyError("Darwin never-released witness is invalidated")
                    native = self._darwin_owned_target()
                    if self.registration is None:
                        raise CustodyError("registered process has no retained native authority")
                    with self._original_child_reap_guard:
                        _retained_peer_token(native, self.registration["identity"])
                        if narrow:
                            if (list(words) != self._darwin_pre_release_token
                                    or self.registration.get("audit_token_words") != self._darwin_pre_release_token):
                                raise CustodyError("Darwin suspended cleanup token differs")
                            if isinstance(signum, bool) or not isinstance(signum, int) or signum not in _admitted_signals():
                                raise CustodyError("custody signal is outside the admitted set")
                            # Verify suspension again inside the same canonical
                            # owned-handle lock interval as destructive delivery.
                            try:
                                return native.signal(signum, words=words, require_suspended=True)
                            except process_binding.ProcessBindingError as exc:
                                raise CustodyError(str(exc)) from exc
                        return signal_audit_token(words, signum, authority=native)
                except BaseException:
                    if narrow:
                        # Absence after a refusal is NOT evidence that the
                        # original never ran. Preserve graph uncertainty.
                        self._darwin_pre_release_invalidated = True
                    raise
        if process_binding.backend() not in ("linux", "windows"):
            return signal_audit_token(words, signum)
        if self._native_peer is None or self.registration is None:
            raise CustodyError("registered process has no retained native authority")
        _retained_peer_token(self._native_peer, self.registration["identity"])
        signal_audit_token(words, signum, authority=self._native_peer)

    def close(self) -> None:
        """Release retained native custody after the owner's final operation."""
        if process_binding.backend() == "darwin":
            with self._original_child_lock:
                thread = getattr(self, "_thread", None)
                if thread is not None and thread.is_alive():
                    previous = getattr(self, "_custody_close_error", None)
                    if previous is not None:
                        raise previous
                    raise CustodyError("Darwin admission cleanup thread is still unresolved")
                if getattr(self, "_custody_closed", False):
                    previous = getattr(self, "_custody_close_error", None)
                    if previous is not None:
                        raise previous
                    return
                self._custody_closed = True
                for closer in (self.close_post_exec_channel, self._close_native_peer,
                               self.cleanup_actor.close):
                    if closer is None:
                        continue
                    try:
                        closer()
                    except BaseException as error:
                        first = getattr(self, "_custody_close_error", None)
                        if first is None:
                            self._custody_close_error = error
                        elif first is not error and not any(
                                existing is error for existing in getattr(first, "native_release_errors", ())):
                            first.native_release_errors = (*getattr(first, "native_release_errors", ()), error)
                previous = getattr(self, "_custody_close_error", None)
                if previous is not None:
                    raise previous
            return
        try:
            self.close_post_exec_channel()
        finally:
            try:
                closer = getattr(self, "_close_native_peer", None)
                if closer is not None:
                    closer()
            finally:
                self.cleanup_actor.close()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def close_post_exec_channel(self) -> None:
        """Close the retained authenticated child channel after its last use."""

        if process_binding.backend() == "darwin":
            # Production has this RLock; old explicit-provider observation
            # fixtures may construct only the channel fields.
            with getattr(self, "_original_child_lock", threading.RLock()):
                previous = getattr(self, "_post_exec_close_error", None)
                if previous is not None:
                    raise previous
                connection = self._post_exec_connection
                self._post_exec_connection = None
                if connection is not None:
                    try:
                        connection.close()
                    except BaseException as error:
                        self._post_exec_close_error = error
                        first = getattr(self, "_custody_close_error", None)
                        if first is None:
                            self._custody_close_error = error
                        elif first is not error and not any(
                                existing is error for existing in getattr(first, "native_release_errors", ())):
                            first.native_release_errors = (*getattr(first, "native_release_errors", ()), error)
                        raise
            return
        connection = self._post_exec_connection
        self._post_exec_connection = None
        if connection is not None:
            connection.close()

    def bind_ready_token(
        self,
        *,
        expected_pid: int,
        expected_identity: Mapping[str, object],
        token_provider: Callable[[int], Mapping[str, object]] = current_process_audit_token,
    ) -> None:
        """Replace the provisional post-exec token with the final ready owner."""

        darwin = process_binding.backend() == "darwin"
        if not darwin:
            if self.state != "sealed" or self.registration is None:
                self.close_post_exec_channel()
                raise CustodyError("custody admission is not provisionally sealed")
            pinned = self.registration.get("identity")
            expected = {key: expected_identity.get(key) for key in ("pid", "birth_id", "uid")}
            if (
                not isinstance(pinned, Mapping)
                or expected_pid != expected.get("pid")
                or {key: pinned.get(key) for key in expected} != expected
            ):
                self.close_post_exec_channel()
                raise CustodyError("final-ready Runtime identity differs from provisional custody")
        try:
            if darwin:
                previous = getattr(self, "_custody_close_error", None)
                if previous is not None:
                    raise previous
                if getattr(self, "_custody_closed", False):
                    raise CustodyError("Darwin custody is closed")
                if self.state != "sealed" or self.registration is None:
                    raise CustodyError("custody admission is not provisionally sealed")
                pinned = self.registration.get("identity")
                expected = {key: expected_identity.get(key) for key in ("pid", "birth_id", "uid")}
                if (
                    not isinstance(pinned, Mapping)
                    or expected_pid != expected.get("pid")
                    or {key: pinned.get(key) for key in expected} != expected
                ):
                    raise CustodyError("final-ready Runtime identity differs from provisional custody")
            before = self.identity_provider(expected_pid)
            if before is None or {key: before.get(key) for key in expected} != expected:
                raise CustodyError("final-ready Runtime incarnation is unavailable")
            try:
                if (process_binding.backend() in ("linux", "windows", "darwin")
                        and token_provider is current_process_audit_token):
                    if getattr(self, "_native_peer", None) is None:
                        raise CustodyError("final-ready process has no retained native authority")
                    token = (self._refresh_darwin_target(expected)
                             if process_binding.backend() == "darwin"
                             else dict(_retained_peer_token(self._native_peer, expected)))
                else:
                    # Preserve the explicit provider seam used by native
                    # backend callers/tests. A token alone still cannot signal:
                    # _signal_registered requires retained native authority.
                    token = dict(token_provider(expected_pid))
            except _TaskNameUnavailable:
                if self._post_exec_connection is None:
                    raise
                token = dict(_peer_token(self._post_exec_connection))
            after = self.identity_provider(expected_pid)
            if after is None or {key: after.get(key) for key in expected} != expected:
                raise CustodyError("final-ready Runtime incarnation changed while binding")
            words = token.get("words")
            if (
                token.get("pid") != expected_pid
                or token.get("uid") != expected.get("uid")
                or not isinstance(token.get("pidversion"), int)
                or not isinstance(token.get("sha256"), str)
                or not isinstance(words, list)
                or audit_token_details(words) != {
                    key: token[key] for key in ("pid", "pidversion", "uid", "sha256")
                }
            ):
                raise CustodyError("final-ready Runtime audit token is invalid")
            self.registration.update({
                "post_exec_audit_token_sha256": self.registration.get("audit_token_sha256"),
                "post_exec_pidversion": self.registration.get("audit_token_pidversion"),
                "identity": dict(after),
                "audit_token_words": list(words),
                "audit_token_sha256": token["sha256"],
                "audit_token_pidversion": token["pidversion"],
            })
            self.role_authority.bind_target(actor=self.cleanup_actor, generation=self.custody_generation,
                                            identity=after, token=token)
            self.sequence = 3
            self.state = "ready-bound"
            self._persist("readiness_token_bound")
        except BaseException as primary:
            if not darwin:
                self.close_post_exec_channel()
                raise
            if getattr(self, "error", None) is None:
                self.error = primary
            try:
                self.close_post_exec_channel()
            except BaseException as cleanup:
                if cleanup is not primary:
                    primary.native_release_errors = (*getattr(primary, "native_release_errors", ()), cleanup)
                    primary.add_note("Darwin final-ready channel close failed: " + str(cleanup))
            raise
        else:
            try:
                self.close_post_exec_channel()
            except BaseException as cleanup:
                if darwin and getattr(self, "error", None) is None:
                    self.error = cleanup
                raise

    def _persist(self, event_name: str) -> None:
        snapshot = {
            "version": PROTOCOL_VERSION,
            "run_id": self.run_id,
            "role": self.role,
            "state": self.state,
            "sequence": self.sequence,
            "registration": self.registration,
            "ack": self.ack,
        }
        event: dict[str, object] = {
            "version": PROTOCOL_VERSION,
            "event": event_name,
            "sequence": self.sequence,
            "predecessor_digest": self.chain_head,
            "snapshot_digest": _digest_bytes(_canonical(snapshot)),
            "snapshot": snapshot,
        }
        event["event_digest"] = _digest_bytes(_canonical(event))
        descriptor = os.open(
            self.journal_path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            platform.owner_only(descriptor)
            _write_all(descriptor, _canonical(event) + b"\n")
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        self.chain_head = str(event["event_digest"])
        _atomic_owner_json(self.ledger_path, {**snapshot, "chain_digest": self.chain_head})

    def _accept_registration(self, *, deadline: float) -> tuple[socket.socket, dict[str, object]]:
        """Accept until one connection presents a valid registration frame from its own kernel peer.

        A stray or failing connection is closed and the broker keeps accepting until the deadline,
        so an unrelated same-user connection cannot starve the real child. Only the connection that
        passes the frame and peer checks is returned; binding still happens in _serve as before.
        """
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CustodyError("custody registration timed out")
            self.listener.settimeout(remaining)
            try:
                connection, _ = self.listener.accept()
            except (socket.timeout, TimeoutError) as exc:
                raise CustodyError("custody registration timed out") from exc
            native_started = False
            try:
                native_peer = None
                frame = _read_frame(connection, deadline=min(deadline, time.monotonic() + 2.0))
                required = {"version", "command", "run_id", "role", "pid", "ppid", "argv_digest"}
                if (
                    set(frame) != required
                    or frame["version"] != PROTOCOL_VERSION
                    or frame["command"] != "register_pre_exec"
                    or frame["run_id"] != self.run_id
                    or frame["role"] != self.role
                    or frame["ppid"] != self.launch_parent.verify()["pid"]
                    or isinstance(frame["pid"], bool)
                    or not isinstance(frame["pid"], int)
                    or frame["pid"] <= 0
                ):
                    raise CustodyError("custody registration frame is invalid")
                if process_binding.LINUX:
                    native_peer = process_binding.retain_peer(connection)
                    pre = _retained_peer_token(native_peer)
                elif process_binding.backend() == "darwin":
                    pre = _peer_token(connection)
                    if pre["pid"] != frame["pid"] or pre["uid"] != platform.current_user():
                        raise CustodyError("custody registration kernel identity differs")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not self._original_child_ready.wait(remaining):
                        native_started = True
                        raise CustodyError("Darwin custody requires the original child and shared reap guard")
                    if self._original_child.pid != frame["pid"]:
                        raise CustodyError("Darwin registration differs from the original child")
                    # Once the actual child reaches native capture, a refusal
                    # or cleanup failure is fatal, not an ordinary stray peer.
                    native_started = True
                    native_peer = self._retain_darwin_registration(connection, frame, deadline=deadline)
                    pre = _retained_peer_token(native_peer)
                else:
                    pre = _peer_token(connection)
                if pre["pid"] != frame["pid"] or pre["uid"] != platform.current_user():
                    raise CustodyError("custody registration kernel identity differs")
                if native_peer is not None and not native_started:
                    self._native_peer = native_peer
                    self._close_native_peer = weakref.finalize(self, native_peer.close)
                return connection, frame
            except (CustodyError, OSError, ValueError, UnicodeDecodeError,
                    process_binding.ProcessBindingError, linux_process_binding.LinuxBindingError) as primary:
                if process_binding.backend() == "darwin":
                    close_failed = False
                    try:
                        connection.close()
                    except BaseException as cleanup:
                        close_failed = True
                        with self._original_child_lock:
                            first = getattr(self, "_custody_close_error", None)
                            if first is None:
                                self._custody_close_error = cleanup
                            elif first is not cleanup and not any(
                                    existing is cleanup for existing in getattr(first, "native_release_errors", ())):
                                first.native_release_errors = (*getattr(first, "native_release_errors", ()), cleanup)
                        primary.connection_close_error = cleanup
                        primary.add_note("Darwin registration channel close failed: " + str(cleanup))
                    if native_started or close_failed:
                        raise
                    continue
                # Expected peer refusals (including a peer that exited before its identity was read)
                # reject only this connection; the broker keeps accepting until the deadline.
                connection.close()
                if native_peer is not None:
                    native_peer.close()
                continue
            except BaseException as primary:
                if process_binding.backend() == "darwin":
                    try:
                        connection.close()
                    except BaseException as cleanup:
                        with self._original_child_lock:
                            first = getattr(self, "_custody_close_error", None)
                            if first is None:
                                self._custody_close_error = cleanup
                            elif first is not cleanup and not any(
                                    existing is cleanup for existing in getattr(first, "native_release_errors", ())):
                                first.native_release_errors = (*getattr(first, "native_release_errors", ()), cleanup)
                        primary.connection_close_error = cleanup
                        primary.add_note("Darwin registration channel close failed: " + str(cleanup))
                    raise
                connection.close()
                if native_peer is not None:
                    native_peer.close()
                raise

    def _serve(self) -> None:
        connection: socket.socket | None = None
        try:
            deadline = time.monotonic() + self.timeout
            if sys.platform == "win32":
                connection, _ = self.listener.accept_child(self.launch_parent.verify(), deadline=deadline)
                # accept_child pinned a process handle during authentication.
                # Duplicate that authority before reading the application
                # frame; the broker owns it beyond the channel's lifetime.
                native_peer = process_binding.retain_peer(connection)
                try:
                    self._close_native_peer = weakref.finalize(self, native_peer.close)
                except BaseException:
                    native_peer.close()
                    raise
                self._native_peer = native_peer
                frame = _read_frame(connection, deadline=deadline)
            else:
                connection, frame = self._accept_registration(deadline=deadline)
            required = {"version", "command", "run_id", "role", "pid", "ppid", "argv_digest"}
            if (
                set(frame) != required
                or frame["version"] != PROTOCOL_VERSION
                or frame["command"] != "register_pre_exec"
                or frame["run_id"] != self.run_id
                or frame["role"] != self.role
                or frame["ppid"] != self.launch_parent.verify()["pid"]
                or isinstance(frame["pid"], bool)
                or not isinstance(frame["pid"], int)
                or frame["pid"] <= 0
            ):
                raise CustodyError("custody registration frame is invalid")
            pre = _retained_peer_token(self._native_peer) if self._native_peer is not None else _peer_token(connection)
            if pre["pid"] != frame["pid"] or pre["uid"] != platform.current_user():
                raise CustodyError("custody registration kernel identity differs")
            before = self.identity_provider(int(frame["pid"]))
            if before is None:
                raise CustodyError("pre-exec process identity is unavailable")
            if before.get("parent_pid") != self.launch_parent.verify()["pid"]:
                raise CustodyError("registered process does not have the authenticated launch parent")
            if self._native_peer is not None:
                _retained_peer_token(self._native_peer, before)
            if time.monotonic() >= deadline:
                raise CustodyError("custody registration timed out")
            self.sequence = 1
            self.registration = {
                "pid": frame["pid"], "identity": dict(before),
                "argv_digest": frame["argv_digest"],
                "pre_exec_audit_token_sha256": pre["sha256"],
                "pre_exec_pidversion": pre["pidversion"],
                "audit_token_words": pre["words"],
            }
            if time.monotonic() >= deadline:
                raise CustodyError("custody registration timed out")
            # Pending cleanup ownership is durable before registration can ACK
            # and let exec proceed. It conveys no destructive signal authority.
            self.role_authority.bind_pending(actor=self.cleanup_actor, admission_id=self.run_id,
                                             identity=before, token=pre)
            self._persist("registration_pre_exec")
            self.ack = {
                "version": PROTOCOL_VERSION, "status": "registered",
                "run_id": self.run_id, "role": self.role, "pid": frame["pid"],
                "registration_digest": _digest_bytes(_canonical(frame)),
                "ledger_state_digest": self.chain_head,
            }
            self._persist("registration_ack_checkpoint")
            if self.authority_journal is not None:
                identity = dict(self.registration["identity"])  # type: ignore[arg-type]
                _append_owner_jsonl(self.authority_journal, {
                    "version": PENDING_AUTHORITY_VERSION,
                    "admission_id": self.run_id,
                    "role": self.role,
                    "pid": int(frame["pid"]),
                    "identity": identity,
                    "binding": {
                        "admission_id": self.run_id,
                        "role": self.role,
                        "pid": int(frame["pid"]),
                        "birth_id": identity.get("birth_id"),
                        "uid": identity.get("uid"),
                        "state": "pre-exec-ack-pending",
                        "registration_before_exec": True,
                        "authenticated_signal_authority": False,
                    },
                })
            _send_frame(connection, self.ack)
            deadline = time.monotonic() + self.timeout
            post: dict[str, object] | None = None
            while time.monotonic() < deadline:
                candidate = (_peer_token(connection) if process_binding.backend() == "darwin"
                             else _retained_peer_token(self._native_peer, before)
                             if self._native_peer is not None else _peer_token(connection))
                if candidate["pidversion"] != pre["pidversion"] or sys.platform == "win32" or not process_binding.ROTATES_ON_EXEC:
                    post = candidate
                    break
                time.sleep(0.005)
            if post is None or post["pid"] != frame["pid"] or post["uid"] != platform.current_user():
                raise CustodyError("post-exec audit token did not bind the registered process")
            after = self.identity_provider(int(frame["pid"]))
            if after is None or any(after.get(k) != before.get(k) for k in ("pid", "birth_id", "uid")):
                raise CustodyError("pre/post-exec process incarnation differs")
            if process_binding.backend() == "darwin":
                post = self._refresh_darwin_target(after, peer_token=post)
            self.registration.update({
                "identity": dict(after), "audit_token_words": post["words"],
                "audit_token_sha256": post["sha256"],
                "audit_token_pidversion": post["pidversion"],
            })
            self.role_authority.bind_target(actor=self.cleanup_actor, generation=self.custody_generation,
                                            identity=after, token=post)
            self._post_exec_authority_validated = True
            if self.authority_journal is not None:
                identity = dict(self.registration["identity"])  # type: ignore[arg-type]
                _append_owner_jsonl(self.authority_journal, {
                    "version": "astrid.plan-a.retained-audit-authority/v1",
                    "role": self.role,
                    "pid": int(frame["pid"]),
                    "identity": identity,
                    "audit_token_words": list(self.registration["audit_token_words"]),  # type: ignore[arg-type]
                    "binding": {
                        "admission_id": self.run_id,
                        "role": self.role,
                        "pid": int(frame["pid"]),
                        "birth_id": identity.get("birth_id"),
                        "uid": identity.get("uid"),
                        "state": "post-exec-authority-validated",
                        "registration_before_exec": True,
                        "pre_post_exec_incarnation_bound": True,
                        "signal_primitive": process_binding.PRIMITIVE,
                    },
                })
                _append_owner_jsonl(self.authority_journal, {
                    "version": RESOLVED_AUTHORITY_VERSION,
                    "admission_id": self.run_id,
                    "resolution": "validated-authority-exported",
                    "role": self.role,
                    "pid": int(frame["pid"]),
                    "identity": identity,
                })
            self.sequence = 2
            self._persist("registration_post_exec")
            if process_binding.backend() == "darwin":
                self._resume_registered_once()
            self.state = "sealed"
            self._persist("admission_sealed")
            if self._retain_post_exec_connection:
                self._post_exec_connection = connection
        except BaseException as exc:
            self.error = exc
        finally:
            if process_binding.backend() == "darwin":
                def finish(callback):
                    try:
                        callback()
                    except BaseException as cleanup:
                        with self._original_child_lock:
                            first = getattr(self, "_custody_close_error", None)
                            if first is None:
                                self._custody_close_error = cleanup
                            elif first is not cleanup and not any(
                                    existing is cleanup for existing in getattr(first, "native_release_errors", ())):
                                first.native_release_errors = (*getattr(first, "native_release_errors", ()), cleanup)
                            if self.error is None:
                                self.error = cleanup
                            elif self.error is not cleanup and not any(
                                    existing is cleanup for existing in getattr(self.error, "native_release_errors", ())):
                                errors = getattr(self.error, "native_release_errors", ())
                                self.error.native_release_errors = (*errors, cleanup)
                                self.error.add_note("Darwin admission cleanup failed: " + str(cleanup))

                if not self._post_exec_authority_validated and self._close_native_peer is not None:
                    finish(self._close_native_peer)
                if connection is not None and connection is not self._post_exec_connection:
                    finish(connection.close)
                with self._original_child_lock:
                    if not getattr(self, "_darwin_listener_close_attempted", False):
                        self._darwin_listener_close_attempted = True
                        finish(self.listener.close)
                    finish(lambda: self.socket_path.unlink(missing_ok=True))
                    def remove_root():
                        try:
                            self.socket_root.rmdir()
                        except FileNotFoundError:
                            pass
                    finish(remove_root)
                    finish(self._release_authority_scope)
                    self._ready.set()
            else:
                if not self._post_exec_authority_validated and self._close_native_peer is not None:
                    try:
                        self._close_native_peer()
                    except BaseException as exc:
                        # A native release failure must not strand the channel,
                        # listener or admission lock, or hide the original refusal.
                        if self.error is None:
                            self.error = exc
                self._ready.set()
                if connection is not None and connection is not self._post_exec_connection:
                    connection.close()
                self.listener.close()
                self.socket_path.unlink(missing_ok=True)
                try:
                    self.socket_root.rmdir()
                except OSError:
                    pass
                self._release_authority_scope()


def custody_wrapper_argv(executable: str) -> list[str]:
    return [executable, "-X", "utf8", "-I", "-m", "astrid_runtime.custody_broker", "--custody-exec"]


def child_exec_from_environment() -> int:
    encoded = os.environ.get("ASTRID_RUNTIME_CUSTODY_TARGET_B64", "")
    try:
        argv = json.loads(base64.b64decode(encoded, validate=True).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CustodyError("custody target argv is invalid") from exc
    if not isinstance(argv, list) or not argv or any(not isinstance(v, str) or "\0" in v for v in argv):
        raise CustodyError("custody target argv is invalid")
    # Session creation changes Darwin's audit-token pidversion.  Complete it
    # before the broker samples the pre-exec token.  The target may perform
    # further launcher execs, so this provisional token is rebound only after
    # Runtime readiness by the parent that retains the direct-child handle.
    if os.environ.get("ASTRID_RUNTIME_CUSTODY_START_SESSION") == "1":
        platform.start_session()
    try:
        timeout = float(os.environ.get("ASTRID_RUNTIME_CUSTODY_TIMEOUT_SECONDS", "5"))
    except ValueError as exc:
        raise CustodyError("custody registration timeout is invalid") from exc
    if not math.isfinite(timeout) or timeout <= 0 or timeout > 60:
        raise CustodyError("custody registration timeout is invalid")
    if sys.platform == "win32":
        endpoint = json.loads(_read_owner_file(Path(os.environ["ASTRID_RUNTIME_CUSTODY_SOCKET"]))[0])["endpoint"]
        connection = platform.handoff_connect(endpoint, timeout=timeout)
    else:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    # The broker durably checkpoints the pre-exec registration before its ACK.
    # Use the broker's own bounded timeout so a slow fsync cannot make the child
    # abandon a registration the broker is still entitled to complete.
    connection.settimeout(timeout)
    if sys.platform != "win32":
        connection.connect(os.environ.get("ASTRID_RUNTIME_CUSTODY_SOCKET", ""))
        os.set_inheritable(connection.fileno(), True)
    frame = {
        "version": PROTOCOL_VERSION, "command": "register_pre_exec",
        "run_id": os.environ.get("ASTRID_RUNTIME_CUSTODY_RUN_ID", ""),
        "role": os.environ.get("ASTRID_RUNTIME_CUSTODY_ROLE", ""),
        "pid": os.getpid(), "ppid": os.getppid(),
        "argv_digest": _digest_bytes(_canonical(argv)),
    }
    _send_frame(connection, frame)
    ack = _read_frame(connection)
    if (
        ack.get("status") != "registered" or ack.get("run_id") != frame["run_id"]
        or ack.get("role") != frame["role"] or ack.get("pid") != os.getpid()
        or ack.get("registration_digest") != _digest_bytes(_canonical(frame))
    ):
        raise CustodyError("custody registration acknowledgement is invalid")
    for name in tuple(os.environ):
        if name.startswith("ASTRID_RUNTIME_CUSTODY_"):
            os.environ.pop(name, None)
    if sys.platform == "win32":
        # Windows has no same-PID exec. Enter the selected installed module in
        # this already authenticated child, preserving its creation-time pin.
        # Keep the registration connection alive while the broker seals its
        # exact same-PID creation-time observation, as Darwin does across exec.
        _windows_registration_channels.append(connection)
        from runtime_protocol.windows_handoff import enter_module
        return enter_module(argv)
    descriptor = connection.detach()
    os.set_inheritable(descriptor, True)
    if sys.platform == "darwin":
        from runtime_protocol.darwin_process_binding import setexec_suspended
        setexec_suspended(argv, dict(os.environ))
        raise AssertionError("suspended SETEXEC returned")
    os.execve(argv[0], argv, dict(os.environ))
    raise AssertionError("execve returned")


def publish_active_capability(sidecar_path: Path, broker: RoleBoundCustodyBroker) -> dict[str, object]:
    broker.wait_until_sealed()
    raw, _ = _read_owner_file(broker.ledger_path)
    ledger = json.loads(raw)
    registration = ledger.get("registration") if isinstance(ledger, dict) else None
    identity = registration.get("identity") if isinstance(registration, dict) else None
    if ledger.get("state") != "ready-bound" or not isinstance(identity, dict):
        raise CustodyError("custody admission is not bound to the ready owner")
    reference = {
        "version": CAPABILITY_VERSION, "role": broker.role,
        "ledger_path": str(broker.ledger_path.resolve()),
        "ledger_sha256": _digest_bytes(raw),
        "journal_path": str(broker.journal_path.resolve()),
        "journal_sha256": _digest_bytes(_read_owner_file(broker.journal_path)[0]),
        "pid": identity.get("pid"), "birth_id": identity.get("birth_id"),
        "uid": identity.get("uid"),
        "audit_token_sha256": registration.get("audit_token_sha256"),
        "audit_token_pidversion": registration.get("audit_token_pidversion"),
        "role_custody": broker.role_authority.reference(),
    }
    _atomic_owner_json(sidecar_path, reference)
    return reference


def default_process_identity(pid: int, *, timeout: float = 1.0) -> dict[str, object] | None:
    """Shared native identity; unknown observations never prove process exit."""
    try:
        return platform.process_identity(pid, timeout=timeout)
    except OSError as exc:
        raise CustodyError(str(exc)) from exc


def load_sealed_capability(
    sidecar_path: Path,
    *,
    expected_identity: Mapping[str, object],
    identity_provider: Callable[[int], Mapping[str, object] | None] = default_process_identity,
    token_details_provider: Callable[[Sequence[int]], Mapping[str, object]] = audit_token_details,
) -> dict[str, object]:
    if not sidecar_path.is_absolute():
        raise CustodyError("Runtime custody capability path must be absolute")
    sidecar_raw, _ = _read_owner_file(sidecar_path)
    support_root = sidecar_path.parent.resolve(strict=True)
    process_control.configure_from(support_root)
    reference = json.loads(sidecar_raw)
    required_reference = {
        "version", "role", "ledger_path", "ledger_sha256", "journal_path", "journal_sha256",
        "pid", "birth_id", "uid",
        "audit_token_sha256", "audit_token_pidversion",
        "role_custody",
    }
    if (
        not isinstance(reference, dict) or set(reference) != required_reference
        or reference["version"] != CAPABILITY_VERSION
        or reference["role"] != "runtime_owner"
    ):
        raise CustodyError("Runtime custody capability reference is invalid")
    ledger_path = Path(str(reference["ledger_path"]))
    if not ledger_path.is_absolute() or ledger_path.is_symlink():
        raise CustodyError("Runtime custody ledger path is invalid")
    try:
        ledger_path.resolve(strict=True).relative_to((support_root / "runtime-custody").resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise CustodyError("Runtime custody ledger escaped its support root") from exc
    ledger_raw, _ = _read_owner_file(ledger_path)
    if _digest_bytes(ledger_raw) != reference["ledger_sha256"]:
        raise CustodyError("Runtime custody ledger content changed")
    journal_path = Path(str(reference["journal_path"]))
    if not journal_path.is_absolute() or journal_path.is_symlink():
        raise CustodyError("Runtime custody journal path is invalid")
    if journal_path.parent.resolve(strict=True) != ledger_path.parent.resolve(strict=True):
        raise CustodyError("Runtime custody journal does not match its ledger")
    journal_raw, _ = _read_owner_file(journal_path)
    if _digest_bytes(journal_raw) != reference["journal_sha256"]:
        raise CustodyError("Runtime custody journal content changed")
    ledger = json.loads(ledger_raw)
    required_ledger = {
        "version", "run_id", "role", "state", "sequence", "registration", "ack", "chain_digest",
    }
    registration = ledger.get("registration") if isinstance(ledger, dict) else None
    identity = registration.get("identity") if isinstance(registration, dict) else None
    if (
        not isinstance(ledger, dict) or set(ledger) != required_ledger
        or ledger["version"] != PROTOCOL_VERSION or ledger["role"] != reference["role"]
        or ledger["state"] != "ready-bound" or ledger["sequence"] != 3
        or not isinstance(registration, dict) or not isinstance(identity, dict)
        or not isinstance(ledger.get("chain_digest"), str)
        or not isinstance(ledger.get("run_id"), str) or not ledger["run_id"] or len(ledger["run_id"]) > 256
    ):
        raise CustodyError("Runtime custody ledger is not an exact sealed admission")
    predecessor: str | None = None
    events: list[dict[str, object]] = []
    for encoded in journal_raw.splitlines():
        event = json.loads(encoded)
        claimed = event.get("event_digest") if isinstance(event, dict) else None
        unsigned = {key: value for key, value in event.items() if key != "event_digest"} if isinstance(event, dict) else {}
        if (
            not isinstance(event, dict)
            or set(event) != {
                "version", "event", "sequence", "predecessor_digest",
                "snapshot_digest", "snapshot", "event_digest",
            }
            or event["version"] != PROTOCOL_VERSION
            or event["predecessor_digest"] != predecessor
            or event["snapshot_digest"] != _digest_bytes(_canonical(event["snapshot"]))
            or claimed != _digest_bytes(_canonical(unsigned))
        ):
            raise CustodyError("Runtime custody journal chain is invalid")
        predecessor = str(claimed)
        events.append(event)
    terminal_snapshot = {key: ledger[key] for key in required_ledger if key != "chain_digest"}
    if (
        not events or events[-1]["event"] != "readiness_token_bound"
        or predecessor != ledger["chain_digest"]
        or events[-1]["snapshot"] != terminal_snapshot
    ):
        raise CustodyError("Runtime custody journal does not bind the sealed ledger")
    expected = {k: expected_identity.get(k) for k in ("pid", "birth_id", "uid")}
    pinned = {k: identity.get(k) for k in ("pid", "birth_id", "uid")}
    referenced = {k: reference.get(k) for k in ("pid", "birth_id", "uid")}
    if pinned != expected or referenced != expected:
        raise CustodyError("Runtime custody identity does not match the selected owner")
    pid = int(expected["pid"] or 0)
    observed = identity_provider(pid)
    if observed is None or {k: observed.get(k) for k in expected} != expected:
        raise CustodyError("Runtime custody process incarnation is absent or replaced")
    words = registration.get("audit_token_words")
    if not isinstance(words, list):
        raise CustodyError("Runtime custody audit token is missing")
    token = dict(token_details_provider(words))
    if (
        token.get("pid") != pid or token.get("uid") != expected["uid"]
        or token.get("sha256") != registration.get("audit_token_sha256")
        or token.get("pidversion") != registration.get("audit_token_pidversion")
        or reference["audit_token_sha256"] != registration.get("audit_token_sha256")
        or reference["audit_token_pidversion"] != registration.get("audit_token_pidversion")
    ):
        raise CustodyError("Runtime custody audit token binding changed")
    return {
        "reference": reference, "registration": registration,
        "owner_epoch": ledger["run_id"],
        "sidecar_sha256": _digest_bytes(sidecar_raw), "ledger_sha256": _digest_bytes(ledger_raw),
        "journal_sha256": _digest_bytes(journal_raw),
    }


def signal_sealed_capability(
    sidecar_path: Path,
    *,
    expected_identity: Mapping[str, object],
    signum: int,
    identity_provider: Callable[[int], Mapping[str, object] | None] = default_process_identity,
    token_details_provider: Callable[[Sequence[int]], Mapping[str, object]] = audit_token_details,
    signal_provider: Callable[[Sequence[int], int], None] | None = None,
    actor: AuthenticatedCleanupActor | None = None,
    generation: int | None = None,
) -> dict[str, object]:
    if int(signum) not in _admitted_signals():
        raise CustodyError("custody signal is outside the admitted set")
    loaded = load_sealed_capability(
        sidecar_path, expected_identity=expected_identity,
        identity_provider=identity_provider, token_details_provider=token_details_provider,
    )
    # Possession of the sealed token is escrow, not permission to signal. A
    # controller must still be the current authenticated designated actor.
    role_reference = loaded["reference"].get("role_custody")
    if not isinstance(role_reference, dict) or set(role_reference) != {"version", "scope_root", "role", "generation", "target"} or role_reference["version"] != ROLE_REFERENCE_VERSION or role_reference["role"] != "runtime_owner":
        raise CustodyError("Runtime owner lacks fenced role custody")
    authority = RoleCustodyAuthority(Path(str(role_reference["scope_root"])), "runtime_owner")
    if (actor is None) != (generation is None):
        raise CustodyError("Runtime claimed actor and generation must be supplied together")
    selected_actor = actor or AuthenticatedCleanupActor.current()
    selected_generation = role_reference["generation"] if generation is None else generation

    def checked_signal(deliver):
        authority.signal(actor=selected_actor, generation=selected_generation,
                         expected_target=role_reference["target"], signum=signum,
                         identity_provider=identity_provider, signal_provider=deliver)

    if signal_provider is None and process_binding.backend() == "darwin":
        # The CLI/default route has no inherited native handle. The selected
        # owner-only discovery and lock are only a rendezvous locator; the
        # retained daemon-origin peer and exact role token grant delivery.
        from runtime_protocol.native_owner_peer import retain_owner_peer

        def selected_instance():
            try:
                discovery = json.loads(_read_owner_file(sidecar_path.parent / "discovery.json")[0])
                marker = json.loads(_read_owner_file(sidecar_path.parent / "instance.lock")[0])
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                raise CustodyError("Runtime Darwin owner rendezvous metadata is unavailable") from exc
            if not isinstance(discovery, dict) or not isinstance(marker, dict):
                raise CustodyError("Runtime Darwin owner rendezvous metadata is invalid")
            instance = discovery.get("runtime_instance_id")
            if (not isinstance(instance, str) or not instance
                    or marker.get("runtime_instance_id") != instance
                    or any(record.get("pid") != expected_identity.get("pid")
                           or record.get("process_birth_id") != expected_identity.get("birth_id")
                           for record in (discovery, marker))
                    or not isinstance(discovery.get("realm_root"), str)
                    or not discovery["realm_root"]
                    or discovery["realm_root"] != marker.get("realm_root")
                    or not isinstance(discovery.get("active_realm"), str)
                    or not discovery["active_realm"]
                    or discovery["active_realm"] != marker.get("realm_id")):
                raise CustodyError("Runtime Darwin owner rendezvous differs from selected owner")
            return instance

        instance = selected_instance()
        with retain_owner_peer(instance, expected=expected_identity) as native:
            def deliver(words, requested_signal):
                if selected_instance() != instance:
                    raise CustodyError("Runtime Darwin owner rendezvous changed during signal")
                token = _retained_peer_token(native, expected_identity)
                if token["words"] != list(words):
                    raise CustodyError("Runtime sealed token differs from retained Darwin owner peer")
                signal_audit_token(words, requested_signal, authority=native)
            checked_signal(deliver)
    else:
        checked_signal(signal_audit_token if signal_provider is None else signal_provider)
    sidecar_raw, _ = _read_owner_file(sidecar_path)
    ledger_raw, _ = _read_owner_file(Path(str(loaded["reference"]["ledger_path"])))  # type: ignore[index]
    journal_raw, _ = _read_owner_file(Path(str(loaded["reference"]["journal_path"])))  # type: ignore[index]
    if (
        _digest_bytes(sidecar_raw) != loaded["sidecar_sha256"]
        or _digest_bytes(ledger_raw) != loaded["ledger_sha256"]
        or _digest_bytes(journal_raw) != loaded["journal_sha256"]
    ):
        raise CustodyError("Runtime custody capability changed during signal")
    return {
        "ok": True, "kind": process_binding.PRIMITIVE, "signal": int(signum),
        "role": loaded["reference"]["role"], "pid": expected_identity["pid"],
        "birth_id": expected_identity["birth_id"],
        "audit_token_sha256": loaded["registration"]["audit_token_sha256"],
        "sidecar_sha256": loaded["sidecar_sha256"], "ledger_sha256": loaded["ledger_sha256"],
    }



NATIVE_CAPABILITY_VERSION = "runtime.native-custody/v1"


def _native_controller_incarnation(identity: object) -> dict[str, object]:
    if not isinstance(identity, Mapping):
        raise CustodyError("native Runtime cleanup actor is unavailable or malformed")
    pid, uid, birth = identity.get("pid"), identity.get("uid"), identity.get("birth_id")
    if (isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0
            or isinstance(uid, bool) or not isinstance(uid, int) or uid < 0
            or not isinstance(birth, str) or not birth):
        raise CustodyError("native Runtime cleanup actor is unavailable or malformed")
    # Parent, process group, and session can change without replacing a process.
    return {"pid": pid, "uid": uid, "birth_id": birth}


class NativeProcessCustody:
    """Private durable custody for a native owner, backed by pinned signal handles.

    macOS background launches retain the existing audit-token broker. Native
    Linux operations require separately retained native authority, checked
    against the birth marker in this owner-only record. The guard serializes
    release, adoption, and delivery across concurrent operator invocations.
    """
    def __init__(self, support_root: Path, identity: Mapping[str, object], *, authority=None):
        self.path = support_root / ACTIVE_CAPABILITY_NAME
        self.lock = support_root / "native-custody.lock"
        self.identity = {key: identity[key] for key in ("pid", "uid", "birth_id")}
        # Borrowed from an authenticated channel or retained launch. The caller
        # owns its lifetime; a persisted controller record cannot recreate it.
        self._authority = authority

    def publish(self):
        controller = default_process_identity(os.getpid())
        _native_controller_incarnation(controller)
        record = {"version": NATIVE_CAPABILITY_VERSION, "role": "runtime_owner",
                  "target": self.identity, "controller": controller,
                  "state": "owned"}
        if process_binding.LINUX:
            if not process_binding.supported():
                raise CustodyError("Linux pidfd custody is unavailable")
            try:
                observed = default_process_identity(int(self.identity["pid"]))
                if observed is None or any(observed.get(k) != v for k, v in self.identity.items()):
                    raise CustodyError("native Runtime incarnation changed")
                linux_process_binding.token(int(self.identity["pid"]))
                observed = default_process_identity(int(self.identity["pid"]))
                if observed is None or any(observed.get(k) != v for k, v in self.identity.items()):
                    raise CustodyError("native Runtime incarnation changed")
            except (linux_process_binding.LinuxBindingError, OSError) as exc:
                raise CustodyError(str(exc)) from exc
        elif sys.platform == "darwin":
            record["audit_token_words"] = current_process_audit_token(int(self.identity["pid"]))["words"]
        _validate_private_directory(self.path.parent, label="native custody parent")
        with platform.file_lock(self.lock):
            _atomic_owner_json(self.path, record)

    def _read(self):
        record = json.loads(_read_owner_file(self.path)[0])
        if (not isinstance(record, dict) or record.get("version") != NATIVE_CAPABILITY_VERSION
                or record.get("role") != "runtime_owner" or record.get("target") != self.identity
                or record.get("state") not in ("owned", "released")):
            raise CustodyError("native Runtime custody differs from the selected owner")
        return record

    def release(self):
        _validate_private_directory(self.path.parent, label="native custody parent")
        with platform.file_lock(self.lock):
            record = self._read()
            actor = _native_controller_incarnation(default_process_identity(os.getpid()))
            if _native_controller_incarnation(record.get("controller")) != actor:
                raise CustodyError("native Runtime custody belongs to another controller")
            record["state"] = "released"
            _atomic_owner_json(self.path, record)
        return {"state": "released"}

    def signal(self, signum, *, validate=None, authority=None):
        if isinstance(signum, bool) or signum not in (platform.TERM, platform.KILL):
            raise CustodyError("native Runtime signal is outside the admitted set")
        _validate_private_directory(self.path.parent, label="native custody parent")
        # This may run in a separate controller process; it follows the
        # setting in the same Runtime support folder.
        process_control.configure_from(self.path.parent)
        with platform.file_lock(self.lock):
            record = self._read()
            actor = default_process_identity(os.getpid())
            actor_incarnation = _native_controller_incarnation(actor)
            controller = _native_controller_incarnation(record.get("controller"))
            if record["state"] == "owned" and controller != actor_incarnation:
                observed = default_process_identity(controller["pid"])
                if observed is not None and _native_controller_incarnation(observed) == controller:
                    raise CustodyError("native Runtime cleanup is owned by another live controller")
            if validate is not None:
                validate()
            native = authority if authority is not None else self._authority
            if process_binding.LINUX:
                if not isinstance(native, linux_process_binding.PeerHandle):
                    raise CustodyError("native Linux cleanup requires retained authority from the original peer or owned child")
                try:
                    native.verify(self.identity)
                except linux_process_binding.LinuxBindingError as exc:
                    if native.identity != self.identity:
                        raise CustodyError(f"native Runtime incarnation changed: {exc}") from exc
                    raise CustodyError(str(exc)) from exc
            elif sys.platform == "darwin":
                from runtime_protocol.darwin_process_binding import PeerHandle
                if not isinstance(native, PeerHandle):
                    raise CustodyError("native Darwin cleanup requires retained original peer or owned child authority")
                token = _retained_peer_token(native, self.identity)
                if token["words"] != record.get("audit_token_words"):
                    raise CustodyError("native Runtime token differs from retained authority")
            record["controller"], record["state"] = actor, "owned"
            _atomic_owner_json(self.path, record)
            if process_binding.LINUX or sys.platform == "darwin":
                observed = default_process_identity(int(self.identity["pid"]))
                if observed is None or any(observed.get(k) != v for k, v in self.identity.items()):
                    raise CustodyError("native Runtime incarnation changed")
                try:
                    if process_binding.LINUX:
                        words = native.verify(self.identity)["words"]
                        signal_audit_token(words, signum, authority=native)
                    else:
                        words = record["audit_token_words"]
                        signal_audit_token(words, signum, authority=native)
                except (linux_process_binding.LinuxBindingError, OSError, KeyError, TypeError) as exc:
                    raise CustodyError(str(exc)) from exc
            else:
                try:
                    platform.signal_process(self.identity, signum)
                except OSError as exc:
                    raise CustodyError(str(exc)) from exc


def main() -> int:
    if sys.argv[1:] == ["--custody-exec"]:
        return child_exec_from_environment()
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    command = sub.add_parser("signal")
    command.add_argument("--sidecar", type=Path, required=True)
    command.add_argument("--pid", type=int, required=True)
    command.add_argument("--birth-id", required=True)
    command.add_argument("--uid", type=int, required=True)
    command.add_argument("--signal", type=int, choices=(int(platform.TERM), int(platform.KILL)), required=True)
    args = parser.parse_args()
    result = signal_sealed_capability(
        args.sidecar,
        expected_identity={"pid": args.pid, "birth_id": args.birth_id, "uid": args.uid},
        signum=args.signal,
    )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
