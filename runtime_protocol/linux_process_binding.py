"""Linux provider for the platform-neutral process-binding token.

Linux has no kernel audit token, so the token is built from the exact
identity the Runtime already observes: pid, uid, /proc start ticks (birth),
and the PID namespace inode. Tokens are observations, never signal authority.
Custody holds a socket-origin pidfd or an independently retained child's pidfd
through verification and signalling. It never reopens a PID from token words.

Exec does not change pid or start ticks, so ROTATES_ON_EXEC is False here.
A sealed, held child is the one the parent reaps; see custody_broker
AuthenticatedCleanupActor.retained_child.

Limitation: /proc start ticks have roughly 10 ms resolution. Two live processes
always differ by pid, so a token cannot be confused across pids. The real risk
is reuse of the SAME pid within one tick. That is covered by the parent holding
the child unreaped until the broker is done (AuthenticatedCleanupActor.retained_child,
sole reaper RetainedProcess); an exited-but-unreaped child keeps its pid, and the
broker refuses it before any signal.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import ctypes
import stat
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal as _signals
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Mapping, Sequence


from . import platform
from .process_binding import ProcessBindingError

TOKEN_TAG = 0x4153544C  # "ASTL": Astrid Linux process token
PRIMITIVE = "proc_signal_with_pidfd_identity"
ROTATES_ON_EXEC = False
_WORD_LIMIT = 0xFFFFFFFF
SO_PEERPIDFD = 77  # Linux UAPI; Python does not expose it on every build.
_IDENTITY_FIELDS = ("pid", "uid", "birth_id")


class LinuxBindingError(ProcessBindingError):
    """Raised when a Linux process token cannot be proven exactly."""


class LinuxPidfdUnavailable(LinuxBindingError):
    """No descriptor was opened; callers may retain their established fallback."""


def _split64(value: int) -> tuple[int, int]:
    if value < 0 or value > 0xFFFFFFFFFFFFFFFF:
        raise LinuxBindingError("linux process token field is out of range")
    return value & _WORD_LIMIT, value >> 32


def _parse_birth(birth_id: object) -> tuple[int, int]:
    """Return (start_ticks, pidns_inode) from platform.process_identity birth_id."""
    if not isinstance(birth_id, str) or not birth_id.startswith("proc-start-ticks:"):
        raise LinuxBindingError("linux process birth identity is unavailable")
    parts = birth_id.split(";")
    try:
        ticks = int(parts[0].split(":", 1)[1])
    except (IndexError, ValueError) as exc:
        raise LinuxBindingError("linux process start ticks are malformed") from exc
    namespace = 0
    boot = ""
    for part in parts[1:]:
        if part.startswith("boot:"):
            boot = part.split(":", 1)[1]
        if part.startswith("pidns:"):
            try:
                namespace = int(part.split(":", 1)[1])
            except ValueError as exc:
                raise LinuxBindingError("linux pid namespace is malformed") from exc
    if namespace == 0:
        raise LinuxBindingError("linux pid namespace is unavailable; refusing")
    # Start ticks repeat across reboots; without boot scope two births can match. Refuse.
    if not boot:
        raise LinuxBindingError("linux boot_id is unavailable or denied; refusing custody")
    return ticks, namespace


def _observe(pid: int) -> dict[str, object]:
    identity = platform.process_identity(pid)
    if identity is None:
        raise LinuxBindingError("linux process is absent or exited")
    if identity.get("pid") != pid:
        raise LinuxBindingError("linux process identity names another pid")
    ticks, namespace = _parse_birth(identity.get("birth_id"))
    uid = identity.get("uid")
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        raise LinuxBindingError("linux process uid is malformed")
    return {"pid": pid, "uid": uid, "ticks": ticks, "namespace": namespace,
            "birth_id": identity["birth_id"]}


def _words(observed: Mapping[str, object]) -> list[int]:
    ticks_lo, ticks_hi = _split64(int(observed["ticks"]))
    ns_lo, ns_hi = _split64(int(observed["namespace"]))
    uid_lo, uid_hi = _split64(int(observed["uid"]))
    return [TOKEN_TAG, int(observed["pid"]), uid_lo, uid_hi, ticks_lo, ticks_hi, ns_lo, ns_hi]


def token(pid: int) -> dict[str, object]:
    """Capture the live Linux token for a pid, with its digest and birth."""
    observed = _observe(pid)
    words = _words(observed)
    return {**details(words), "words": words}


def details(words: Sequence[int]) -> dict[str, object]:
    """Public token details, with the same keys as the Darwin audit token."""
    decoded = _decode(words)
    return {key: decoded[key] for key in ("pid", "uid", "pidversion", "sha256")}


def _decode(words: Sequence[int]) -> dict[str, object]:
    """Decode and validate a Linux token; never trusts a frame's own pid."""
    if len(words) != 8 or any(isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > _WORD_LIMIT for v in words):
        raise LinuxBindingError("linux process token is invalid")
    if words[0] != TOKEN_TAG:
        raise LinuxBindingError("linux process token tag is wrong")
    pid = words[1]
    uid = words[2] | (words[3] << 32)
    ticks = words[4] | (words[5] << 32)
    namespace = words[6] | (words[7] << 32)
    if pid <= 0 or namespace == 0:
        raise LinuxBindingError("linux process token has no pid or namespace")
    canonical = json.dumps(list(words), separators=(",", ":")).encode("utf-8")
    return {"pid": pid, "uid": uid, "pidversion": ticks, "namespace": namespace,
            "sha256": "sha256:" + hashlib.sha256(canonical).hexdigest()}


def _matches(words: Sequence[int]) -> dict[str, object]:
    decoded = _decode(words)
    observed = _observe(int(decoded["pid"]))
    if (observed["uid"] != decoded["uid"] or observed["ticks"] != decoded["pidversion"]
            or observed["namespace"] != decoded["namespace"]):
        raise LinuxBindingError("linux process identity changed or was reused")
    return decoded


def _identity(value: Mapping[str, object]) -> dict[str, object]:
    if (not isinstance(value, Mapping) or type(value.get("pid")) is not int
            or value["pid"] <= 0 or type(value.get("uid")) is not int
            or value["uid"] < 0):
        raise LinuxBindingError("linux expected process identity is malformed")
    _parse_birth(value.get("birth_id"))
    return {key: value[key] for key in _IDENTITY_FIELDS}


def _check_pidfd(fd: int, pid: int) -> None:
    """Check the retained kernel reference, including exit before PID reuse."""
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    if poller.poll(0):
        raise LinuxBindingError("linux retained process is absent or exited")
    try:
        fields = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
        values = [line.split(":", 1)[1].strip() for line in fields if line.startswith("Pid:")]
        if len(values) != 1 or int(values[0]) != pid:
            raise LinuxBindingError("linux peer pidfd names another process")
        platform.pidfd_send_signal(fd, 0)
    except (OSError, ValueError) as exc:
        raise LinuxBindingError("linux retained process authority is unavailable") from exc
    if poller.poll(0):
        raise LinuxBindingError("linux retained process is absent or exited")


class PeerHandle:
    """A locally owned native reference, or an explicitly diagnostic observation.

    ``peercred`` snapshots may be displayed, but verify/signal refuse them. The
    caller owns close; closing a channel does not silently transfer its authority
    to a token dictionary. Snapshot properties return copies, never mutable pins.
    """

    def __init__(self, fd: int | None, observed: Mapping[str, object], *, origin: str):
        self._fd = fd
        self._identity = _identity(observed)
        self._words = tuple(_words(observed))
        self._origin = origin
        self._closed = False
        self._lock = threading.RLock()

    @property
    def token(self) -> dict[str, object]:
        return {**details(self._words), "words": list(self._words)}

    @property
    def identity(self) -> dict[str, object]:
        return dict(self._identity)

    @property
    def authority(self) -> str:
        return "peercred" if self._origin == "peercred" else "pidfd"

    def _verify(self, expected=None) -> dict[str, object]:
        if self._closed:
            raise LinuxBindingError("linux retained process authority is closed")
        if self._fd is None:
            raise LinuxBindingError("linux peercred observation has no retained native authority (SO_PEERPIDFD unavailable)")
        if expected is not None and _identity(expected) != self._identity:
            raise LinuxBindingError("linux retained process differs from expected incarnation")
        _check_pidfd(self._fd, int(self._identity["pid"]))
        observed = _observe(int(self._identity["pid"]))
        if (_identity(observed) != self._identity or tuple(_words(observed)) != self._words):
            raise LinuxBindingError("linux retained process identity changed or was reused")
        _check_pidfd(self._fd, int(self._identity["pid"]))
        return self.token

    def verify(self, expected=None) -> dict[str, object]:
        with self._lock:
            return self._verify(expected)

    def signal(self, signum: int) -> None:
        _admit_signal(signum)
        with self._lock:
            self._verify()
            try:
                platform.pidfd_send_signal(self._fd, signum)
            except OSError as exc:
                raise LinuxBindingError("linux retained process signal failed") from exc

    def close(self) -> None:
        with self._lock:
            fd, self._fd = self._fd, None
            self._closed = True
            if fd is not None:
                os.close(fd)

    def __enter__(self):
        if self._closed:
            raise LinuxBindingError("linux retained process authority is closed")
        return self

    def __exit__(self, *_exc):
        self.close()


class TransactionBoundRoot:
    """Provider-owned pidfd bound before a caller's fresh authentication.

    This is transaction-local identity for the occupant accepted by the
    caller's subsequent native checks. It deliberately makes no original
    launch claim. The descriptor must stay private and be closed by its owner.
    """

    def __init__(self, fd: int, pid: int, birth_id: str, uid: int, clock: Mapping[str, object]):
        self._fd, self.pid, self.birth_id, self.uid = fd, pid, birth_id, uid
        self.clock = dict(clock)
        self._closed = False
        self.term_sent = False
        self._watch = select.epoll()
        try:
            self._watch.register(fd, select.EPOLLIN)
            self._proc_dir, self._proc_witness = self._capture_proc_witness(pid)
        except BaseException:
            self._watch.close()
            raise

    @staticmethod
    def _capture_proc_witness(pid):
        """Pin the proc directory and complete live stat while pidfd is live."""
        root = _proc_root()
        directory = os.open(root / str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            inode = os.fstat(directory)
            stat = _read_census_stat(directory, pid, include_flags=True)
            if stat[0][4] != "live":
                raise LinuxBindingError("transaction root was not live at proc witness capture")
            return directory, (inode.st_dev, inode.st_ino, stat)
        except BaseException:
            os.close(directory)
            raise

    @classmethod
    def open_before_authentication(cls, pid: int, *, birth_id: str, uid: int,
                                   process_group: int, session_id: int,
                                   expected_clock: Mapping[str, object] | None = None):
        """Open first; only then observe and authenticate the live occupant."""
        if (type(pid) is not int or pid <= 1 or type(uid) is not int or uid < 0
                or process_group != pid or session_id != pid
                or not isinstance(expected_clock, Mapping)):
            raise LinuxBindingError("transaction root selectors are invalid")
        try:
            fd = platform.pidfd_open(pid)
        except OSError as exc:
            if exc.errno == errno.ENOSYS:
                raise LinuxPidfdUnavailable("transaction pidfds are unsupported") from exc
            raise LinuxBindingError("transaction root pidfd binding failed") from exc
        root = None
        try:
            clock = observation_clock()
            if clock is None or dict(expected_clock) != clock:
                raise LinuxBindingError("transaction root clock is unavailable or changed")
            root = cls(fd, pid, birth_id, uid, clock)
            root.verify(process_group=process_group, session_id=session_id)
            return root
        except BaseException:
            if root is None:
                os.close(fd)
            else:
                root.close()
            raise

    def verify(self, *, process_group: int, session_id: int):
        if self._closed:
            raise LinuxBindingError("transaction root handle is closed")
        self._watch.modify(self._fd, select.EPOLLIN)
        _check_pidfd(self._fd, self.pid)
        current = platform.process_identity(self.pid)
        if (current is None or current.get("birth_id") != self.birth_id
                or current.get("uid") != self.uid or current.get("pid") != self.pid
                or current.get("process_group") != process_group
                or current.get("session_id") != session_id
                or process_group != self.pid or session_id != self.pid
                or observation_clock() != self.clock):
            raise LinuxBindingError("transaction root native identity or clock changed")
        _check_pidfd(self._fd, self.pid)
        return dict(current)

    def signal(self, signum: int, *, linux_exit_deadline=None):
        if signum not in (platform.TERM, platform.KILL):
            raise LinuxBindingError("transaction root signal is not admitted")
        if linux_exit_deadline is not None and (signum != platform.TERM
                or type(linux_exit_deadline) not in (int, float)):
            raise LinuxBindingError("transaction root TERM deadline is invalid")
        self.verify(process_group=self.pid, session_id=self.pid)
        platform.pidfd_send_signal(self._fd, signum)
        if signum == platform.TERM:
            self.term_sent = True
        if linux_exit_deadline is not None:
            import time
            poller = select.poll()
            poller.register(self._fd, select.POLLIN)
            remaining_ms = int(max(0.0, linux_exit_deadline - time.monotonic()) * 1000)
            if remaining_ms:
                poller.poll(min(remaining_ms, 2**31 - 1))

    def exited(self) -> bool:
        if self._closed:
            raise LinuxBindingError("transaction root handle is closed")
        self._watch.modify(self._fd, select.EPOLLIN)
        events = self._watch.poll(0)
        if not events:
            return False
        if events not in ([(self._fd, select.EPOLLIN)], [(self._fd, select.EPOLLIN | select.EPOLLHUP)]):
            raise LinuxBindingError("transaction pidfd returned an invalid event")
        self._watch.modify(self._fd, select.EPOLLIN)
        return True

    def verify_zombie(self, native) -> bool:
        """Corroborate this pidfd's exit with its exact unreaped proc incarnation."""
        if (self._closed or not self.term_sent or not self.exited() or not isinstance(native, LinuxCensus)
                or self.pid in native.live or self.pid in native.unknown or self.pid in native.unverified_parents):
            return False
        birth = native.exited.get(self.pid)
        row = native.topology.get(self.pid)
        if (birth != self.birth_id or row is None or row.get("kind") != "exited"
                or row.get("pid") != self.pid or row.get("process_group") != self.pid
                or row.get("session_id") != self.pid or row.get("start_ticks") != self._proc_witness[2][0][0]):
            return False
        try:
            directory = os.open(_proc_root() / str(self.pid), os.O_RDONLY | os.O_DIRECTORY
                                | os.O_CLOEXEC | os.O_NOFOLLOW)
            try:
                inode = os.fstat(directory)
                current = _read_census_stat(directory, self.pid)
                original = self._proc_witness[2][0]
                return ((inode.st_dev, inode.st_ino) == self._proc_witness[:2]
                        and current[0] == original[0] and current[2:4] == (self.pid, self.pid)
                        and current[1] == row.get("parent_pid") and current[4] == "exited" and self.exited())
            finally:
                os.close(directory)
        except (OSError, ValueError, LinuxBindingError):
            return False

    def verify_reaped(self, native) -> bool:
        """Corroborate omission of the original signalled private leader."""
        if (self._closed or not self.term_sent or not self.exited()
                or not isinstance(native, LinuxCensus) or native.status not in {"complete", "partial"}
                or native.topology_clock != self.clock or observation_clock() != self.clock):
            return False
        if any(self.pid in collection for collection in (
                native.live, native.exited, native.unknown, native.unverified_parents,
                native.topology, native._kthread_witnesses)):
            return False
        # A live or exited row without topology might still have a private
        # relation. Require both forms of the provider's observation to agree.
        if not (native.live.keys() | native.exited.keys() | native.unknown.keys()
                | set(native.unverified_parents)) <= native.topology.keys():
            return False
        for rows in (native.live, native.topology):
            for pid, row in rows.items():
                if row.get("pid") != pid or any(
                        type(row.get(field)) is not int or row[field] < 0 or row[field] == self.pid
                        for field in ("parent_pid", "process_group", "session_id")):
                    return False
        # The proc directory pins the original inode for the life of the
        # transaction. Its (device, inode) cookie refers to that inode. The
        # separate bind-time epoll watch authenticates the pidfd's open file
        # description and supplies the exit observation.
        directory = os.fstat(self._proc_dir)
        if (directory.st_dev, directory.st_ino) != self._proc_witness[:2]:
            return False
        observer = os.getpid()
        before = (platform.process_group(observer), platform.session_id(observer))
        if min(before) <= 0:
            return False
        for query in (platform.process_group, platform.session_id):
            try:
                query(self.pid)
            except OSError as exc:
                if exc.errno != errno.ESRCH:
                    return False
            else:
                return False
        proc = _proc_root()
        try:
            self_stat = os.stat(proc / "self")
            reader = os.stat(proc / str(observer), follow_symlinks=False)
            if self_stat.st_dev != directory.st_dev or not os.path.samestat(reader, self_stat):
                return False
            listed = _census_pids(proc)
            if observer not in listed or self.pid in listed:
                return False
            try:
                os.stat(proc / str(self.pid), follow_symlinks=False)
            except FileNotFoundError as exc:
                if exc.errno != errno.ENOENT:
                    return False
            else:
                return False
            if (not os.path.samestat(os.stat(proc / "self"), self_stat)
                    or not os.path.samestat(os.stat(proc / str(observer), follow_symlinks=False), self_stat)):
                return False
        except OSError:
            return False
        after = (platform.process_group(observer), platform.session_id(observer))
        return after == before and observation_clock() == self.clock and self.exited()

    def close(self):
        if not self._closed:
            self._closed = True
            os.close(self._fd)
            os.close(self._proc_dir)
            self._watch.close()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


def retain_peer(connection, *, expected=None) -> PeerHandle:
    """Bind the connection's original peer, never the process carrying its fd.

    Older kernels expose SO_PEERCRED only. That result remains an observation;
    no pidfd_open(pid) fallback can recreate the original connection's authority.
    """
    fd = None
    handle = None
    try:
        raw_before = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, _gid = struct.unpack("3i", raw_before)
        if pid <= 0 or uid < 0:
            raise LinuxBindingError("linux peer credentials are unavailable")
        try:
            raw_fd = connection.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD, struct.calcsize("i"))
            fd, = struct.unpack("i", raw_fd)
            if fd < 0:
                raise LinuxBindingError("linux peer pidfd is invalid")
            os.set_inheritable(fd, False)
            _check_pidfd(fd, pid)
        except OSError as exc:
            # Some kernels return EINVAL for an already-reaped socket creator.
            # It cannot justify falling back to a possibly replayed observation.
            if fd is None and exc.errno in (errno.EINVAL, errno.ESRCH):
                raise LinuxBindingError(
                    "linux peer pidfd is unavailable (original peer may be absent or exited)"
                ) from exc
            if fd is not None or exc.errno not in (errno.ENOPROTOOPT, errno.EOPNOTSUPP):
                raise LinuxBindingError("linux peer pidfd is unavailable") from exc
        observed = _observe(pid)
        raw_after = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        if raw_after != raw_before:
            raise LinuxBindingError("linux peer credentials changed during the read")
        if observed["uid"] != uid:
            raise LinuxBindingError("linux peer uid does not match its process identity")
        if expected is not None and _identity(expected) != _identity(observed):
            raise LinuxBindingError("linux retained process differs from expected incarnation")
        handle = PeerHandle(fd, observed, origin="socket-peer" if fd is not None else "peercred")
        fd = None  # ownership moves once, including verification failure cleanup
        if handle.authority == "pidfd":
            handle.verify(expected)
        return handle
    except (OSError, struct.error, ValueError) as exc:
        if handle is not None:
            handle.close()
        raise LinuxBindingError("linux peer authority observation failed") from exc
    except BaseException:
        if handle is not None:
            handle.close()
        raise
    finally:
        if fd is not None and fd >= 0:
            os.close(fd)


def retain_child(child, *, reap_guard, expected=None) -> PeerHandle:
    """Capture an owned, unreaped direct child while its sole-waiter guards hold.

    All waits/polls must use reap_guard and there must be no external waitpid
    reaper. After capture the pidfd itself prevents substitution by PID reuse.
    """
    if not isinstance(child, subprocess.Popen):
        raise LinuxBindingError("linux child authority requires a retained Popen")
    try:
        wait_guard = platform.validate_child_reaper(child)
    except (OSError, RuntimeError) as exc:
        raise LinuxBindingError("linux child wait ownership is unavailable") from exc
    fd = None
    handle = None
    try:
        with reap_guard, wait_guard:
            if child.returncode is not None:
                raise LinuxBindingError("linux retained child is absent or exited")
            before = platform.process_identity(child.pid)
            if before is None or before.get("parent_pid") != os.getpid():
                raise LinuxBindingError("linux retained child launch lineage is unavailable")
            # The retained Popen and sole-reaper guards establish origin here;
            # this is deliberately not a general retain_pid API.
            fd = platform.pidfd_open(child.pid)
            os.set_inheritable(fd, False)
            _check_pidfd(fd, child.pid)
            observed = _observe(child.pid)
            if _identity(before) != _identity(observed):
                raise LinuxBindingError("linux retained child incarnation changed")
            handle = PeerHandle(fd, observed, origin="retained-child")
            fd = None
            handle.verify(expected)
            return handle
    except (OSError, NotImplementedError) as exc:
        if handle is not None:
            handle.close()
        raise LinuxBindingError("linux retained child pidfd is unavailable") from exc
    except BaseException:
        if handle is not None:
            handle.close()
        raise
    finally:
        if fd is not None:
            os.close(fd)


def retain_service_main(expected, *, attest) -> PeerHandle:
    """Pin a pre-rendezvous Runtime owner that its own service manager attests.

    Only for a Release 15 (or earlier) Runtime owner, which never binds the
    owner-peer rendezvous. ``attest(pid)`` must return the caller's own
    service manager's record that this exact PID is the main process of one
    running unit (the manager launched, supervises and reaps it), or raise.
    The attestation is read before and again after the pidfd is held, and the
    held pidfd must name the expected incarnation, so a reused PID or a
    replaced unit refuses. This is deliberately not a general retain_pid API.
    """
    if not callable(attest):
        raise LinuxBindingError("linux service-manager attestation is unavailable")
    identity = _identity(expected)
    pid = int(identity["pid"])
    fd = None
    handle = None
    try:
        before = attest(pid)
        if not before:
            raise LinuxBindingError("linux service manager does not attest the expected owner")
        fd = platform.pidfd_open(pid)
        os.set_inheritable(fd, False)
        _check_pidfd(fd, pid)
        observed = _observe(pid)
        if _identity(observed) != identity:
            raise LinuxBindingError("linux retained process differs from expected incarnation")
        if attest(pid) != before:
            raise LinuxBindingError("linux service manager attestation changed while retaining the owner")
        _check_pidfd(fd, pid)
        handle = PeerHandle(fd, observed, origin="service-main")
        fd = None
        handle.verify(expected)
        return handle
    except (OSError, NotImplementedError) as exc:
        if handle is not None:
            handle.close()
        raise LinuxBindingError("linux service-main pidfd is unavailable") from exc
    except BaseException:
        if handle is not None:
            handle.close()
        raise
    finally:
        if fd is not None:
            os.close(fd)


def peer_token(connection) -> dict[str, object]:
    """Compatible token observation. The returned dictionary is not custody."""
    with retain_peer(connection) as handle:
        return handle.token


def _admit_signal(signum: int) -> None:
    admitted = {platform.TERM, platform.KILL}
    if platform.USER1 is not None:
        admitted.add(platform.USER1)
    if isinstance(signum, bool) or not isinstance(signum, int) or signum not in admitted:
        raise LinuxBindingError("linux process signal is not admitted")


def signal(words: Sequence[int], signum: int, *, authority: PeerHandle | None = None) -> None:
    """Signal only through supplied retained custody; never reopen token PID."""
    _admit_signal(signum)
    _decode(words)
    if not isinstance(authority, PeerHandle):
        raise LinuxBindingError("linux process signal requires retained native authority")
    if list(words) != authority.token["words"]:
        raise LinuxBindingError("linux process token differs from retained authority")
    authority.signal(signum)


def pidfd_available() -> bool:
    """Prove pidfd_open and pidfd_send_signal work on this kernel (probe on self, signal 0)."""
    import os
    try:
        fd = platform.pidfd_open(os.getpid())
    except (OSError, NotImplementedError):
        return False
    try:
        platform.pidfd_send_signal(fd, 0)
        return True
    except (OSError, NotImplementedError):
        return False
    finally:
        os.close(fd)


class LinuxCensus:
    """One non-atomic observation of the visible proc mount, never custody.

    Partial results retain individually verified observations for diagnostics.
    Live row uid is the effective UID from proc status, not proc-directory
    ownership. It can differ from the legacy platform identity observation;
    disagreement cannot establish custody.
    A missing row, partial/unavailable census, or unverified parent edge
    cannot establish absence or ancestry. Even a complete census requires
    independent retained-parent and child revalidation before adoption.
    """

    def __init__(self):
        self.live: dict[int, dict] = {}
        self.exited: dict[int, str] = {}
        self.unknown: dict[int, str] = {}
        self.unverified_parents: tuple[int, ...] = ()
        # Optional visible-mount topology, never canonical identity or custody.
        self.topology: dict[int, dict] = {}
        self._kthread_witnesses = {}
        self.topology_scope: dict | None = None
        # Required for age comparisons, independently of PID coordinates.
        self.topology_clock: dict | None = None
        self.status = "unavailable"
        self.failure: str | None = None


def _proc_root():
    from pathlib import Path
    return Path("/proc")


def _read_task_start_ticks(task, tid) -> int:
    """Observe start ticks through the caller's pinned task reference."""
    stat_pid, sep, stat_tail = (task / "stat").read_bytes().rpartition(b")")
    fields = stat_tail.split()
    if (not sep or stat_pid.split(b" ", 1)[0] != str(tid).encode()
            or len(fields) < 20 or not fields[19].isdigit()):
        raise RuntimeError("cannot verify privileged thread identity")
    return int(fields[19])


def _read_boot_id(root, *, encoding=None) -> str:
    """Read boot text from the caller's proc root, without imposing a profile."""
    return (root / "sys/kernel/random/boot_id").read_text(encoding=encoding).strip()


def _peer_credentials(connection):
    """Observe the entire Linux peer credential tuple in one socket read."""
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


def _census_boot(root) -> str:
    import uuid
    boot = _read_boot_id(root, encoding="ascii")
    if str(uuid.UUID(boot)) != boot:
        raise ValueError("Linux boot identity is malformed")
    return boot


def _read_census_stat(directory: int, pid: int, *, include_flags=False):
    import os
    with os.fdopen(os.open("stat", os.O_RDONLY | os.O_CLOEXEC, dir_fd=directory), "rb") as stream:
        prefix, separator, suffix = stream.read().rpartition(b")")
    fields = suffix.split()
    if (not separator or b" (" not in prefix
            or prefix.partition(b" (")[0] != str(pid).encode("ascii")
            or len(fields) < 20 or not fields[19].isdigit()):
        raise OSError("malformed Linux process stat")
    try:
        ppid, pgid, session = map(int, fields[1:4])
    except ValueError as exc:
        raise OSError("malformed Linux process topology") from exc
    if min(ppid, pgid, session) < 0:
        raise OSError("negative Linux process topology")
    state = fields[0]
    if state == b"Z":
        kind = "exited"
    elif state in (b"X", b"x"):
        kind = "dying"  # Not a positive unreaped-zombie witness.
    elif state in (b"R", b"S", b"D", b"T", b"t", b"W", b"K", b"P", b"I"):
        kind = "live"
    else:
        raise OSError("unknown Linux process state")
    topology = (fields[19].decode("ascii"), ppid, pgid, session, kind)
    if include_flags:
        if not fields[6].isdigit():
            raise OSError("malformed Linux process flags")
        return topology, int(fields[6])
    return topology


def _parse_census_uid(lines) -> int:
    """Read effective UID from the kernel status record, not proc ownership."""
    rows = [line.split() for line in lines if line.startswith(b"Uid:")]
    if (len(rows) != 1 or len(rows[0]) != 5 or rows[0][0] != b"Uid:"
            or any(not field.isdigit() for field in rows[0][1:])):
        raise OSError("malformed Linux process status uid")
    values = tuple(map(int, rows[0][1:]))
    if any(value >= 0xFFFFFFFF for value in values):
        raise OSError("Linux process status uid out of range")
    return values[1]  # real, effective, saved-set, filesystem


class _CensusIdentityUnavailable(OSError):
    """Identity detail unavailable, retaining any stat evidence already read."""

    def __init__(self, message, *, stat_observations=()):
        super().__init__(message)
        self.stat_observations = stat_observations


def _read_census_uid(directory: int) -> int:
    import os
    try:
        with os.fdopen(os.open("status", os.O_RDONLY | os.O_CLOEXEC, dir_fd=directory), "rb") as stream:
            return _parse_census_uid(stream)
    except (FileNotFoundError, ProcessLookupError, PermissionError) as exc:
        # A missing/denied status is not evidence that this incarnation exited.
        raise _CensusIdentityUnavailable("Linux effective UID observation unavailable") from exc


def _read_census_record(root, pid: int, boot: str | None, *, capture_kthreads=False):
    """Bracket a single incarnation and topology using its proc directory fd."""
    import os
    if type(pid) is not int or pid <= 0:
        raise ValueError("Linux process pid must be positive")
    try:
        directory = os.open(root / str(pid), os.O_RDONLY | os.O_DIRECTORY
                            | os.O_CLOEXEC | os.O_NOFOLLOW)
    except (FileNotFoundError, ProcessLookupError):
        return None
    try:
        try:
            if capture_kthreads:
                first, flags = _read_census_stat(directory, pid, include_flags=True)
            else:
                first = _read_census_stat(directory, pid)
            # Nondumpable processes may have root-owned proc directories even
            # while their effective UID is unprivileged. Do not infer identity
            # or authority from that inode metadata.
            uid = _read_census_uid(directory)
            namespace = None
            if boot is not None:
                # Missing scope is an unknown observation, not a vanished pid.
                try:
                    namespace = os.stat("ns/pid", dir_fd=directory).st_ino
                except OSError as exc:
                    unavailable = _CensusIdentityUnavailable("Linux PID namespace observation unavailable")
                    if (capture_kthreads and isinstance(exc, PermissionError)
                            and _is_kthread(pid, first, flags)
                            and _read_census_stat(directory, pid, include_flags=True) == (first, flags)):
                        inode = os.fstat(directory)
                        unavailable.kthread_witness = (inode.st_dev, inode.st_ino, first, flags)
                    raise unavailable from exc
                if namespace <= 0:
                    raise OSError("Linux PID namespace observation malformed")
            second_uid = _read_census_uid(directory)
            second = _read_census_stat(directory, pid)
        except _CensusIdentityUnavailable as exc:
            # Even an incomplete identity read may have observed a different
            # group/session/incarnation between the two topology samples.
            exc.stat_observations = (first,)
            raise
        except (FileNotFoundError, ProcessLookupError):
            return None
        if first != second or second_uid != uid:
            raise OSError("Linux process incarnation, effective UID or topology changed during observation")
        ticks, ppid, pgid, session, kind = second
        return ({"pid": pid, "uid": uid, "parent_pid": ppid,
                 "process_group": pgid, "session_id": session,
                 "birth_id": platform.linux_birth_id(ticks, boot_id=boot, pidns_inode=namespace)},
                kind, ticks)
    finally:
        os.close(directory)


def _census_pids(root) -> set[int]:
    return {int(path.name) for path in root.iterdir()
            if path.name.isascii() and path.name.isdigit() and int(path.name) > 0}


def _census_topology_scope(root, boot):
    """Verify that proc's PID coordinates are the observer's PID namespace."""
    import os
    pid = os.getpid()
    if os.readlink(root / "self") != str(pid):
        raise OSError("Linux proc mount uses different PID coordinates")
    rows = [line.split() for line in (root / "self/status").read_bytes().splitlines()
            if line.startswith(b"NSpid:")]
    if rows != [[b"NSpid:", str(pid).encode("ascii")]]:
        raise OSError("Linux proc mount PID namespace is unverified")
    namespace = (root / "self/ns/pid").stat().st_ino
    if namespace <= 0:
        raise OSError("Linux proc mount PID namespace is malformed")
    return {"boot_id": boot, "pidns_inode": namespace}


def _read_observation_clock(root):
    """Read the stat reader's time namespace and exact boottime offset."""
    import os

    def sample():
        # Kernel proc_timens_show_offsets reads time_ns_for_children, not
        # necessarily the active reader namespace. timens_offsets is exposed
        # on the process entry, not the thread entry. Require all four
        # namespace references to agree before interpreting that file.
        def namespace_identity(path):
            info = (root / path).stat()
            if info.st_ino <= 0:
                raise OSError("Linux reader time namespace is malformed")
            return info.st_dev, info.st_ino

        namespace = namespace_identity("thread-self/ns/time")
        other_paths = ("thread-self/ns/time_for_children", "self/ns/time",
                       "self/ns/time_for_children")
        if any(namespace_identity(path) != namespace for path in other_paths):
            raise OSError("Linux reader and child time namespaces differ")
        rows = [line.split() for line in
                (root / "self/timens_offsets").read_bytes().splitlines()
                if line.split()[:1] == [b"boottime"]]
        if (namespace_identity("thread-self/ns/time") != namespace or
                any(namespace_identity(path) != namespace for path in other_paths)):
            raise OSError("Linux reader time namespace changed during observation")
        if len(rows) != 1 or len(rows[0]) != 3:
            raise OSError("Linux reader boottime offset is unavailable")
        seconds, nanos = rows[0][1:]
        if not seconds.removeprefix(b"-").isdigit() or not nanos.isdigit():
            raise OSError("Linux reader boottime offset is malformed")
        seconds, nanos = int(seconds), int(nanos)
        if not 0 <= nanos < 1_000_000_000:
            raise OSError("Linux reader boottime offset is malformed")
        rate = os.sysconf("SC_CLK_TCK")
        if type(rate) is not int or rate <= 0:
            raise OSError("Linux reader clock tick rate is unavailable")
        return {"time_ns_inode": namespace[1],
                "boottime_offset_ns": seconds * 1_000_000_000 + nanos,
                "clock_ticks_per_second": rate}

    first = sample()
    if sample() != first:
        raise OSError("Linux reader clock changed during observation")
    return first


def _read_age_eligible_clock(root):
    """Release 16 admits only an explicitly verified zero boottime offset.

    Equal nonzero offsets are not sufficient: the kernel's unsigned
    start-time adjustment can wrap a pre-offset birth, reversing order.
    Keep the raw clock reader separate from age eligibility.
    """
    clock = _read_observation_clock(root)
    offset = clock.get("boottime_offset_ns")
    if type(offset) is not int or offset != 0:
        raise OSError("Linux reader clock is ineligible for age comparison")
    return clock


def observation_clock():
    """Return verified zero-offset clock provenance or None, never custody.

    Capture before and after the original bound birth read and retain only
    equal nonmissing provenance matching that birth's boot/PID scope.
    Apply the same rule to each compared observation, including a new
    age-based terminal inference. Never attach a fresh clock to an already
    recorded birth. Nonzero or unavailable offsets are ineligible.
    """
    root = _proc_root()
    try:
        boot = _census_boot(root)
        scope = _census_topology_scope(root, boot)
        clock = _read_age_eligible_clock(root)
        if (_census_boot(root) != boot or
                _census_topology_scope(root, boot) != scope or
                _read_age_eligible_clock(root) != clock):
            return None
        return {**scope, **clock}
    except (OSError, ValueError, UnicodeError, AttributeError):
        return None


def _read_census_topology(root, pid):
    """Read topology only, bracketed on one proc dirfd; never read UID."""
    import os
    directory = os.open(root / str(pid), os.O_RDONLY | os.O_DIRECTORY
                        | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        first = _read_census_stat(directory, pid)
        second = _read_census_stat(directory, pid)
        if first != second or second[4] == "dying":
            raise OSError("Linux process topology unavailable or changed")
        return second
    finally:
        os.close(directory)


def census(*, include_topology=False, capture_kthreads=False) -> LinuxCensus:
    """Return live identities and separate positive Z witnesses.

    Status is relative to the visible proc mount, not proof of global process
    absence. In particular permission-denied namespaces are explicit unknown
    rows (ordinary unprivileged hosts may have such rows). Opt-in topology
    is additional negative evidence for a caller's bounded scope, not a
    relaxation of global completeness. PID coordinates refer to the visible
    proc mount; start_ticks is not a canonical birth or a row namespace.
    Missing topology, churn and unknown potentially owned rows still block
    exclusion. For age comparisons, topology_clock must be nonmissing and
    equal to clock provenance retained at each original bound birth read,
    with an explicitly verified zero boottime offset at both endpoints.
    Nonzero or missing offset leaves topology descriptive only. Boot/PID
    scope alone does not establish a common reader clock. Current ancestry
    cannot certify complete descendant history.
    """
    result = LinuxCensus()
    root = _proc_root()
    try:
        boot = _census_boot(root)
        pids = _census_pids(root)
        if not pids:
            raise OSError("Linux proc census contains no visible process")
    except (OSError, ValueError, UnicodeError) as exc:
        result.failure = f"Linux proc census unavailable: {exc}"
        return result

    topology_first = {}
    clock_first = None
    if include_topology:
        try:
            result.topology_scope = _census_topology_scope(root, boot)
        except (OSError, ValueError, UnicodeError):
            pass  # No scoped topology claim; the normal census is unchanged.
        if result.topology_scope is not None:
            try:
                clock_first = _read_age_eligible_clock(root)
            except (OSError, ValueError, UnicodeError, AttributeError):
                pass  # Descriptive topology only; no age eligibility.

    records = {}
    identity_unavailable = {}
    for pid in sorted(pids):
        if result.topology_scope is not None:
            try:
                topology_first[pid] = _read_census_topology(root, pid)
            except (OSError, ValueError, UnicodeError):
                pass
        try:
            if capture_kthreads and result.topology_scope is not None:
                record = _read_census_record(root, pid, boot, capture_kthreads=True)
            else:
                record = _read_census_record(root, pid, boot)
            if record is None:
                raise OSError("enumerated process disappeared")
            if record[1] == "dying":
                raise OSError("dying process is not a zombie witness")
            records[pid] = record
        except _CensusIdentityUnavailable as exc:
            witness = getattr(exc, "kthread_witness", None)
            if witness is not None:
                result._kthread_witnesses[pid] = witness
            identity_unavailable[pid] = exc.stat_observations
            result.unknown[pid] = str(exc)
        except (OSError, ValueError, UnicodeError) as exc:
            result.unknown[pid] = str(exc)

    # Never splice a new parent onto an old birth. Revalidate each whole row;
    # changed/recycled/reparented rows are unknown for this census.
    for pid, first in records.items():
        try:
            second = _read_census_record(root, pid, boot)
            if second != first:
                raise OSError("Linux process incarnation or topology changed across census")
            row, kind, _ticks = first
            if kind == "exited":
                result.exited[pid] = row["birth_id"]
            else:
                result.live[pid] = row
        except (OSError, ValueError, UnicodeError) as exc:
            result.unknown[pid] = str(exc)

    # Recheck topology after the full-record second pass, including rows
    # whose UID or per-process namespace could not be observed.
    if result.topology_scope is not None:
        for pid, first in topology_first.items():
            if pid not in records and pid not in identity_unavailable:
                continue  # A contradictory, vanished or dying row stays opaque.
            try:
                second = _read_census_topology(root, pid)
                if second != first:
                    continue
                if pid in identity_unavailable:
                    intervening = identity_unavailable[pid]
                    if not intervening or any(stat != second for stat in intervening):
                        continue
                ticks, parent, group, session, kind = second
                if pid in records:
                    # Do not provide topology when a formerly full row failed
                    # revalidation, or when its full observation disagrees.
                    row, record_kind, record_ticks = records[pid]
                    if (pid in result.unknown or
                            (record_ticks, row["parent_pid"], row["process_group"],
                             row["session_id"], record_kind) != second):
                        continue
                result.topology[pid] = {
                    "pid": pid, "parent_pid": parent, "process_group": group,
                    "session_id": session, "start_ticks": ticks, "kind": kind,
                }
            except (OSError, ValueError, UnicodeError):
                pass

    try:
        final_pids = _census_pids(root)
        if _census_boot(root) != boot:
            raise OSError("Linux boot identity changed across census")
    except (OSError, ValueError, UnicodeError) as exc:
        result.live.clear()
        result.exited.clear()
        result.topology.clear()
        result.topology_scope = None
        result.topology_clock = None
        result.failure = f"Linux proc census unavailable: {exc}"
        return result
    if result.topology_scope is not None:
        try:
            if _census_topology_scope(root, boot) != result.topology_scope:
                raise OSError("Linux proc mount PID namespace changed")
        except (OSError, ValueError, UnicodeError):
            result.topology.clear()
            result.topology_scope = None
        if result.topology_scope is not None and clock_first is not None:
            try:
                if _read_age_eligible_clock(root) == clock_first:
                    result.topology_clock = {**result.topology_scope, **clock_first}
            except (OSError, ValueError, UnicodeError, AttributeError):
                pass
    for pid in final_pids - pids:
        result.unknown[pid] = "process appeared during census"
    for pid in pids - final_pids:
        result.topology.pop(pid, None)
        result.live.pop(pid, None)
        # A scoped Z observation remains a positive witness for that birth,
        # not for a replacement. Absence itself is never an exit witness.
        result.unknown[pid] = "process disappeared during census"

    unverified = []
    for pid, row in result.live.items():
        parent_pid = row["parent_pid"]
        if not parent_pid:
            continue
        parent = result.live.get(parent_pid)
        if (parent is None or parent_pid == pid
                or int(records[parent_pid][2]) > int(records[pid][2])):
            unverified.append(pid)
    result.unverified_parents = tuple(sorted(unverified))
    if result.unknown or result.unverified_parents:
        result.status = "partial"
        result.failure = ("Linux proc census partial: "
                          f"{len(result.unknown)} unknown rows, "
                          f"{len(result.unverified_parents)} unverified parent edges")
    else:
        result.status = "complete"
    return result


# Release 16 trusts the observer's procfs. Workloads able to change the
# observer's mounts are outside the custody threat model. Release 17 hardening
# options include a protected proc mount or per-host cgroup containment.
# KVM and older vhost workers can serve a custody process even when their
# kernel lineage is disjoint from it.
def _is_kthread(pid, topology, flags):
    return bool(flags & 0x00200000) and (pid == 2 or topology[1] == 2) and topology[4] == "live"


def prove_namespace_denied_kthreads(native, *, denied_pids, custody_root_pid, custody_root_birth_id,
                                    custody_process_group, custody_session_id, custody_observation_clock,
                                    bound_root=None):
    """Revalidate all proposed exclusions together. No handle leaves this call."""
    root = _proc_root()
    if not isinstance(native, LinuxCensus) or not isinstance(denied_pids, (set, frozenset, tuple)):
        return False
    wanted = set(denied_pids)
    if not wanted or any(type(pid) is not int or pid <= 0 for pid in wanted):
        return False
    clock = observation_clock()
    if (clock is None or clock != native.topology_clock or clock != custody_observation_clock
            or native.topology_scope != {"boot_id": clock["boot_id"], "pidns_inode": clock["pidns_inode"]}):
        return False
    leader = native.live.get(custody_root_pid)
    root_verifier = None
    if (not leader and isinstance(bound_root, TransactionBoundRoot) and bound_root.pid == custody_root_pid
            and bound_root.birth_id == custody_root_birth_id and bound_root.clock == custody_observation_clock):
        root_verifier = (bound_root.verify_zombie if custody_root_pid in native.topology
                         else bound_root.verify_reaped)
    exited_root = root_verifier is not None and root_verifier(native)
    if exited_root and any(custody_root_pid in (row["parent_pid"], row["process_group"], row["session_id"])
                           for row in native.live.values()):
        return False
    if ((not leader and not exited_root) or custody_root_pid in wanted or custody_root_pid <= 1
            or custody_root_pid != custody_session_id or custody_root_pid != custody_process_group
            or (leader and (leader["birth_id"] != custody_root_birth_id or leader["pid"] != custody_root_pid
                            or leader["process_group"] != custody_process_group
                            or leader["session_id"] != custody_session_id))):
        return False
    leader_topology = native.topology.get(custody_root_pid)
    if exited_root and leader_topology is None:
        leader_ticks = bound_root._proc_witness[2][0][0]
    else:
        if (not isinstance(leader_topology, Mapping)
                or leader_topology.get("kind") != ("exited" if exited_root else "live")):
            return False
        leader_ticks = leader_topology["start_ticks"]
    if platform.linux_birth_id(leader_ticks, **native.topology_scope) != custody_root_birth_id:
        return False
    if any(row["parent_pid"] in wanted for row in native.topology.values()):
        return False

    with ExitStack() as held:
        directories = {}
        poller = select.poll()
        for pid in sorted(wanted):
            if (native.unknown.get(pid) != "Linux PID namespace observation unavailable"
                    or pid in native.live or pid in native.exited or pid in native.unverified_parents):
                return False
            dev, ino, stat, flags = native._kthread_witnesses[pid]
            row = native.topology[pid]
            if (row["pid"] != pid or stat != (row["start_ticks"], row["parent_pid"], row["process_group"],
                                               row["session_id"], row["kind"])
                    or int(stat[0]) <= int(leader_ticks) or not _is_kthread(pid, stat, flags)
                    or custody_root_pid in stat[1:4]):
                return False
            # Open the liveness witness before binding the numeric proc lookup.
            # If this pidfd names an older occupant, its exit also fails the batch.
            fd = platform.pidfd_open(pid)
            held.callback(os.close, fd)
            poller.register(fd, select.POLLIN)
            directory = os.open(root / str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            held.callback(os.close, directory)
            inode = os.fstat(directory)
            if (inode.st_dev, inode.st_ino) != (dev, ino):
                return False
            if _read_census_stat(directory, pid, include_flags=True) != (stat, flags):
                return False
            try:
                os.stat("ns/pid", dir_fd=directory)
            except PermissionError:
                pass
            else:
                return False
            directories[pid] = directory
        if observation_clock() != clock:
            return False
        for pid, directory in directories.items():
            dev, ino, stat, flags = native._kthread_witnesses[pid]
            inode = os.stat(root / str(pid), follow_symlinks=False)
            if ((inode.st_dev, inode.st_ino) != (dev, ino)
                    or _read_census_stat(directory, pid, include_flags=True) != (stat, flags)):
                return False
        # The original kernel objects must all still be live after the final
        # stat reads. The observation grants no authority to signal any PID.
        if exited_root and not root_verifier(native):
            return False
        return not poller.poll(0)


def zombie_birth(pid: int) -> str | None:
    """Return the canonical birth only for an observed unreaped Z incarnation.

    An unavailable scope or changing observation raises; X/x is not a witness.
    """
    root = _proc_root()
    try:
        boot = _census_boot(root)
    except (ValueError, UnicodeError) as exc:
        raise OSError("Linux boot identity unavailable") from exc
    record = _read_census_record(root, pid, boot)
    if record is not None and record[1] == "exited":
        return record[0]["birth_id"]
    return None


def birth_ticks(pid: int) -> str | None:
    """Live start ticks for the legacy Vibe registry, observation only.

    No boot or namespace is inferred from these ticks; never use them to
    promote an old journal or numeric PID to native authority.
    """
    record = _read_census_record(_proc_root(), pid, None)
    return record[2] if record is not None and record[1] == "live" else None


# Delegated cgroup v2 custody
_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_LEAF = re.compile(r'astrid-[0-9a-f]{32}')
_CGROUP2 = 0x63677270
_DEFAULT_TIMEOUT = 5.0


class _ExecFailed(Exception):
    def __init__(self, err, command):
        self.error = OSError(err, os.strerror(err), command)


class CgroupError(RuntimeError):
    """Delegation, membership or custody closure could not be verified."""


def _end(deadline):
    return time.monotonic() + _DEFAULT_TIMEOUT if deadline is None else deadline


def _remaining(end):
    left = end - time.monotonic()
    if left <= 0:
        raise CgroupError('delegated cgroup operation exceeded its deadline')
    return left


def _pause(end):
    time.sleep(min(0.01, _remaining(end)))


def _cgroup_fs(fd):
    # f_type is the first native long of Linux struct statfs on supported ABIs.
    buf = (ctypes.c_long * 128)()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.fstatfs(fd, ctypes.byref(buf)) != 0 or buf[0] != _CGROUP2:
        raise CgroupError('delegation requires a real cgroup v2 filesystem')


def _current_path():
    def unescape(path):
        return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), path)
    rows = Path('/proc/self/cgroup').read_text().splitlines()
    current, = [Path(row[3:]) for row in rows if row.startswith('0::/')]
    if '..' in current.parts:
        raise CgroupError('current cgroup is outside the visible hierarchy')
    for row in Path('/proc/self/mountinfo').read_text().splitlines():
        left, _, right = row.partition(' - ')
        if right.startswith('cgroup2 '):
            fields = left.split()
            root = Path(unescape(fields[3]))
            mount = Path(unescape(fields[4]))
            if current.is_relative_to(root):
                candidate = mount / current.relative_to(root)
                if candidate.is_dir():
                    return candidate
    raise CgroupError('current cgroup is outside a visible cgroup v2 mount')


def _open_dir(path):
    fd = os.open(path, _DIR)
    try:
        _cgroup_fs(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read(fd, name):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), 'r', encoding='ascii') as stream:
        return stream.read()


def _write(fd, name, value):
    control = os.open(name, os.O_WRONLY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        data = value.encode('ascii')
        if os.write(control, data) != len(data):
            raise CgroupError(f'incomplete write to {name}')
    finally:
        os.close(control)


def _events(fd):
    pairs = [line.split() for line in _read(fd, 'cgroup.events').splitlines()]
    data = dict(pairs)
    if len(data) != len(pairs) or any(data.get(k) not in ('0', '1') for k in ('populated', 'frozen')):
        raise CgroupError('cgroup.events contains invalid population or freeze state')
    return data


def _boot_id():
    return _census_boot(_proc_root())


@contextmanager
def _locked(record_path, end):
    import fcntl
    try:
        fd = os.open(record_path.parent, _DIR)
        try:
            while True:
                _remaining(end)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    _pause(end)
            yield fd
        finally:
            os.close(fd)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise CgroupError(f'cannot verify or operate delegated cgroup: {exc}') from exc


def _persist(record_path, record, parent_fd, *, replace=False):
    with tempfile.NamedTemporaryFile(dir=record_path.parent, mode='w', delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(record, stream)
            stream.flush()
            os.fsync(stream.fileno())
            if replace:
                os.replace(tmp, record_path)
            else:
                os.link(tmp, record_path)  # Exclusive publication for a new workload.
            os.fsync(parent_fd)
        finally:
            tmp.unlink(missing_ok=True)


def _load(record_path):
    record = json.loads(record_path.read_text())
    if not isinstance(record, dict) or record.get('version') != 1 or record.get('phase', 'live') not in ('live', 'drained'):
        raise CgroupError('invalid cgroup custody record')
    path = Path(record['path'])
    if not path.is_absolute() or '..' in path.parts or not _LEAF.fullmatch(path.name):
        raise CgroupError('invalid custody child cgroup path')
    if any(type(record.get(k)) is not int or record[k] <= 0 for k in ('pid', 'dev', 'ino')):
        raise CgroupError('invalid cgroup or process identity in custody record')
    birth = record.get('birth_id')
    try:
        _parse_birth(birth)
    except LinuxBindingError as exc:
        raise CgroupError('invalid birth identity in custody record') from exc
    if record.get('boot') != _boot_id() or f";boot:{record['boot']};" not in birth:
        raise CgroupError('custody record belongs to another boot')
    return record


def _installed_root():
    from .custody_setup import hierarchy
    uid = os.geteuid()
    try:
        mount = hierarchy()
    except (OSError, RuntimeError) as exc:
        raise CgroupError(str(exc)) from exc
    outer = mount / f'astrid-{uid}'
    for directory in (mount, outer):
        fd = _open_dir(directory)
        try:
            stat = os.fstat(fd)
            if uid == 0 or stat.st_uid or stat.st_mode & 0o022:
                raise CgroupError('unprotected cgroup migration boundary')
            for name in ('cgroup.procs', 'cgroup.threads'):
                control = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if control.st_uid or os.access(name, os.W_OK, dir_fd=fd, effective_ids=True):
                    raise CgroupError('unprotected cgroup migration boundary')
        finally:
            os.close(fd)
    return outer / 'launches'


def _setup_hint():
    return 'sudo "$(command -v astrid-custody-setup)" --uid "$(id -u)" (from the nonroot workload account)'


class _FileHandle(ctypes.Structure):
    # Linux MAX_HANDLE_SZ is 128. The kernel fills the type and opaque bytes.
    _fields_ = [('size', ctypes.c_uint), ('kind', ctypes.c_int),
                ('data', ctypes.c_ubyte * 128)]


def _directory_identity(fd):
    st = os.fstat(fd)
    handle = _FileHandle(size=128)
    mount = ctypes.c_int()
    libc = ctypes.CDLL(None, use_errno=True)
    lookup = getattr(libc, 'name_to_handle_at', None)
    if (lookup is None or lookup(fd, b'.', ctypes.byref(handle), ctypes.byref(mount), 0)
            or not 0 < handle.size <= len(handle.data)):
        raise CgroupError('cannot bind cgroup generation for retirement')
    return [st.st_dev, st.st_ino, mount.value, handle.kind,
            bytes(handle.data[:handle.size]).hex()]


def _confirm_absence(record, directory):
    # kernfs permits a rename within the same parent. A missing name alone
    # cannot prove that the originally observed leaf was removed.
    name = Path(record['path']).name
    def children():
        result = {}
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.name == name:
                    raise CgroupError('retired cgroup name exists again')
                st = os.stat(entry.name, dir_fd=directory, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    identity = (st.st_dev, st.st_ino)
                    if identity == (record['dev'], record['ino']):
                        raise CgroupError('retired child cgroup was renamed')
                    result[entry.name] = identity
        return result
    if children() != children():
        raise CgroupError('retirement parent changed during observation')


@contextmanager
def _verified_location(record, *, allow_retired=False):
    path = Path(record['path'])
    if not path.is_relative_to(_installed_root()):
        raise CgroupError('recorded cgroup is outside the installed custody root')
    directory = _open_dir(path.parent)
    try:
        if 'retirement_parent' in record and record['retirement_parent'] != _directory_identity(directory):
            raise CgroupError('recorded cgroup parent was replaced')
        try:
            fd = os.open(path.name, _DIR, dir_fd=directory)
        except FileNotFoundError:
            if not (allow_retired and record.get('phase') == 'drained'
                    and 'retirement_parent' in record and 'retirement_leaf' in record):
                raise
            _check_record_privilege(None, record)
            _confirm_absence(record, directory)
            yield directory, None
            return
        try:
            _cgroup_fs(fd)
            st = os.fstat(fd)
            if ((st.st_dev, st.st_ino) != (record['dev'], record['ino'])
                    or ('retirement_leaf' in record and record['retirement_leaf'] != _directory_identity(fd))):
                raise CgroupError('recorded child cgroup was replaced')
            _check_record_privilege(fd, record)
            yield directory, fd
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def _all_pids(fd):
    pids = set(map(int, _read(fd, 'cgroup.procs').split()))
    if any(pid <= 0 for pid in pids):
        raise CgroupError('cgroup membership is outside the observer PID namespace')
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                child = os.open(entry.name, _DIR, dir_fd=fd)
                try:
                    pids.update(_all_pids(child))
                finally:
                    os.close(child)
    return pids


def _check_workload_privilege(fd):
    from .custody_setup import private_hierarchy, verify_workload_privilege, _inspect_container
    try:
        if private_hierarchy():
            verify_workload_privilege(os.geteuid(), () if fd is None else _all_pids(fd))
            return _inspect_container(os.geteuid())
    except (OSError, RuntimeError, ValueError) as exc:
        raise CgroupError(f'cannot verify container workload privilege: {exc}') from exc


def _check_record_privilege(fd, record):
    if _check_workload_privilege(fd) != record.get('container_privilege'):
        raise CgroupError('container privileged profile differs from admission')


@contextmanager
def _frozen(fd, end):
    _write(fd, 'cgroup.freeze', '1')
    try:
        while _events(fd)['frozen'] != '1':
            _pause(end)
        yield
    finally:
        _write(fd, 'cgroup.freeze', '0')


class CgroupWorkload:
    def __init__(self, record_path, record, process=None):
        self.record_path = record_path
        self._record = dict(record)
        self.process = process

    @property
    def record(self):
        return dict(self._record)

    @contextmanager
    def _operation(self, deadline):
        end = _end(deadline)
        with _locked(self.record_path, end) as parent:
            if _load(self.record_path) != self._record:
                raise CgroupError('cgroup custody record changed')
            with _verified_location(self._record, allow_retired=True) as (_directory, fd):
                if fd is None:
                    yield None, end, parent
                else:
                    with _frozen(fd, end):
                        _check_record_privilege(fd, self._record)
                        yield fd, end, parent

    def is_closed(self, *, deadline=None):
        with self._operation(deadline) as (fd, _, _parent):
            return fd is None or _events(fd)['populated'] == '0'

    def members(self, *, deadline=None):
        with self._operation(deadline) as (fd, _, _parent):
            if fd is None:
                return ()
            pids = _all_pids(fd)
            if not pids and _events(fd)['populated'] == '1':
                raise CgroupError('populated cgroup has no observable members')
            return tuple(sorted(pids))

    def member_identities(self, *, deadline=None):
        with self._operation(deadline) as (fd, end, _parent):
            if fd is None:
                return {}
            observed = {}
            for pid in _all_pids(fd):
                identity = platform.process_identity(pid, timeout=_remaining(end))
                if identity is None or f";boot:{self._record['boot']}" not in identity['birth_id']:
                    raise CgroupError('cgroup member birth identity is unavailable')
                observed[pid] = identity['birth_id']
            if set(observed) != _all_pids(fd) or (not observed and _events(fd)['populated'] == '1'):
                raise CgroupError('cgroup membership changed during observation')
            return observed

    def send_signal(self, signum, *, deadline=None):
        if signum not in (_signals.SIGTERM, _signals.SIGKILL, _signals.SIGUSR1):
            raise CgroupError('signal is outside the admitted custody set')
        with self._operation(deadline) as (fd, end, _parent), ExitStack() as stack:
            if fd is None:
                return
            pids = _all_pids(fd)
            handles = []
            for pid in pids:
                _remaining(end)
                handle = platform.pidfd_open(pid)
                stack.callback(os.close, handle)
                handles.append(handle)
            # External exits can race a freeze. Never signal a replacement PID
            # outside the frozen subtree. pidfds pin every subsequent delivery.
            if pids != _all_pids(fd) or (not pids and _events(fd)['populated'] == '1'):
                raise CgroupError('cgroup membership changed during signal binding')
            for handle in handles:
                platform.pidfd_send_signal(handle, signum)

    def kill(self, *, deadline=None):
        with self._operation(deadline) as (fd, end, _parent):
            if fd is None:
                return
            _all_pids(fd)
            _write(fd, 'cgroup.kill', '1')
            while _events(fd)['populated'] != '0':
                _pause(end)

    def close(self, *, deadline=None):
        end = _end(deadline)
        with _locked(self.record_path, end) as parent:
            self._close_locked(parent, end)

    def _close_locked(self, parent, end):
        if _load(self.record_path) != self._record:
            raise CgroupError('cgroup custody record changed')
        with _verified_location(self._record, allow_retired=True) as (directory, fd):
            if fd is not None:
                with _frozen(fd, end):
                    _check_record_privilege(fd, self._record)
                    if _events(fd)['populated'] != '0':
                        raise CgroupError('delegated cgroup descendants remain')
                    drained = {**self._record, 'phase': 'drained',
                               'retirement_parent': _directory_identity(directory),
                               'retirement_leaf': _directory_identity(fd)}
                    _persist(self.record_path, drained, parent, replace=True)
                    self._record = drained
                with os.scandir(fd) as entries:
                    if any(entry.is_dir(follow_symlinks=False) for entry in entries):
                        return
                name = Path(self._record['path']).name
                st = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if (st.st_dev, st.st_ino) != (self._record['dev'], self._record['ino']):
                    raise CgroupError('recorded child cgroup was replaced')
                os.rmdir(name, dir_fd=directory)
        # Resolve the canonical parent again immediately before consuming
        # the record, including on retries after rmdir succeeded.
        with _verified_location(self._record, allow_retired=True) as (_directory, fd):
            if fd is not None:
                raise CgroupError('retired cgroup name exists again')
            self.record_path.unlink()
            os.fsync(parent)


def recover(record_path, *, expected_pid=None, expected_birth_id=None, deadline=None):
    path = Path(record_path).absolute()
    with _locked(path, _end(deadline)):
        record = _load(path)
        if ((expected_pid is not None and expected_pid != record['pid']) or
                (expected_birth_id is not None and expected_birth_id != record['birth_id'])):
            raise CgroupError('recorded cgroup differs from requested custody root')
        with _verified_location(record, allow_retired=True):
            return CgroupWorkload(path, record)


# The isolated interpreter has no site hooks or workload-supplied environment.
# It joins the leaf itself, then waits for the observer's durable commit.
_SHIM = """import json, os, sys
control, gate, ack, config = map(int, sys.argv[1:5])
if control >= 0:
    os.write(control, b'0')
    os.close(control)
os.write(ack, b'J')
os.set_inheritable(ack, False)
if os.read(gate, 1) != b'G':
    os._exit(125)
os.close(gate)
with os.fdopen(config) as stream:
    argv, env = json.load(stream)
try:
    os.execvpe(argv[0], argv, env)
except OSError as exc:
    os.write(ack, str(exc.errno).encode())
    os._exit(126)
"""


def _ack(fd, end):
    if not select.select([fd], [], [], _remaining(end))[0]:
        raise CgroupError('timed out waiting for cgroup launch gate')
    return os.read(fd, 512)


def _launch_at(root, argv, record_path, options, end):
    if not argv or isinstance(argv, (str, bytes)) or options.get('preexec_fn') or options.get('shell') or options.get('executable'):
        raise CgroupError('unsupported delegated cgroup launch options')
    env = options.pop('env', None)
    env = os.environ if env is None else env
    argv = [os.fsdecode(arg) for arg in argv]
    child_env = {os.fsdecode(k): os.fsdecode(v) for k, v in env.items()}
    with _locked(record_path, end) as parent, ExitStack() as stack:
        if os.path.lexists(record_path):
            raise CgroupError('a cgroup custody record already exists')
        root_fd = _open_dir(root)
        stack.callback(os.close, root_fd)
        for name in ('cgroup.procs', 'cgroup.subtree_control'):
            control = os.open(name, os.O_WRONLY, dir_fd=root_fd)
            try:
                if os.fstat(control).st_uid != os.geteuid() and os.geteuid() != 0:
                    raise CgroupError('delegated cgroup controls are not observer-owned')
            finally:
                os.close(control)
        leaf = root / ('astrid-' + secrets.token_hex(16))
        os.mkdir(leaf.name, dir_fd=root_fd)
        published = False
        process = None
        try:
            leaf_fd = os.open(leaf.name, _DIR, dir_fd=root_fd)
            stack.callback(os.close, leaf_fd)
            # Check all operation controls before starting even the gated child.
            _events(leaf_fd)
            for name in ('cgroup.freeze', 'cgroup.kill'):
                os.close(os.open(name, os.O_WRONLY | os.O_NOFOLLOW, dir_fd=leaf_fd))
            outside = not _current_path().is_relative_to(root)
            procs = -1
            if not outside:
                procs = os.open('cgroup.procs', os.O_WRONLY, dir_fd=leaf_fd)
                stack.callback(os.close, procs)
            gate_read, gate_write = os.pipe()
            ack_read, ack_write = os.pipe()
            for fd in (gate_read, gate_write, ack_read):
                stack.callback(os.close, fd)
            ack_writer = stack.enter_context(os.fdopen(ack_write, 'wb', buffering=0))
            config = stack.enter_context(tempfile.TemporaryFile(mode='w+'))
            json.dump([argv, child_env], config)
            config.flush()
            config.seek(0)
            extra = (*options.pop('pass_fds', ()), *((procs,) if procs >= 0 else ()), gate_read, ack_write, config.fileno())
            options['close_fds'] = True
            shim = [sys.executable, '-I', '-S', '-c', _SHIM, *map(str, (procs, gate_read, ack_write, config.fileno()))]
            if outside:
                shim = [f'/usr/local/libexec/astrid/admit-{os.geteuid()}', leaf.name, *shim]
            process = subprocess.Popen(shim, env={}, pass_fds=extra, **options)
            # The parent must release its copy for EOF-on-exec to be observable.
            ack_writer.close()
            if _ack(ack_read, end) != b'J':
                raise CgroupError('launcher could not enter delegated cgroup')
            handle = platform.pidfd_open(process.pid)
            stack.callback(os.close, handle)
            birth = platform.process_identity(process.pid, timeout=_remaining(end))
            if birth is None or _all_pids(leaf_fd) != {process.pid} or select.select([handle], [], [], 0)[0]:
                raise CgroupError('failed to bind live gated root to delegated cgroup')
            privilege = _check_workload_privilege(leaf_fd)
            st = os.fstat(leaf_fd)
            record = dict(version=1, path=str(leaf), dev=st.st_dev, ino=st.st_ino,
                          pid=process.pid, birth_id=birth['birth_id'], boot=_boot_id())
            if privilege is not None:
                record['container_privilege'] = privilege
            _persist(record_path, record, parent)
            published = True
            if _load(record_path) != record:
                raise CgroupError('durable cgroup root binding failed verification')
            with _verified_location(record):
                os.write(gate_write, b'G')
            error = _ack(ack_read, end)
            if error:
                raise _ExecFailed(int(error), argv[0])
            return CgroupWorkload(record_path, record, process)
        except BaseException as exc:
            if process is not None:
                process.kill()
                process.wait()
            if not published:
                os.rmdir(leaf.name, dir_fd=root_fd)
            elif isinstance(exc, _ExecFailed) and _events(leaf_fd)['populated'] == '0':
                # The shim reported exec failure and was reaped. Use the same
                # recoverable retirement if interrupted while cleaning it up.
                CgroupWorkload(record_path, record)._close_locked(parent, end)
            raise


def launch(argv, *, record_path, root=None, deadline=None, **popen_options):
    """Launch a workload after binding its gated root and persisting custody."""
    try:
        current = _current_path().resolve(strict=True)
        configured = root if root is not None else os.environ.get('ASTRID_CGROUP_ROOT')
        if configured and any(re.fullmatch(r'user@\d+\.service', part)
                              for part in Path(configured).parts):
            raise CgroupError('delegation via a systemd user scope is refused')
        installed = _installed_root()
        if configured is not None and Path(configured) != installed:
            raise CgroupError('configured root differs from installed root')
        base = current if current.is_relative_to(installed) else installed
        return _launch_at(base, argv, Path(record_path).absolute(), popen_options, _end(deadline))
    except _ExecFailed as exc:
        raise exc.error from None
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise CgroupError(f'no usable delegated cgroup v2 subtree: {exc}. Run {_setup_hint()}') from exc
