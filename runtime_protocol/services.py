"""Profile-declared services; no product imports or executable discovery."""

from __future__ import annotations

import codecs
import errno
import hashlib
import json
import math
import os
import re
import select
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass, field
from pathlib import Path

from . import platform, process_binding
from .errors import ValidationError
from .logs import RotatingLog


_NAME = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_READY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z")
_RESERVED_ENV = {"PYTHONPATH", "PYTHONHOME", "ASTRID_RUNTIME_JOB_HANDLE", "ASTRID_RUNTIME_SERVICE_NAME",
    "ASTRID_RUNTIME_SERVICE_LAUNCH_ID"}
_LAUNCH_FD = "ASTRID_RUNTIME_CUSTODY_SERVICE_LAUNCH_FD"
_STARTUP_STABLE_SECONDS = 2.0
_FAST_FAILURE_LIMIT = 3
_LINUX_REGISTRATION = "pack-host-registration.json"
_REGISTRATION_KEYS = {"version", "service_name", "support_root", "runtime_instance_id",
    "runtime_service_launch_id", "pid", "process_birth_id"}


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    argv: tuple[str, ...]
    restart: str
    env: dict[str, str] = field(default_factory=dict)
    ready_file: str | None = None
    ready_timeout: float = 30.0


@dataclass(frozen=True)
class ServiceConfiguration:
    services: tuple[ServiceSpec, ...]
    python: str
    source_checkout: Path


def _string(value, *, empty=False):
    return isinstance(value, str) and (empty or bool(value)) and "\0" not in value


def parse_services(value):
    """Validate the services.json contract without a runtime jsonschema dependency."""
    def invalid(detail):
        raise ValidationError("Invalid service declaration: " + detail)

    if (not isinstance(value, dict) or set(value) != {"version", "services"}
            or type(value["version"]) is not int or value["version"] != 1):
        invalid("expected version 1 and services")
    rows = value["services"]
    if not isinstance(rows, list) or len(rows) > 32:
        invalid("services must be an array of at most 32 entries")
    names, ready_files, specs = set(), set(), []
    for row in rows:
        if (not isinstance(row, dict) or set(row) - {"name", "argv", "env", "restart", "ready"}
                or not {"name", "argv", "restart"} <= set(row)):
            invalid("unsupported or missing service fields")
        name = row["name"]
        if not isinstance(name, str) or not _NAME.fullmatch(name) or name in names:
            invalid("service names must be unique lowercase identifiers")
        names.add(name)
        argv = row["argv"]
        if not isinstance(argv, list) or not 1 <= len(argv) <= 256 or not all(_string(arg) for arg in argv):
            invalid("argv must be a nonempty array of nonempty strings")
        env = row.get("env", {})
        if (not isinstance(env, dict) or any(not isinstance(k, str) or not _ENV.fullmatch(k)
                or not _string(v, empty=True) for k, v in env.items())):
            invalid("env must contain valid names and string values")
        if any(k.upper() in _RESERVED_ENV or k.upper().startswith("ASTRID_RUNTIME_CUSTODY_") for k in env):
            invalid("env must not override Python imports or Runtime custody")
        if row["restart"] not in ("always", "on-failure"):
            invalid("restart must be always or on-failure")
        ready_file, timeout = None, 30.0
        if "ready" in row:
            ready = row["ready"]
            if (not isinstance(ready, dict) or set(ready) - {"file", "timeout_seconds"}
                    or not isinstance(ready.get("file"), str) or not _READY.fullmatch(ready["file"])):
                invalid("ready.file must name a file directly inside Runtime support")
            ready_file = ready["file"]
            # Never let a readiness hint remove Runtime-owned authority files.
            if ready_file.casefold() in {"discovery.json", "catalog.json", "instance.lock", "bootstrap.lock",
                    "runtime.log", "runtime-epoch-floor.json", "replacement.json", "process-control.json"} \
                    or ready_file.casefold().endswith("-job-cleanup.json") \
                    or ready_file.casefold().endswith("-job-cleanup.lock") or ready_file.casefold() in ready_files:
                invalid("readiness files must be unique and service-owned")
            ready_files.add(ready_file.casefold())
            timeout = ready.get("timeout_seconds", 30)
            if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 300:
                invalid("ready timeout must be finite and between 0 and 300 seconds")
        specs.append(ServiceSpec(name, tuple(argv), row["restart"], dict(env), ready_file, float(timeout)))
    return tuple(specs)


def _absolute_path(value, label):
    if not _string(value) or not Path(value).expanduser().is_absolute():
        raise ValidationError(f"Service {label} must be absolute")
    path = Path(value).expanduser()
    for part in (path, *path.parents):
        if part.is_symlink() and part not in {Path("/tmp"), Path("/var")}:
            raise ValidationError(f"Service {label} must not traverse a symlink")
    return path


def load_service_configuration(declaration, *, python, source_checkout):
    if declaration is None:
        return None
    path = _absolute_path(str(declaration), "declaration path")
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValidationError("Service declaration must be a regular file")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValidationError("Service declaration must be a regular file")
            data = handle.read(256 * 1024 + 1)
        if len(data) > 256 * 1024:
            raise ValidationError("Service declaration exceeds 256 KiB")
        specs = parse_services(json.loads(data.decode("utf-8")))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise ValidationError(f"Service declaration is missing or invalid: {path}") from exc
    source = _absolute_path(str(source_checkout), "source checkout")
    if not source.is_dir():
        raise ValidationError("Service source checkout must be an existing directory")
    # Do not resolve a venv interpreter symlink: its lexical path selects the venv.
    if not _string(python) or not Path(python).is_absolute() or not Path(python).is_file():
        raise ValidationError("Service Python must be an installed absolute interpreter")
    return ServiceConfiguration(specs, str(python), source)


# One custody frame is its JSON payload; the newline delimiter is not counted.
# Judge each frame alone: two coalesced frames may exceed it together.
_DARWIN_FRAME_LIMIT = 65536
# A frame still waiting for its newline. Never None: `null` is a complete (invalid) frame.
_INCOMPLETE = object()
_DARWIN_DETAIL = re.compile(r"Darwin foreground [A-Za-z ,.'-]{1,160}")


class _DarwinRefusal(RuntimeError):
    """A custody refusal with a fixed, redacted reason code."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class _DarwinHost:
    """One foreground attempt. Neither Popen.poll nor Popen.wait proves a reap.

    Both can translate ECHILD into returncode 0. Keep the original Popen and
    its wait lock, and record only the exact consuming waitpid transition.
    """

    def __init__(self, process):
        self.process = process
        self.pid = process.pid
        self.guard = threading.RLock()
        self.wait_guard = getattr(process, "_waitpid_lock", None)
        self.exit_code = self.handle = self.identity = None
        self.phase = "starting"
        self.task_scopes = set()
        self.pending = bytearray()
        self.log = None

    def retain(self):
        self.handle = process_binding.retain_child(self.process, reap_guard=self.guard)
        self.identity = self.handle.identity

    def diagnose(self, cause):
        """Say why an exchange stopped, from fixed codes and counts alone.

        Never echo peer bytes, paths or exception text: a free-form message is
        included only if it is one of this module's own fixed refusals.
        """
        if isinstance(cause, _DarwinRefusal):
            code = cause.code
        elif isinstance(cause, TimeoutError):
            code = "timeout"
        elif isinstance(cause, OSError):
            code = "io_error"
        else:
            code = "refused"
        line = f"Darwin custody refused: reason={code} phase={self.phase} buffered={len(self.pending)}"
        if isinstance(cause, RuntimeError) and _DARWIN_DETAIL.fullmatch(str(cause)):
            line += f' detail="{cause}"'
        if self.log is not None:
            try:
                self.log.write(line + "\n")
            except Exception:
                # A closed, full or failing log sink must never stop the rejection and cleanup that follow.
                pass
        return line

    def reject(self, cause=None):
        """Withdraw a failed exchange, never convert its exit into settlement.

        A cooperating launch must abort on disconnect, including before bind.
        Only the original guarded waiter can collect its voluntary exit. Leave
        a live or unprovable child attached to the failed item on every retry.
        """
        if cause is not None:
            self.diagnose(cause)
        self.phase = "failed"
        self.channel.close()
        if self.exit_code is None:
            try:
                self.wait(min(1.0, self.supervisor.grace))
            except (OSError, RuntimeError):
                return
        if self.handle is not None:
            self.handle.close()
        self.process.stdin.close()
        self.process.stdout.close()

    def verify_live(self):
        with self.guard:
            self.handle.verify(self.identity)
            if (self.process.pid != self.pid or self.identity["parent_pid"] != os.getpid()
                    or self.identity["uid"] != os.geteuid()
                    or os.getpgid(self.pid) != self.pid or os.getsid(self.pid) != self.pid):
                raise RuntimeError("Darwin foreground host lost its private session")
            self.handle.verify(self.identity)

    def collect_exit(self):
        process = self.process
        if self.wait_guard is None:
            raise RuntimeError("Darwin foreground host has no wait guard")
        with self.guard, self.wait_guard:
            if (platform.validate_child_reaper(process) is not self.wait_guard
                    or process.pid != self.pid or process.returncode is not None
                    or getattr(process, "_runtime_retained_wait_ownership_lost", False)
                    or self.exit_code is not None):
                raise RuntimeError("Darwin foreground host wait ownership lost")
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if not pid:
                return None
            if pid != self.pid or not (os.WIFEXITED(status) or os.WIFSIGNALED(status)):
                raise RuntimeError("Darwin foreground host wait did not settle the original child")
            self.exit_code = process.returncode = os.waitstatus_to_exitcode(status)
            return self.exit_code

    def wait(self, timeout):
        deadline = time.monotonic() + timeout
        while (code := self.collect_exit()) is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Darwin foreground host remains live")
            time.sleep(min(remaining, 0.02))
        return code

    def bind(self, supervisor, item, attempt, channel, log=None):
        self.supervisor, self.item, self.channel, self.log = supervisor, item, channel, log
        self.support, self.instance, self.attempt = supervisor.support, supervisor.runtime_instance_id, attempt
        self.registration = self.lock_id = self.nonce = None
        self.admissions, self.waits = {}, {}
        self.retain()
        self.check_owner()
        self.census({self.pid})

    def check_owner(self):
        if (self.item.darwin_host is not self or self.item.process is not self.process
                or self.item.spec.name != "pack-host" or not any(row is self.item for row in self.supervisor._services)
                or self.supervisor.runtime_instance_id != self.instance or self.supervisor.support != self.support
                or self.support.resolve(strict=True) != self.support or not self.support.is_dir()):
            raise RuntimeError("Darwin foreground host owner changed")
        if self.exit_code is None:
            self.verify_live()
        elif self.exit_code != self.process.returncode:
            raise RuntimeError("Darwin foreground host exit record changed")

    def coverage(self, expected):
        """Require complete private-group and known-lineage coverage.

        The measured parent must gate every launch and own every helper wait.
        No census can reconstruct a previously escaped, reparented descendant.
        A task scope is an explicit direct child leading its own private
        session. It cannot change groups or leave any members after its wait.
        Regular admissions must stay in the foreground host's private group.
        """
        from . import darwin_process_binding as darwin
        sample = darwin._darwin_process_records()
        rows = {r["pid"]: r for r in sample}
        known = {self.pid, *self.admissions}
        groups = {self.pid, *self.task_scopes}
        scope = {pid for pid, row in rows.items()
                 if row["pgid"] in groups or pid in known or row["parent_pid"] in known}
        if not rows or len(rows) != len(sample) or scope != expected:
            raise RuntimeError("Darwin foreground host membership is incomplete or a member survives")
        for pid in expected:
            row = rows[pid]
            leader = pid if pid in self.task_scopes else self.pid
            if (row["status"] not in (1, 2, 3, 4) or row["pgid"] != leader
                    or row["uid"] != os.geteuid() or os.getsid(pid) != leader):
                raise RuntimeError("Darwin foreground host group changed")
            if pid == self.pid:
                if darwin._public_identity(row) != self.identity:
                    raise RuntimeError("Darwin foreground leader changed")
            elif self.admissions[pid] != [row[k] for k in ("pid", "parent_pid", "start_sec", "start_usec")]:
                raise RuntimeError("Darwin foreground member changed")

    def census(self, expected):
        try:
            self.coverage(expected)
        except _DarwinRefusal:
            raise
        except RuntimeError as exc:
            raise _DarwinRefusal("census", str(exc)) from exc

    def locked_registration(self, *, removed=False):
        """Called only under generic-host.lock. Never wait for the peer here."""
        path = self.support / "generic-host.json"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            if removed and self.registration is not None:
                return
            raise
        with os.fdopen(fd, "rb") as file:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or not platform.is_owner_only(st) or st.st_uid != os.geteuid():
                raise RuntimeError("Darwin foreground registration is not private")
            raw = file.read(262145)
        if removed or len(raw) > 262144:
            raise RuntimeError("Darwin foreground registration unexpectedly present or oversized")
        record = json.loads(raw)
        expected = {"version": 2, "pid": self.pid, "process_birth_id": self.identity["birth_id"],
                    "runtime_instance_id": self.instance, "runtime_service_launch_id": self.attempt,
                    "support_root": str(self.support)}
        if (not isinstance(record, dict) or any(type(record.get(k)) is not type(v) or record[k] != v
                                               for k, v in expected.items())
                or not isinstance(record.get("boot_manifest_hash"), str)
                or not re.fullmatch("[0-9a-f]{64}", record["boot_manifest_hash"])):
            raise RuntimeError("Darwin foreground registration differs from launch")
        return (st.st_dev, st.st_ino, hashlib.sha256(raw).hexdigest())

    def check_registration(self, *, initial=None, removed=False, final=False):
        self.check_owner()
        with platform.file_lock(self.support / "generic-host.lock", blocking=False) as fd:
            st = os.fstat(fd)
            lock_id = (st.st_dev, st.st_ino)
            observed = self.locked_registration(removed=removed)
            if initial is not None:
                if self.registration is not None or observed[2] != initial:
                    raise RuntimeError("Darwin foreground registration binding differs")
                self.registration, self.lock_id = observed, lock_id
            elif (self.lock_id != lock_id or self.registration is None
                    or (not removed and self.registration != observed)):
                raise RuntimeError("Darwin foreground registration or lock changed")
            self.check_owner()
            if final:
                self.census(set())

    def send(self, command):
        self.channel.sendall(json.dumps(command, separators=(",", ":")).encode() + b"\n")

    def _frame(self):
        """Consume exactly one complete frame, or ``_INCOMPLETE`` while one is partial.

        Every protocol frame is a JSON array, so any other complete frame (``null``
        included) is refused at once and can never be skipped to reach a later one.

        The cap judges each frame alone, so a leftover frame in the buffer is
        never counted with the next, and a partial frame cannot grow past it.
        """
        end = self.pending.find(b"\n")
        if (len(self.pending) if end < 0 else end) > _DARWIN_FRAME_LIMIT:
            raise _DarwinRefusal("oversize", "Darwin foreground frame is oversized")
        if end < 0:
            return _INCOMPLETE
        line = bytes(self.pending[:end])
        del self.pending[:end + 1]
        try:
            frame = json.loads(line)
        except ValueError as exc:
            raise _DarwinRefusal("malformed_json", "Darwin foreground frame is not JSON") from exc
        if not isinstance(frame, list):
            raise _DarwinRefusal("invalid_frame", "Darwin foreground frame is not a message")
        return frame

    def receive(self, deadline):
        while (message := self._frame()) is _INCOMPLETE:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Darwin foreground exchange timed out")
            self.channel.settimeout(remaining)
            block = self.channel.recv(4096)
            if not block:
                raise _DarwinRefusal("partial_eof" if self.pending else "eof",
                    "Darwin foreground exchange closed mid-frame" if self.pending
                    else "Darwin foreground exchange closed")
            self.pending.extend(block)
        return message

    def event(self, message):
        self.check_owner()
        if not isinstance(message, list) or len(message) != 3 or message[1] != self.attempt:
            raise _DarwinRefusal("attempt_changed", "Darwin foreground attempt changed")
        kind, _, value = message
        if kind == "bind" and self.phase == "starting" and isinstance(value, str):
            self.check_registration(initial=value)
            self.phase = "running"
        elif kind in ("admit", "admit_scope") and self.phase == "running":
            if (not isinstance(value, list) or len(value) != 4 or any(type(v) is not int for v in value)
                    or value[0] <= 1 or value[0] == self.pid or value[0] in self.admissions
                    or value[1] != self.pid):
                raise _DarwinRefusal("admission", "Darwin foreground admission is not an original child")
            self.admissions[value[0]] = value
            if kind == "admit_scope":
                self.task_scopes.add(value[0])
        elif kind == "wait" and self.phase in ("running", "freezing", "draining"):
            if (not isinstance(value, list) or len(value) != 5 or any(type(v) is not int for v in value)
                    or value[0] in self.waits or self.admissions.get(value[0]) != value[:4]):
                raise _DarwinRefusal("wait_refused", "Darwin foreground wait missing or repeated")
            self.waits[value[0]] = value
        else:
            raise _DarwinRefusal("out_of_order", "Darwin foreground exchange out of order")
        self.census({self.pid} | (self.admissions.keys() - self.waits.keys()))
        self.check_owner()
        self.send(["ack", self.attempt, kind])

    def withdraw(self, grace):
        """Stop and reap a child that never bound the rendezvous.

        A child that never sent ``bind`` wrote nothing, was admitted no helper
        and was granted no custody, so there is no exchange to resume and no
        result that could be lost. Terminate its private process group and
        consume the one original wait through the same guarded reaper as every
        other attempt, exactly as the Linux drain does for a peer that never
        came up. Every admitted member is required to stay in this group, so
        the group is the whole scope and no settlement is ever recorded here.
        """
        with self.guard:
            if self.phase != "starting":
                raise RuntimeError("Darwin foreground host is not an unbound child")
            self.phase = "withdrawing"
            self.channel.close()
            self.process.stdin.close()
            for signum, timeout in ((platform.TERM, grace), (platform.KILL, max(2.0, grace))):
                try:
                    # The private group is only signalled while the retained
                    # right still names this exact live child in this session.
                    # A gone or unprovable incarnation is reaped, never signalled.
                    self.verify_live()
                except (OSError, RuntimeError):
                    pass
                else:
                    try:
                        platform.signal_tree(self.process, signum)
                    except ProcessLookupError:
                        pass
                try:
                    self.wait(max(0.1, timeout))
                except TimeoutError:
                    continue
                break
            else:
                raise RuntimeError("Darwin foreground host survived withdrawal")
            self.handle.close()
            self.phase = "withdrawn"
            return self.exit_code

    def drain(self, grace):
        """Single private exchange with the original measured foreground parent.

        No file authorizes cleanup. A timed-out consume can resume in place,
        without resending the request or accepting a second result.
        """
        if self.phase == "starting":
            # Never bound: no exchange began and no registration exists, so
            # nothing can be settled. Stop the private group and reap the
            # original child instead of refusing the whole teardown.
            return self.withdraw(grace)
        with self.guard:
            deadline = time.monotonic() + max(grace, 0.1)
            if self.phase == "running":
                self.check_registration()
                self.nonce = uuid.uuid4().hex
                self.phase = "freezing"
                self.send(["freeze", self.attempt, self.nonce, self.registration[2]])
            while self.phase == "freezing":
                reply = self.receive(deadline)
                # The host can finish a child between our last event poll
                # and freeze. Verify its wait under the original deadline
                # before requiring the seal. Admission stays closed.
                if isinstance(reply, list) and reply[:1] == ["wait"]:
                    self.event(reply)
                    continue
                sealed = ["sealed", self.attempt, self.nonce]
                # Legacy peers wait for stdin EOF. A foreground peer sharing
                # stdin with the host loop needs an explicit handoff before
                # it can remove its registration or report completion.
                self.ack_seal = reply == [*sealed, "ack"]
                if not self.ack_seal and reply != sealed:
                    raise _DarwinRefusal("wrong_reply", "Darwin foreground admission was not sealed")
                self.phase = "sealed"
            if self.phase == "sealed":
                self.check_registration()
                self.census({self.pid} | (self.admissions.keys() - self.waits.keys()))
                self.phase = "draining"
                self.process.stdin.close()
                if self.ack_seal:
                    self.send(["ack", self.attempt, "sealed"])
            while self.phase == "draining":
                message = self.receive(deadline)
                if isinstance(message, list) and message[:1] == ["wait"]:
                    self.event(message)
                    continue
                if (not isinstance(message, list) or len(message) != 5 or type(message[-1]) is not bool
                        or message[:4] != ["settled", self.attempt, self.nonce, self.registration[2]]
                        or self.admissions.keys() != self.waits.keys()):
                    raise _DarwinRefusal("wrong_reply", "Darwin foreground result is stale or lacks waits")
                self.removed = message[-1]
                self.phase = "settled"
            if self.phase == "settled":
                self.check_registration(removed=self.removed)
                self.census({self.pid})
                self.phase = "waiting"
                self.send(["exit", self.attempt, self.nonce])
            if self.phase == "waiting":
                if self.wait(max(0, deadline - time.monotonic())) != 0:
                    raise RuntimeError("Darwin foreground exit unsuccessful")
                self.phase = "reaped"
            if self.phase != "reaped":
                raise RuntimeError("Darwin foreground drain is unavailable or spent")
            self.check_registration(removed=self.removed, final=True)
            self.handle.close()
            self.channel.close()
            self.phase = "complete"


@dataclass
class _Service:
    spec: ServiceSpec
    state: str = "starting"
    last_exit: int | None = None
    restart_count: int = 0
    reason: str | None = None
    process: object = None
    thread: threading.Thread | None = None
    cleanup_identity: tuple[int | None, str | None, str] | None = None
    cleanup_drained: bool = False
    cleanup_result: tuple[int | None, float, str | None] | None = None
    darwin_host: _DarwinHost | None = None
    launch_binding: tuple[Path, str, str, object] | None = None

    @staticmethod
    def _launch_clock(value):
        keys = {"boot_id", "pidns_inode", "time_ns_inode", "clock_ticks_per_second", "boottime_offset_ns"}
        if (not isinstance(value, dict) or set(value) != keys
                or not isinstance(value["boot_id"], str)
                or not re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", value["boot_id"])
                or type(value["boottime_offset_ns"]) is not int or value["boottime_offset_ns"] != 0
                or any(type(value[k]) is not int or value[k] <= 0
                       for k in ("pidns_inode", "time_ns_inode", "clock_ticks_per_second"))):
            raise OSError("Linux service launch clock unavailable")
        return dict(value)

    def deliver_launch(self, channel, *, support, instance, attempt, reap_guard):
        """One original positive observation. It never certifies later group absence."""
        # Spend the pre-spawn binding even on refusal. A retry needs a new child.
        with reap_guard:
            binding, self.launch_binding = self.launch_binding, None
            process = self.process
        if (binding is None or binding[:3] != (support, instance, attempt)
                or process is None or binding[3] is not process):
            raise OSError("Linux service launch binding missing, changed or already spent")
        pid = process.pid
        if (self.spec.name != "pack-host" or type(pid) is not int or pid <= 1
                or not support.is_absolute() or support.resolve(strict=True) != support
                or not support.is_dir()
                or any(not isinstance(v, str) or not re.fullmatch("[0-9a-f]{32}", v)
                       for v in (instance, attempt))):
            raise OSError("Linux service launch lacks an owner or attempt")
        before = self._launch_clock(process_binding.observation_clock())
        identity = process_binding.identity(pid)
        try:
            with process_binding.retain_child(process, reap_guard=reap_guard, expected=identity) as held:
                sample = process_binding.census(include_topology=True)
                row = sample.topology.get(pid)
                ticks = row.get("start_ticks") if isinstance(row, dict) else None
                if not isinstance(ticks, str) or not ticks.isascii() or not ticks.isdecimal():
                    raise OSError("Linux service launch lacks live topology")
                scope = {"boot_id": before["boot_id"], "pidns_inode": before["pidns_inode"]}
                birth = platform.linux_birth_id(ticks, **scope)
                leader = {"pid": pid, "parent_pid": os.getpid(), "process_group": pid, "session_id": pid}
                expected = {**leader, "birth_id": birth, "uid": os.geteuid()}
                # Other rows may be unknown. Only this live, retained leader is
                # attested here. Group coverage still needs a separate census.
                if (sample.status not in ("complete", "partial") or pid in sample.unknown
                        or pid in sample.exited or pid in sample.unverified_parents
                        or sample.topology_scope != scope or self._launch_clock(sample.topology_clock) != before
                        or row != {**leader, "kind": "live", "start_ticks": ticks}
                        or identity != expected or sample.live.get(pid) != expected
                        or process_binding.identity(pid) != expected):
                    raise OSError("Linux service launch identity or private session changed")
                held.verify(expected)
                if (self.process is not process or platform.tree_exited(process)
                        or self._launch_clock(process_binding.observation_clock()) != before):
                    raise OSError("Linux service launch lost custody or clock")
                receipt = {"version": 1, "service_name": self.spec.name, "support_root": str(support),
                           "runtime_instance_id": instance, "runtime_service_launch_id": attempt,
                           "pid": pid, "process_birth_id": birth, "clock": before, "pgid": pid, "sid": pid}
                payload = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("ascii")
                if len(payload) > 16384 or channel.send(payload) != len(payload):
                    raise OSError("Linux service launch packet could not be delivered")
        except process_binding.ProcessBindingError as exc:
            raise OSError("Linux service launch lacks retained child authority") from exc


class ServiceSupervisor:
    def __init__(self, config, *, support_root, realm_root, realm_id, runtime_endpoint,
                 log_directory, initial_backoff=1.0, max_backoff=30.0, stable_seconds=60.0, grace=5.0):
        self.config = config
        self.support = Path(support_root)
        self.logs = Path(log_directory)
        self.values = {"{python}": config.python, "{source_checkout}": str(config.source_checkout),
            "{support_root}": str(support_root), "{realm_root}": str(realm_root),
            "{realm_id}": str(realm_id), "{runtime_endpoint}": str(runtime_endpoint)}
        self._refuse_foreign_support_root()
        self.initial_backoff, self.max_backoff, self.stable_seconds = initial_backoff, max_backoff, stable_seconds
        self.grace = grace
        self._stop = threading.Event()
        self._settle = threading.Lock()
        self._admission = threading.RLock()
        self._lock = threading.Lock()
        self._services = [_Service(spec) for spec in config.services]

    def _refuse_foreign_support_root(self):
        """Never start services that are bound to another workspace's data.

        A declaration may hard-code its install's data root. Started by a Runtime
        with a different ``--data-root`` it would run that install's services (and
        replace the ones the other Runtime supervises), so refuse it.
        """
        def same(value, expected, name, label):
            # The child receives the value literally: whole values are substituted
            # before this check, embedded text is not. A relative or `~` value is
            # resolved against the child's working directory, not this Runtime's.
            if not Path(value).is_absolute():
                raise ValidationError(
                    f"Service {name!r} is declared for another workspace ({label}={value}); it is not an "
                    "absolute path, so the child resolves it against its own working directory "
                    f"{self.config.source_checkout} and not this Runtime's data root. Declare services with "
                    "placeholders or generate the declaration for this data root.")
            declared = os.path.normcase(os.path.realpath(value))
            for root in expected:
                if declared == os.path.normcase(os.path.realpath(str(root))):
                    return True
                # On a case-insensitive filesystem realpath and normcase may leave
                # two spellings of one directory different (macOS does), so when
                # both exist compare the entries themselves. A symlink to another
                # folder is still a different entry and is refused.
                try:
                    if os.path.samefile(value, root):
                        return True
                except OSError:
                    continue
            return False

        data_root = self.support.parent
        for spec in self.config.services:
            for key, roots in (("ASTRID_RUNTIME_DATA_ROOT", (data_root, Path(self.values["{realm_root}"]))),
                               ("ASTRID_SUPPORT_ROOT", (self.support, data_root))):
                if key in spec.env and not same(self._substitute(spec.env[key]), roots, spec.name, key):
                    raise ValidationError(
                        f"Service {spec.name!r} is declared for another workspace ({key}={spec.env[key]}); "
                        f"this Runtime's data root is {data_root}. Declare services with placeholders "
                        "or generate the declaration for this data root.")
            for index, arg in enumerate(spec.argv):
                if arg == "--support-root" and index + 1 < len(spec.argv) and not same(
                        self._substitute(spec.argv[index + 1]), (self.support,), spec.name, "--support-root"):
                    raise ValidationError(
                        f"Service {spec.name!r} is declared for another workspace (--support-root "
                        f"{spec.argv[index + 1]}); this Runtime's support root is {self.support}.")
                if arg.startswith("--support-root="):
                    # The child receives this one argument as written: only whole
                    # argv elements are substituted, so judge the text after "=".
                    if not same(arg.split("=", 1)[1], (self.support,), spec.name, "--support-root"):
                        raise ValidationError(
                            f"Service {spec.name!r} is declared for another workspace ({arg}); "
                            f"this Runtime's support root is {self.support}.")

    def _substitute(self, value):
        return self.values.get(value, value)

    def snapshot(self):
        with self._lock:
            return [{"name": item.spec.name, "state": item.state, "last_exit": item.last_exit,
                "restart_count": item.restart_count, **({"reason": item.reason} if item.reason else {})}
                for item in self._services]

    def _update(self, item, **values):
        with self._lock:
            for name, value in values.items():
                setattr(item, name, value)

    def start(self):
        try:
            for item in self._services:
                item.thread = threading.Thread(target=self._run, args=(item,), name="service-" + item.spec.name, daemon=True)
                item.thread.start()
        except BaseException:
            self.stop()
            raise

    def begin_shutdown(self):
        # Serialize the fence with a Darwin foreground spawn or admission.
        # Never hold it while waiting for a peer or consuming a child exit.
        with self._admission:
            self._stop.set()

    def stop(self):
        self.begin_shutdown()
        deadline = time.monotonic() + self.grace * 2 + 5
        for item in self._services:
            if item.thread is not None and item.thread.ident is not None:
                item.thread.join(max(0, deadline - time.monotonic()))
        if any(item.thread is not None and item.thread.is_alive() for item in self._services):
            raise RuntimeError("Service shutdown did not complete")
        # Retain and retry a tree whose cleanup failed; never launch over it.
        for item in self._services:
            if item.process is not None:
                if sys.platform == "darwin" and item.spec.name == "pack-host":
                    with self._settle:
                        if item.process is not None:
                            self._drain_darwin(item)
                else:
                    self._drain_linux(item)
                if sys.platform == "win32" and item.cleanup_identity is not None:
                    self._update(item, cleanup_drained=True)
            if sys.platform == "win32" and item.cleanup_identity is not None and item.cleanup_drained:
                self._retry_cleanup_receipt(item)

    def _registration_path(self):
        return self.support / _LINUX_REGISTRATION

    def _read_registration(self):
        """Read the Linux pack-host launch record; refuse anything not private."""
        path = self._registration_path()
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or not platform.is_owner_only(info) \
                    or info.st_uid != os.geteuid():
                raise OSError(errno.EPERM,
                              "pack-host registration is not private; remove it to recover")
            raw = handle.read(4097)
        if len(raw) > 4096:
            raise OSError(errno.EINVAL,
                          "pack-host registration is oversized; remove it to recover")
        try:
            record = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise OSError(errno.EINVAL,
                          "pack-host registration is invalid; remove it to recover") from exc
        if (not isinstance(record, dict) or set(record) != _REGISTRATION_KEYS
                or record["version"] != 1 or record["service_name"] != "pack-host"
                or not isinstance(record["support_root"], str) or not record["support_root"]
                or type(record["pid"]) is not int or record["pid"] <= 1
                or not isinstance(record["process_birth_id"], str) or not record["process_birth_id"]
                or not isinstance(record["runtime_instance_id"], str)
                or not isinstance(record["runtime_service_launch_id"], str)):
            raise OSError(errno.EINVAL,
                          "pack-host registration is invalid; remove it to recover")
        return record

    def _registration_lock(self):
        """Serialize refuse/spawn/write/clear across instances."""
        return platform.file_lock(self.support / ".pack-host-registration.lock", blocking=True)

    def _clear_registration(self):
        """Remove the launch record; the caller holds the registration lock."""
        self._registration_path().unlink(missing_ok=True)

    def _write_registration(self, process, launch_id):
        """Publish one live Linux pack-host incarnation for a later instance."""
        identity = process_binding.identity(process.pid)
        if identity is None or not isinstance(identity.get("birth_id"), str):
            return
        record = {"version": 1, "service_name": "pack-host", "support_root": str(self.support.resolve()),
            "runtime_instance_id": self.runtime_instance_id, "runtime_service_launch_id": launch_id,
            "pid": process.pid, "process_birth_id": identity["birth_id"]}
        data = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        temp_fd, temp_name = platform.private_temporary(self.support, ".pack-host-registration.")
        temporary = Path(temp_name)
        try:
            platform.owner_only(temp_fd)
            with os.fdopen(temp_fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            platform.durable_replace(temporary, self._registration_path())
            platform.owner_only(self._registration_path())
        finally:
            temporary.unlink(missing_ok=True)

    def _refuse_linux_survivor(self):
        """Never launch a fresh pack-host over a previous instance's survivor.

        Called with the registration lock held. A corrupt or non-private record
        is refused with a clear message; a relocated record is recovered only
        once its recorded process is provably gone.
        """
        record = self._read_registration()
        if record is None:
            return
        observed = platform.process_identity(record["pid"])
        match = None if observed is None else platform.process_birth_matches(
            record["process_birth_id"], observed.get("birth_id"))
        if observed is None or match is False:
            self._clear_registration()
            return
        if match is None:
            raise OSError(errno.EEXIST, "pack-host survivor identity cannot be verified")
        if record["support_root"] != str(self.support.resolve()):
            raise OSError(errno.EEXIST,
                          "a pack-host registered for another support root is still running")
        if observed.get("uid") != os.geteuid():
            raise OSError(errno.EPERM, "pack-host survivor identity changed")
        raise OSError(errno.EEXIST, "a previous pack-host survivor is still running")

    def _refuse_darwin_survivor(self):
        """Never launch a fresh foreground host over a prior live registration."""
        path = self.support / "generic-host.json"
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or not platform.is_owner_only(info) \
                    or info.st_uid != os.geteuid():
                raise OSError(errno.EPERM, "Darwin foreground registration is not private")
            raw = handle.read(262145)
        if len(raw) > 262144:
            raise OSError(errno.EINVAL, "Darwin foreground registration is oversized")
        try:
            record = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise OSError(errno.EINVAL, "Darwin foreground registration is invalid") from exc
        if (not isinstance(record, dict) or record.get("version") != 2
                or record.get("support_root") != str(self.support.resolve())
                or type(record.get("pid")) is not int or record["pid"] <= 1
                or not isinstance(record.get("process_birth_id"), str)):
            raise OSError(errno.EINVAL, "Darwin foreground registration is invalid")
        observed = platform.process_identity(record["pid"])
        if observed is None or observed.get("birth_id") != record["process_birth_id"]:
            return
        raise OSError(errno.EEXIST, "a previous pack-host survivor is still running")

    def _linux_chain(self, pid, leader_pid, leader_birth):
        """Re-read a parent chain; return it only if it reaches the retained leader.

        Census parent edges are never kill authority. Every node is re-read on
        its own pid and birth; a gone, changed or disconnected chain is None.
        """
        chain, seen, current = [], set(), pid
        for _ in range(128):
            if current in seen:
                return None
            seen.add(current)
            row = platform.process_identity(current)
            if row is None:
                return None
            chain.append((current, row["birth_id"]))
            if current == leader_pid:
                return chain if row["birth_id"] == leader_birth else None
            current = row["parent_pid"]
            if not current:
                return None
        return None

    def _linux_descendants(self, process):
        """Snapshot the retained leader's live subtree from observed parent edges.

        Global census completeness is not required. A row matters only when it
        is, or may be, below the retained leader; unknown rows elsewhere never
        block coverage. A row whose parentage is unknown can be ignored only
        when its start ticks precede the leader's birth, so it cannot be a
        descendant. A pid the census never observed is re-read instead: only a
        live pid whose ancestry stays unreadable refuses the drain.
        """
        leader_pid = process.pid
        leader = platform.process_identity(leader_pid)
        if leader is None or not isinstance(leader.get("birth_id"), str):
            # The leader has already exited: its children were reparented at
            # exit, so no retained subtree is observable by parent edges. The
            # group itself is still handled by the normal stop_tree path.
            return {}
        leader_birth = leader["birth_id"]
        sample = process_binding.census(include_topology=True)
        rows = {}
        for pid, row in sample.live.items():
            rows[pid] = dict(row)
        for pid, topology in sample.topology.items():
            row = rows.setdefault(pid, {"pid": pid})
            row["parent_pid"] = topology["parent_pid"]
            row["start_ticks"] = topology["start_ticks"]
            row["kind"] = topology["kind"]
        leader_ticks = rows.get(leader_pid, {}).get("start_ticks")
        if leader_ticks is None:
            try:
                leader_ticks = process_binding.birth_ticks(leader_pid)
            except OSError:
                leader_ticks = None
        children = {}
        for pid, row in rows.items():
            parent = row.get("parent_pid")
            if parent is not None:
                children.setdefault(parent, set()).add(pid)
        found = {}
        stack = [leader_pid]
        while stack:
            for pid in children.get(stack.pop(), ()):
                if pid not in found:
                    found[pid] = rows[pid]
                    stack.append(pid)
        descendants = {}
        for pid in found:
            identity = platform.process_identity(pid)
            if identity is None:
                continue  # Already gone or an unreaped zombie: nothing to signal.
            chain = self._linux_chain(pid, leader_pid, leader_birth)
            if chain is None:
                raise RuntimeError("Service descendant parentage changed during coverage")
            # Keep the full pidfd-checked identity: signal_process compares
            # pid, uid and birth, never a bare pid.
            descendants[pid] = {**identity, "chain": chain}

        def parentage_known(pid):
            seen = set()
            while True:
                row = rows.get(pid)
                if row is None or row.get("parent_pid") is None:
                    return False
                parent = row["parent_pid"]
                if parent == 0 or parent == leader_pid:
                    return True
                if parent in seen:
                    return False
                seen.add(parent)
                pid = parent

        opaque = set(sample.unknown) | {pid for pid in rows if pid not in found}
        for pid in sorted(opaque):
            if pid in found or parentage_known(pid):
                continue
            row = rows.get(pid)
            if row is None:
                # The census never observed this pid: it appeared, vanished or
                # changed during the sample. Judge it on a fresh read, not on
                # the sample's race note or on /proc still holding an exiting
                # incarnation. A gone pid is not a live descendant; a readable
                # chain to the retained leader is one.
                covered = self._fresh_descendant(pid, leader_pid, leader_birth)
                if covered is not None:
                    identity, chain = covered
                    descendants[pid] = {**identity, "chain": chain}
                continue
            if row.get("parent_pid") in sample.unknown:
                # The census itself marked this parent unknown: it appeared,
                # vanished or changed during the sample, so the edge is a race
                # note, not evidence of an uncovered descendant. Re-read the
                # child's real chain instead of refusing on its birth order.
                covered = self._fresh_descendant(pid, leader_pid, leader_birth)
                if covered is not None:
                    identity, chain = covered
                    descendants[pid] = {**identity, "chain": chain}
                continue
            ticks = row.get("start_ticks")
            if ticks is None:
                try:
                    ticks = process_binding.birth_ticks(pid)
                except OSError:
                    ticks = None
            if ticks is None:
                if not os.path.exists(f"/proc/{pid}"):
                    continue  # The row vanished: it is not a live descendant.
                raise RuntimeError(
                    "Service tree coverage is ambiguous: a process may be an uncovered descendant")
            if leader_ticks is not None and int(ticks) < int(leader_ticks):
                continue  # Born before the leader: cannot be its descendant.
            raise RuntimeError(
                "Service tree coverage is ambiguous: a process may be an uncovered descendant")
        return descendants

    def _fresh_descendant(self, pid, leader_pid, leader_birth):
        """Classify a pid the census cannot place on a fresh /proc read.

        Returns (identity, chain) only for a live pid whose re-read chain
        reaches the retained leader; None for a pid that is gone or whose
        ancestry reaches init or a gone ancestor, which a live descendant of a
        live leader cannot do. Only a live pid whose ancestry stays unreadable
        across the retries is ambiguous.
        """
        unreadable = None
        for _ in range(3):
            try:
                identity = platform.process_identity(pid)
                if identity is None:
                    return None
                chain = self._linux_chain(pid, leader_pid, leader_birth)
            except OSError as exc:
                unreadable = exc
                time.sleep(0.02)
                continue
            return (identity, chain) if chain is not None else None
        raise RuntimeError(
            "Service tree coverage is ambiguous: a process may be an uncovered descendant"
        ) from unreadable

    @staticmethod
    def _descendant_alive(expected):
        """True only for the same live pid and birth; a zombie or recycle is gone."""
        try:
            observed = platform.process_identity(expected["pid"])
        except OSError:
            return True  # An unknown observation cannot prove the descendant gone.
        return observed is not None and observed.get("birth_id") == expected["birth_id"]

    def _cover_linux_descendants(self, process, descendants):
        """Kill and prove the exit of every snapshotted descendant, group or not.

        The snapshot's parent chains were re-read against the retained leader
        immediately before the normal TERM path. At signal time only the same
        pid and birth may be signalled; a recycled or vanished incarnation is
        not ours and is never signalled.
        """
        leader_birth = next(iter(descendants.values()))["chain"][-1][1] if descendants else None
        for _ in range(4):
            remaining = [row for row in descendants.values() if self._descendant_alive(row)]
            if not remaining:
                return
            # If the retained leader is still live, re-verify the whole chain
            # now. A mismatch is not ours and is never signalled.
            try:
                leader = platform.process_identity(process.pid)
            except OSError:
                leader = None
            leader_live = leader is not None and leader.get("birth_id") == leader_birth
            for expected in remaining:
                if leader_live and self._linux_chain(
                        expected["pid"], process.pid, leader_birth) != expected["chain"]:
                    continue
                try:
                    platform.signal_process(expected, platform.KILL)
                except ProcessLookupError:
                    continue
                except OSError as exc:
                    if "incarnation changed" not in str(exc):
                        raise
                    # A zombie between observation and signal is already gone.
                    if self._descendant_alive(expected):
                        raise
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if not any(self._descendant_alive(row) for row in descendants.values()):
                    return
                time.sleep(0.02)
        if any(self._descendant_alive(row) for row in descendants.values()):
            raise RuntimeError("Service tree retains an uncovered descendant")

    @staticmethod
    def _darwin_descendant_alive(expected):
        """True only for the same live, unreaped Darwin incarnation.

        A zombie awaiting its parent's reap is gone. An unreadable observation
        cannot prove absence and keeps the target under suspicion.
        """
        from . import darwin_process_binding as darwin
        try:
            row = darwin.read_process_info(expected["pid"], include_exit=True)
        except OSError:
            return True
        if row is None or row["status"] not in {1, 2, 3, 4}:
            return False
        return (row["uid"] == expected["uid"]
                and row["start_sec"] == expected.get("start_sec", row["start_sec"])
                and row["start_usec"] == expected.get("start_usec", row["start_usec"]))

    def _cover_darwin_descendants(self, owner):
        """Kill and prove the exit of every observed Darwin subtree member.

        Only the same pid and birth may be signalled, and only through the
        retained Mach task captured for that incarnation. A failed listing, a
        refused signal or a surviving target fails closed; nothing here turns a
        cleanup failure into a silent rejection.
        """
        from . import darwin_process_binding as darwin
        swept = {}
        # The leader stays unreaped while its subtree is chosen and signalled, and the
        # census row of its pid must still be this owner's identity: a reaped or recycled
        # pid names someone else's children, which are never ours to kill.
        with owner.guard:
            if owner.exit_code is not None:
                return
            rows = darwin._darwin_process_records()
            root = next((row for row in rows if row["pid"] == owner.pid), None)
            if root is None or darwin._public_identity(root) != owner.identity:
                return
            children = {}
            for row in rows:
                children.setdefault(row["parent_pid"], []).append(row)
            found = {}
            stack = [owner.pid]
            while stack:
                for row in children.get(stack.pop(), ()):
                    if row["pid"] not in found:
                        found[row["pid"]] = row
                        stack.append(row["pid"])
            for pid, row in found.items():
                expected = {"pid": pid, "uid": row["uid"],
                            "birth_id": darwin._ps_lstart_birth(row["start_sec"]),
                            "start_sec": row["start_sec"], "start_usec": row["start_usec"]}
                if self._darwin_descendant_alive(expected):
                    swept[pid] = expected
            for pid, expected in swept.items():
                darwin.kill_observed(pid, expected)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if not any(self._darwin_descendant_alive(expected) for expected in swept.values()):
                return
            time.sleep(0.02)
        if any(self._darwin_descendant_alive(expected) for expected in swept.values()):
            raise RuntimeError("Service tree retains an uncovered descendant")

    def _drain_linux(self, item):
        process = item.process
        if process is None:
            return
        pack_host = item.spec.name == "pack-host"
        descendants = None
        if sys.platform == "linux" and isinstance(process, subprocess.Popen):
            if process.returncode is not None:
                # An external waitpid or poll consumed the only group authority.
                raise RuntimeError("Service shutdown lost the sole wait on its process group")
            try:
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError as exc:
                raise RuntimeError(
                    "Service shutdown lost the sole wait on its process group") from exc
            if pack_host:
                # Snapshot and chain-verify while the retained leader is live.
                descendants = self._linux_descendants(process)
        platform.stop_tree(process, grace=self.grace, stop_channel=True)
        if pack_host and descendants:
            # Only now, after the normal TERM and grace, kill what remains.
            self._cover_linux_descendants(process, descendants)
        self._remove_ready(item.spec)
        if pack_host:
            with self._registration_lock():
                self._clear_registration()
        self._update(item, process=None, last_exit=getattr(process, "returncode", None))

    def _retry_cleanup_receipt(self, item):
        identity = item.cleanup_identity
        if identity is None:
            return
        if not item.cleanup_drained:
            if item.process is None:
                raise RuntimeError("Service cleanup has no confirmed job drain")
            platform.stop_tree(item.process, grace=self.grace, stop_channel=True)
            self._update(item, process=None, last_exit=item.process.returncode, cleanup_drained=True)
        self._record_service_cleanup(item.spec.name, *identity)
        self._update(item, cleanup_identity=None, cleanup_drained=False, cleanup_result=None)

    def _environment(self, spec, *, launch_id=None, launch_fd=None):
        env = {k: v for k, v in os.environ.items() if k.upper() not in _RESERVED_ENV
            and not k.upper().startswith("ASTRID_RUNTIME_CUSTODY_")}
        scripts = str(Path(self.config.python).parent)
        env["PATH"] = scripts + os.pathsep + env.get("PATH", "")
        env["VIRTUAL_ENV"] = str(Path(scripts).parent)
        env.update({k: self._substitute(v) for k, v in spec.env.items()})
        env["ASTRID_RUNTIME_SERVICE_NAME"] = spec.name
        if sys.platform in ("linux", "darwin") and launch_fd is not None:
            env[_LAUNCH_FD] = str(launch_fd)
        if launch_id is not None and (sys.platform == "win32" or launch_fd is not None):
            env["ASTRID_RUNTIME_SERVICE_LAUNCH_ID"] = launch_id
        if sys.platform == "win32" and "HOME" not in env and env.get("USERPROFILE"):
            env["HOME"] = env["USERPROFILE"]
        return env

    def _ready_path(self, spec):
        return self.support / spec.ready_file if spec.ready_file else None

    def _remove_ready(self, spec):
        path = self._ready_path(spec)
        if path is not None:
            path.unlink(missing_ok=True)

    @staticmethod
    def _pipe_log(pipe, log, errors):
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            while chunk := pipe.read1(64 * 1024):
                log.write(decoder.decode(chunk))
            log.write(decoder.decode(b"", final=True))
        except (OSError, ValueError):
            errors.set()
        finally:
            pipe.close()

    def _drain_darwin(self, item):
        owner = item.darwin_host
        if owner is None:
            raise RuntimeError("Darwin foreground host has no original owner")
        try:
            owner.drain(self.grace)
        except (TimeoutError, BlockingIOError) as exc:
            owner.diagnose(exc)
            raise
        except BaseException as exc:
            # Say why before the sweep, which can itself fail or take a while.
            owner.diagnose(exc)
            try:
                self._cover_darwin_descendants(owner)
            finally:
                owner.reject()
                # The sweep is the last chance to fence a late marker writer.
                self._remove_ready(item.spec)
            raise
        self._remove_ready(item.spec)
        self._update(item, process=None, last_exit=owner.exit_code, darwin_host=None)

    def _attempt(self, item, log):
        spec = item.spec
        if sys.platform == "darwin" and spec.name == "pack-host" and item.process is not None:
            raise RuntimeError("Darwin foreground attempt is not settled")
        self._remove_ready(spec)
        if self._stop.is_set():
            return None, 0.0, "stopped"
        argv = [self._substitute(arg) for arg in spec.argv]
        linux_host = sys.platform == "linux" and spec.name == "pack-host"
        darwin_host = sys.platform == "darwin" and spec.name == "pack-host"
        launch_id = uuid.uuid4().hex if sys.platform == "win32" or linux_host or darwin_host else None
        sender = receiver = binding = None
        if linux_host or darwin_host:
            instance = getattr(self, "runtime_instance_id", None)
            if not isinstance(instance, str) or not re.fullmatch("[0-9a-f]{32}", instance):
                raise OSError("Linux service launch requires the Runtime instance" if linux_host else
                              "Darwin service launch requires the Runtime instance")
            if linux_host:
                binding = (self.support, instance, launch_id)
                sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            else:
                sender, receiver = socket.socketpair()
        process = None
        reader = None
        try:
            with ExitStack() as stack:
                if linux_host:
                    # Serialize refuse -> spawn -> registration write across instances.
                    stack.enter_context(self._registration_lock())
                    self._refuse_linux_survivor()
                if darwin_host:
                    self._refuse_darwin_survivor()
                try:
                    with self._admission if (darwin_host or linux_host) else nullcontext():
                        if self._stop.is_set():
                            if sender is not None:
                                sender.close()
                            return None, 0.0, "stopped"
                        process = platform.spawn_tree(argv, hidden=True, cwd=self.config.source_checkout,
                            env=self._environment(spec, launch_id=launch_id, launch_fd=receiver.fileno() if receiver else None),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, close_fds=True,
                            **({"linux_service_channel": receiver} if linux_host else
                               {"pass_fds": (receiver.fileno(),)} if darwin_host else {}))
                except BaseException:
                    if sender is not None:
                        sender.close()
                    raise
                finally:
                    if receiver is not None:
                        receiver.close()
                process_identity = None
                if sys.platform == "win32":
                    try:
                        observed = platform.process_identity(process.pid)
                        if observed and observed.get("pid") == process.pid and isinstance(observed.get("birth_id"), str):
                            process_identity = (process.pid, observed["birth_id"], launch_id)
                    except OSError:
                        pass
                self._update(item, process=process, launch_binding=(*binding, process) if binding else None)
                if sys.platform == "win32":
                    self._update(item, cleanup_identity=process_identity or (None, None, launch_id))
                if process_identity is not None:
                    self._update(item, cleanup_identity=process_identity)
                if darwin_host:
                    owner = _DarwinHost(process)
                    self._update(item, darwin_host=owner)
                    try:
                        owner.bind(self, item, launch_id, sender, log)
                    except BaseException as exc:
                        owner.reject(exc)
                        raise
                if linux_host:
                    # Record the spawn before the launch acknowledgement, so an
                    # owner killed after the ack cannot leave an unregistered
                    # survivor. The lock is held across this whole sequence.
                    self._write_registration(process, launch_id)
                    with sender:
                        item.deliver_launch(sender, support=self.support,
                            instance=self.runtime_instance_id, attempt=launch_id, reap_guard=self._lock)
            log_errors = threading.Event()
            reader = threading.Thread(target=self._pipe_log, args=(process.stdout, log, log_errors), name="log-" + spec.name, daemon=True)
            started, running_since, reason = time.monotonic(), None, None
            ready_path = self._ready_path(spec)
            reader.start()
            while not self._stop.is_set():
                if log_errors.is_set():
                    reason = "log_failed"
                    break
                if darwin_host and (owner.pending or select.select([sender], [], [], 0)[0]):
                    try:
                        message = owner.receive(time.monotonic() + self.grace)
                        with self._admission:
                            if self._stop.is_set() and message[:1] in (["admit"], ["admit_scope"]):
                                raise RuntimeError("Darwin foreground admission is closed")
                            owner.event(message)
                    except BaseException as exc:
                        owner.reject(exc)
                        raise
                with owner.guard if darwin_host else nullcontext():
                    if platform.tree_exited(process):
                        break
                current = time.monotonic()
                ready = ready_path is not None and ready_path.is_file() and not ready_path.is_symlink()
                bound = not darwin_host or owner.phase == "running"
                if running_since is None and bound and (ready or (
                        ready_path is None and current - started >= _STARTUP_STABLE_SECONDS)):
                    running_since = current if ready else started
                    self._update(item, state="running")
                if ready_path is not None and running_since is None and current - started >= spec.ready_timeout:
                    reason = "readiness_timeout"
                    break
                self._stop.wait(0.1)
        finally:
            ended = time.monotonic()
            try:
                if darwin_host:
                    if item.darwin_host is not None and item.darwin_host.phase != "failed":
                        self._drain_darwin(item)
                else:
                    self._drain_linux(item)
                    if sys.platform == "win32":
                        self._update(item, cleanup_drained=(item.cleanup_identity is not None))
                if reader is not None and reader.ident is not None:
                    reader.join(2.0)
                    if reader.is_alive():
                        raise RuntimeError("Service log pipe did not close after tree shutdown")
                elif process is not None:
                    process.stdout.close()
            finally:
                self._remove_ready(spec)
        stable_for = ended - running_since if running_since is not None else 0.0
        if sys.platform == "win32" and item.cleanup_identity is not None:
            outcome = (process.returncode, stable_for, reason)
            self._update(item, cleanup_result=outcome)
            self._retry_cleanup_receipt(item)
        return process.returncode, stable_for, reason

    def _record_service_cleanup(self, service_name, pid, process_birth_id, launch_id):
        """Publish proof only after stop_tree has confirmed the Windows Job drained."""
        if (not isinstance(service_name, str) or not _NAME.fullmatch(service_name)
                or ((pid is None) != (process_birth_id is None))
                or (pid is not None and (type(pid) is not int or pid <= 0 or not isinstance(process_birth_id, str)
                    or not process_birth_id))
                or not isinstance(launch_id, str) or not re.fullmatch(r"[0-9a-f]{32}", launch_id)):
            raise ValueError("invalid service cleanup identity")
        self.support.mkdir(parents=True, exist_ok=True)
        support_root = str(self.support.resolve())
        receipt = self.support / f"{service_name}-job-cleanup.json"
        lock_path = self.support / f".{service_name}-job-cleanup.lock"
        if lock_path.is_symlink() or receipt.is_symlink():
            raise OSError(errno.ELOOP, "service cleanup authority must not be a symlink")
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            platform.owner_only(descriptor)
            platform.lock_file(descriptor)
            if receipt.exists():
                info = receipt.lstat()
                if not stat.S_ISREG(info.st_mode) or receipt.is_symlink():
                    raise OSError(errno.EINVAL, "service cleanup receipt must be a regular file")
                if sys.platform != "win32" and not platform.is_owner_only(info):
                    raise OSError(errno.EPERM, "service cleanup receipt must be owner-only")
                raw = platform.read_private_file(receipt)
                value = json.loads(raw.decode("utf-8"))
                if (not isinstance(value, dict) or set(value) != {"version", "service_name", "support_root", "receipts"}
                        or type(value.get("version")) is not int or value.get("version") != 1
                        or value.get("service_name") != service_name
                        or value.get("support_root") != support_root or not isinstance(value.get("receipts"), list)):
                    raise OSError(errno.EINVAL, "pack-host cleanup receipt has an unsupported schema")
                entries = value["receipts"]
                for entry in entries:
                    if (not isinstance(entry, dict) or set(entry) != {"pid", "process_birth_id", "runtime_service_launch_id", "job_drained"}
                            or ((entry.get("pid") is None) != (entry.get("process_birth_id") is None))
                            or (entry.get("pid") is not None and (type(entry["pid"]) is not int or entry["pid"] <= 0
                                or not isinstance(entry.get("process_birth_id"), str)))
                            or not isinstance(entry.get("runtime_service_launch_id"), str)
                            or not re.fullmatch(r"[0-9a-f]{32}", entry["runtime_service_launch_id"])
                            or entry.get("job_drained") is not True):
                        raise OSError(errno.EINVAL, "service cleanup receipt contains an invalid entry")
            else:
                entries = []
            new_entry = {"pid": pid, "process_birth_id": process_birth_id,
                "runtime_service_launch_id": launch_id, "job_drained": True}
            if not any(entry["runtime_service_launch_id"] == launch_id for entry in entries):
                entries = entries[-63:]
                entries.append(new_entry)
            data = json.dumps({"version": 1, "service_name": service_name, "support_root": support_root,
                "receipts": entries}, sort_keys=True, separators=(",", ":")).encode("utf-8")
            temp_fd, temp_name = platform.private_temporary(self.support, f".{service_name}-job-cleanup.")
            temporary = Path(temp_name)
            try:
                platform.owner_only(temp_fd)
                with os.fdopen(temp_fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                platform.durable_replace(temporary, receipt)
                platform.owner_only(receipt)
            finally:
                temporary.unlink(missing_ok=True)
        finally:
            platform.unlock_file(descriptor)
            os.close(descriptor)

    def _run(self, item):
        delay = self.initial_backoff
        fast_failures = 0
        pending_cleanup_result = None
        try:
            with RotatingLog(self.logs / ("service-" + item.spec.name + ".log")) as log:
                while not self._stop.is_set():
                    self._update(item, state="starting")
                    if sys.platform == "win32" and item.cleanup_identity is not None:
                        if pending_cleanup_result is None:
                            pending_cleanup_result = item.cleanup_result
                        try:
                            self._retry_cleanup_receipt(item)
                        except OSError:
                            self._update(item, state="failed", reason="cleanup_failed")
                            if self._stop.wait(delay):
                                break
                            self._update(item, restart_count=item.restart_count + 1)
                            delay = min(self.max_backoff, delay * 2)
                            continue
                        if pending_cleanup_result is not None:
                            code, stable_for, reason = pending_cleanup_result
                            pending_cleanup_result = None
                            if item.spec.restart == "on-failure" and code == 0 and reason is None:
                                self._update(item, state="failed", reason="exited")
                                break
                    try:
                        code, stable_for, reason = self._attempt(item, log)
                    except OSError as exc:
                        if item.cleanup_identity is not None:
                            code, stable_for, reason = item.last_exit, 0.0, "cleanup_failed"
                            if item.cleanup_drained and item.cleanup_result is not None:
                                pending_cleanup_result = item.cleanup_result
                        elif item.process is not None:
                            raise
                        else:
                            # Never loop on a corrupt or non-private registration
                            # without saying why.
                            log.write(f"Service launch refused: {exc}\n")
                            code, stable_for, reason = None, 0.0, "launch_failed"
                    if self._stop.is_set():
                        break
                    if item.spec.restart == "on-failure" and code == 0 and reason is None:
                        self._update(item, state="failed", reason="exited")
                        break
                    if stable_for < _STARTUP_STABLE_SECONDS:
                        fast_failures += 1
                    else:
                        fast_failures = 0
                    if stable_for >= self.stable_seconds:
                        delay = self.initial_backoff
                    failed_fast = fast_failures >= _FAST_FAILURE_LIMIT
                    self._update(item, state="failed" if failed_fast else "restarting",
                        reason=reason or "exited")
                    log.write(f"Service exited ({code}); retrying in {delay:g}s ({reason or 'exited'}).\n")
                    if self._stop.wait(delay):
                        break
                    self._update(item, restart_count=item.restart_count + 1)
                    delay = min(self.max_backoff, delay * 2)
        except Exception:
            self._update(item, state="failed", reason="cleanup_failed" if item.cleanup_identity is not None
                or item.process is not None else "supervisor_failed")
