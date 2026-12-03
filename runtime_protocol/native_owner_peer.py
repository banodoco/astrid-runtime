"""Linux Runtime owner rendezvous; the address selects a peer, not authority.

Only the daemon itself creates its listening socket. A controller authenticates
the original kernel peer against its selected full process identity and retains
the native reference independently of the connection. There is no server-side
RPC, request payload, or process signal.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import subprocess
import threading

from . import process_binding


class OwnerPeerAbsent(process_binding.ProcessBindingError):
    """Nothing listens at the owner's rendezvous address.

    A Release 15 (or earlier) Runtime owner never binds this listener, but
    neither does a damaged or foreign one. This is not authority and does not
    identify a Release 15 owner; see retain_legacy_service_owner.
    """


def _address(instance_id: str) -> bytes:
    if not isinstance(instance_id, str) or not instance_id:
        raise process_binding.ProcessBindingError("native Runtime owner instance is unavailable")
    # Abstract Linux names need no durable file and cannot leave stale socket
    # paths. A collision is a refusal, never authority to act on another peer.
    return b"\0astrid-runtime-owner-" + hashlib.sha256(instance_id.encode("utf-8")).hexdigest().encode("ascii")


class OwnerPeerListener:
    """A daemon-created listening socket, never inherited from a launcher."""
    def __init__(self, instance_id: str):
        self._closed = threading.Event()
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self._socket.settimeout(0.2)
            self._socket.bind(_address(instance_id))
            self._socket.listen(16)
            self._thread = threading.Thread(target=self._serve, name="runtime-owner-peer", daemon=True)
            self._thread.start()
        except BaseException:
            self._socket.close()
            raise

    def _serve(self):
        while not self._closed.is_set():
            try:
                connection, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            # The controller's endpoint retains the listening peer's kernel
            # identity; closing this accepted endpoint transfers no authority.
            connection.close()

    def close(self):
        self._closed.set()
        self._socket.close()
        self._thread.join(timeout=2.0)
        if self._thread.is_alive():
            raise process_binding.ProcessBindingError("native Runtime owner listener did not close")


def retain_owner_peer(instance_id: str, *, expected):
    """Retain the actual daemon-origin peer; a missing channel is never authority.

    An unbound rendezvous raises OwnerPeerAbsent, which callers may only use
    to select retain_legacy_service_owner and its separate ownership proof.
    """
    handle = None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(2.0)
            try:
                connection.connect(_address(instance_id))
            except (ConnectionRefusedError, FileNotFoundError) as exc:
                # Only an unbound name; any listener that answers must still
                # prove it is the selected daemon below, with no fallback.
                raise OwnerPeerAbsent(
                    f"native Linux Runtime owner authority unavailable: {exc}"
                ) from exc
            handle = process_binding.retain_peer(connection, expected=expected)
            # An older kernel's peercred-only result is diagnostic, not custody.
            handle.verify(expected)
        return handle
    except OwnerPeerAbsent:
        raise
    except (OSError, process_binding.ProcessBindingError) as exc:
        if handle is not None:
            handle.close()
        raise process_binding.ProcessBindingError(
            f"native Linux Runtime owner authority unavailable: {exc}"
        ) from exc
    except BaseException:
        if handle is not None:
            handle.close()
        raise


_SYSTEMD_ACTIVE_STATES = frozenset({"active", "reloading", "deactivating"})


def _control_group_from_record(record: str) -> str:
    """The one systemd unit path in a ``/proc/<pid>/cgroup`` record, else refuse.

    The unified (``0::``) path wins; a hybrid host's ``name=systemd`` path is
    used only when the unified one is absent or the bare root, as inside a
    cgroup namespace. Anything else names no single unit.
    """
    lines = record.splitlines()
    unified = [line.split("::", 1)[1] for line in lines if line.startswith("0::")]
    named = [line.split(":", 2)[2] for line in lines if line.count(":") >= 2 and line.split(":", 2)[1] == "name=systemd"]
    # systemd mirrors one unit path into each hierarchy it manages.
    paths = unified if unified and unified != ["/"] else named
    if len(paths) != 1 or not paths[0].startswith("/") or paths[0] == "/":
        raise process_binding.ProcessBindingError("its control group is not a single systemd hierarchy")
    return paths[0]


def _service_control_group(pid: int) -> str:
    """The cgroup path the kernel reports for ``pid`` (unified, else the name=systemd one)."""
    try:
        record = Path(f"/proc/{int(pid)}/cgroup").read_text(encoding="utf-8")
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise process_binding.ProcessBindingError(f"its control group is unreadable: {exc}") from exc
    return _control_group_from_record(record)


# The only owner the legacy handoff below may ever stop: the unmanaged
# Linux service a Release 15 installer launches. That installer stamps
# ASTRID_INSTALL_RELEASE=15 into the unit's environment; the daemon captures
# it at startup, records it in its discovery file and serves it from health.
RELEASE_15_OWNER_IDENTITY = {"release": 15, "managed_by": None}
_STARTUP_STAMP = ("ASTRID_INSTALL_RELEASE", "ASTRID_INSTALL_MANAGED_BY")


def process_startup_identity(pid: int) -> dict[str, object]:
    """The installer stamp in the kernel's copy of ``pid``'s initial environment."""
    from .startup_identity import capture_startup_identity
    try:
        raw = Path(f"/proc/{int(pid)}/environ").read_bytes()
    except (OSError, ValueError) as exc:
        raise process_binding.ProcessBindingError(f"its startup environment is unreadable: {exc}") from exc
    stamp = {}
    for item in raw.split(b"\0"):
        name, separator, value = item.partition(b"=")
        key = name.decode("ascii", "replace")
        if separator and key in _STARTUP_STAMP:
            if key in stamp:
                raise process_binding.ProcessBindingError(f"its startup environment repeats {key}")
            stamp[key] = value.decode("utf-8", "replace")
    if "ASTRID_INSTALL_RELEASE" not in stamp:
        raise process_binding.ProcessBindingError("its startup environment carries no installed release")
    try:
        return capture_startup_identity(environ=stamp)
    except ValueError as exc:
        raise process_binding.ProcessBindingError(f"its startup environment is malformed: {exc}") from exc


def systemd_user_service_main(pid: int) -> dict[str, object]:
    """This user's own systemd manager's record that ``pid`` is a unit's main process.

    The kernel names the unit (its cgroup); the manager that launched,
    supervises and reaps it must report this exact PID as that unit's
    MainPID, with the same control group, while the unit is running.
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise process_binding.ProcessBindingError("its PID is invalid")
    control_group = _service_control_group(pid)
    parts = control_group.split("/")
    manager = f"user@{os.getuid()}.service"
    unit = parts[-1]
    if manager not in parts[:-1] or not unit.endswith(".service") or unit == manager:
        raise process_binding.ProcessBindingError(
            f"it is not the main process of this user's systemd service (control group {control_group})"
        )
    try:
        shown = subprocess.run(
            ["systemctl", "--user", "show", unit, "--property=MainPID",
             "--property=ControlGroup", "--property=ActiveState", "--property=LoadState"],
            check=True, capture_output=True, text=True, timeout=10,
            stdin=subprocess.DEVNULL,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise process_binding.ProcessBindingError(f"systemd could not describe {unit}: {exc}") from exc
    fields = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    try:
        main_pid = int(fields.get("MainPID") or 0)
    except ValueError as exc:
        raise process_binding.ProcessBindingError(f"systemd reported a malformed MainPID for {unit}") from exc
    if (fields.get("LoadState") != "loaded" or fields.get("ActiveState") not in _SYSTEMD_ACTIVE_STATES
            or fields.get("ControlGroup") != control_group or main_pid != pid):
        raise process_binding.ProcessBindingError(
            f"systemd does not report it as the running main process of {unit} "
            f"(MainPID={main_pid}, ActiveState={fields.get('ActiveState')})"
        )
    return {"unit": unit, "control_group": control_group, "main_pid": pid}


def retain_legacy_service_owner(absent: OwnerPeerAbsent, *, expected, recorded_identity, attest=None):
    """Retain a positively identified Release 15 owner, which serves no rendezvous.

    ``recorded_identity`` is the startup identity the selected owner itself
    recorded in its discovery file and serves from health, agreeing. Unless it
    is exactly a Release 15 install's, ``absent`` is re-raised unchanged: a
    missing rendezvous alone never selects this path. For a Release 15 owner,
    the user's systemd manager must attest the exact PID as a running unit's
    main process, and the kernel's copy of that process's initial environment
    must carry the same Release 15 stamp. Both are read before and again after
    the pidfd is held. Release 15 stopped its own owner with a birth-checked
    pidfd after the caller's identity fences; those fences still run.
    """
    if not isinstance(absent, OwnerPeerAbsent):
        raise process_binding.ProcessBindingError("native Linux Runtime owner authority unavailable")
    if recorded_identity != RELEASE_15_OWNER_IDENTITY:
        raise absent
    service = attest if attest is not None else systemd_user_service_main

    def release_15_service_main(pid):
        record = service(pid)
        stamp = process_startup_identity(pid)
        if stamp != RELEASE_15_OWNER_IDENTITY:
            raise process_binding.ProcessBindingError(
                f"its startup environment is not a Release 15 install's (release={stamp.get('release')}, "
                f"managed_by={stamp.get('managed_by')})"
            )
        return {**record, "startup_identity": stamp}

    try:
        return process_binding.retain_service_main(expected, attest=release_15_service_main)
    except process_binding.ProcessBindingError as exc:
        raise process_binding.ProcessBindingError(
            f"{absent} (the owner records Release 15, which serves no owner-peer rendezvous; "
            f"legacy ownership was not proven: {exc})"
        ) from exc
