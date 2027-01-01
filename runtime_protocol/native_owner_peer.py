"""Runtime owner rendezvous; the address selects a peer, not authority.

Only the daemon itself creates its listening socket. A controller authenticates
the original kernel peer against its selected full process identity and retains
the native reference independently of the connection. There is no server-side
RPC, request payload, or process signal.
"""
from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
import socket
import stat
import subprocess
import threading
import time

from . import platform, process_binding


class OwnerPeerAbsent(process_binding.ProcessBindingError):
    """Nothing listens at the owner's rendezvous address.

    A Release 15 (or earlier) Runtime owner never binds this listener, but
    neither does a damaged or foreign one. This is not authority and does not
    identify a Release 15 owner; see retain_legacy_service_owner.
    """


def _address(instance_id: str) -> bytes | str:
    if not isinstance(instance_id, str) or not instance_id:
        raise process_binding.ProcessBindingError("native Runtime owner instance is unavailable")
    if process_binding.backend() == "darwin":
        parent = platform.handoff_socket_parent()
        observed = parent.lstat()
        if (not parent.is_absolute() or not stat.S_ISDIR(observed.st_mode)
                or stat.S_ISLNK(observed.st_mode)
                or (observed.st_mode & stat.S_IWOTH and not observed.st_mode & stat.S_ISVTX)):
            raise process_binding.ProcessBindingError("native Darwin owner socket parent is unsafe")
        root = parent / ("astrid-owner-" + hashlib.sha256(instance_id.encode("utf-8")).hexdigest())
        address = str(root / "s")
        if len(os.fsencode(address)) > 103:
            raise process_binding.ProcessBindingError("native Darwin owner socket path is too long")
        return address
    # Abstract Linux names need no durable file and cannot leave stale socket
    # paths. A collision is a refusal, never authority to act on another peer.
    return b"\0astrid-runtime-owner-" + hashlib.sha256(instance_id.encode("utf-8")).hexdigest().encode("ascii")


def _path_identity(path, *, directory):
    observed = path.lstat()
    if (not (stat.S_ISDIR(observed.st_mode) if directory else stat.S_ISSOCK(observed.st_mode))
            or not platform.is_owner_only(observed, directory=directory)):
        raise process_binding.ProcessBindingError("native Darwin owner socket path is not private")
    return observed.st_dev, observed.st_ino


def _append_release_error(primary, cleanup):
    if primary is not cleanup:
        primary.native_release_errors = (*getattr(primary, "native_release_errors", ()), cleanup)
        primary.add_note("Additional native Darwin owner rendezvous release failed: " + str(cleanup))


class OwnerPeerListener:
    """A daemon-created listening socket, never inherited from a launcher."""
    def __init__(self, instance_id: str):
        self._closed = threading.Event()
        if process_binding.backend() == "darwin":
            self._open_darwin(instance_id)
            return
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

    def _open_darwin(self, instance_id):
        # A pathname is a rendezvous locator only. Never remove a preexisting
        # directory/socket on startup, even if it looks stale.
        self._darwin_root = Path(_address(instance_id)).parent
        self._darwin_socket_path = self._darwin_root / "s"
        self._darwin_root_identity = self._darwin_socket_identity = None
        self._darwin_released = False
        self._darwin_release_error = None
        self._darwin_connection_error = None
        self._socket = self._thread = None
        self._darwin_root.mkdir(mode=0o700, exist_ok=False)
        try:
            self._darwin_root_identity = _path_identity(self._darwin_root, directory=True)
            self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._socket.set_inheritable(False)
            self._socket.settimeout(0.2)
            self._socket.bind(str(self._darwin_socket_path))
            # Record the created entry before chmod so a refused chmod still
            # has a bounded cleanup obligation. Never follow a replacement.
            observed = self._darwin_socket_path.lstat()
            if not stat.S_ISSOCK(observed.st_mode) or observed.st_uid != platform.current_user():
                raise process_binding.ProcessBindingError("native Darwin owner socket creation changed")
            self._darwin_socket_identity = observed.st_dev, observed.st_ino
            platform.owner_only(self._darwin_socket_path)
            if (_path_identity(self._darwin_root, directory=True) != self._darwin_root_identity
                    or _path_identity(self._darwin_socket_path, directory=False) != self._darwin_socket_identity):
                raise process_binding.ProcessBindingError("native Darwin owner socket changed during setup")
            self._socket.listen(16)
            self._thread = threading.Thread(target=self._serve, name="runtime-owner-peer", daemon=True)
            self._thread.start()
        except BaseException as primary:
            try:
                self._close_darwin()
            except BaseException as cleanup:
                _append_release_error(primary, cleanup)
            raise

    def _close_darwin(self):
        if self._darwin_released:
            if self._darwin_release_error is not None:
                raise self._darwin_release_error
            return
        self._darwin_released = True
        self._closed.set()
        first = None

        def release(action):
            nonlocal first
            try:
                action()
            except BaseException as error:
                if first is None:
                    first = error
                else:
                    _append_release_error(first, error)

        if self._socket is not None:
            release(self._socket.close)
        if self._thread is not None and self._thread.ident is not None:
            def join():
                self._thread.join(timeout=3.0)
                if self._thread.is_alive():
                    raise process_binding.ProcessBindingError("native Darwin Runtime owner listener did not close")
            release(join)
        if self._darwin_connection_error is not None:
            if first is None:
                first = self._darwin_connection_error
            else:
                _append_release_error(first, self._darwin_connection_error)

        def remove_owned_path():
            if self._darwin_root_identity is None:
                raise process_binding.ProcessBindingError("native Darwin owner root creation remains uncertain")
            if _path_identity(self._darwin_root, directory=True) != self._darwin_root_identity:
                raise process_binding.ProcessBindingError("native Darwin owner root was replaced")
            if self._darwin_socket_identity is not None:
                observed = self._darwin_socket_path.lstat()
                if (not stat.S_ISSOCK(observed.st_mode)
                        or (observed.st_dev, observed.st_ino) != self._darwin_socket_identity):
                    raise process_binding.ProcessBindingError("native Darwin owner socket was replaced")
                self._darwin_socket_path.unlink()
            self._darwin_root.rmdir()
        release(remove_owned_path)
        self._darwin_release_error = first
        if first is not None:
            raise first

    def _serve(self):
        while not self._closed.is_set():
            try:
                connection, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            # Darwin captures the peer's Mach right while the connection
            # is live. Hold the accepted endpoint briefly until EOF; no
            # request bytes or server-side RPC can authorize any operation.
            if hasattr(self, "_darwin_root"):
                try:
                    connection.settimeout(0.2)
                    # A fixed transport-ready byte lets the client observe
                    # the actual daemon sender before capturing the native
                    # peer. It carries no identity or authority itself.
                    connection.sendall(b"\0")
                    deadline = time.monotonic() + 2.0
                    while not self._closed.is_set() and time.monotonic() < deadline:
                        try:
                            connection.recv(1)
                            break
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                except OSError:
                    pass
                finally:
                    try:
                        connection.close()
                    except BaseException as error:
                        self._darwin_connection_error = error
                        return
            else:
                # The Linux controller retains the original listening peer.
                connection.close()

    def close(self):
        if hasattr(self, "_darwin_root"):
            return self._close_darwin()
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
    if process_binding.backend() == "darwin":
        return _retain_darwin_owner_peer(instance_id, expected=expected)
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


def _retain_darwin_owner_peer(instance_id, *, expected):
    handle = None
    try:
        address = Path(_address(instance_id))
        try:
            # Only the probe may report an unbound rendezvous: an absent owner
            # directory, an absent socket, or a stale one nothing listens on.
            # Every answering peer is still held to the incarnation checks
            # below, with no fallback.
            root_identity = _path_identity(address.parent, directory=True)
            socket_identity = _path_identity(address, directory=False)
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            connection.settimeout(2.0)
            connection.connect(str(address))
        except (FileNotFoundError, ConnectionRefusedError) as exc:
            raise OwnerPeerAbsent(
                f"native Darwin Runtime owner authority unavailable: {exc}") from exc
        try:
            if connection.recv(1) != b"\0":
                raise process_binding.ProcessBindingError("native Darwin owner rendezvous did not acknowledge")
            # The live kernel peer, not the file name or cached identity, is
            # the only source of retained native authority.
            handle = process_binding.retain_peer(connection, expected=expected)
            handle.verify(expected)
            if (_path_identity(address.parent, directory=True) != root_identity
                    or _path_identity(address, directory=False) != socket_identity):
                raise process_binding.ProcessBindingError("native Darwin owner socket was replaced")
        except BaseException as primary:
            try:
                connection.close()
            except BaseException as cleanup:
                _append_release_error(primary, cleanup)
            raise
        # A failed close also prevents transfer of the retained authority.
        connection.close()
        return handle
    except OwnerPeerAbsent:
        raise
    except BaseException as primary:
        if handle is not None:
            try:
                handle.close()
            except BaseException as cleanup:
                _append_release_error(primary, cleanup)
        if isinstance(primary, OSError):
            raise process_binding.ProcessBindingError(
                f"native Darwin Runtime owner authority unavailable: {primary}") from primary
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


# The only owner the legacy Darwin handoff below may ever stop: the unmanaged
# macOS service a Release 9 installer launches. Release 9 predates Pinokio
# management, so its identity carries no manager. Which launch agent that
# install registered is never assumed: it is read from the install's own
# records, or refused.
RELEASE_9_OWNER_IDENTITY = {"release": 9, "managed_by": None}


def _read_install_json(path):
    """Only an absent selection may fall back to discovery."""
    try:
        if path.is_symlink():
            raise process_binding.ProcessBindingError("its install record is linked")
        with open(path, "rb") as handle:
            value = json.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise process_binding.ProcessBindingError("its install record is unreadable") from exc
    if not isinstance(value, dict):
        raise process_binding.ProcessBindingError("its install record must be an object")
    return value


def _load_launch_agent(path):
    """The launch agent manifest at ``path``, else refuse."""
    import plistlib
    if path.is_symlink():
        raise process_binding.ProcessBindingError("its launch agent is linked")
    try:
        with open(path, "rb") as handle:
            manifest = plistlib.load(handle)
    except (OSError, ValueError, plistlib.InvalidFileException) as exc:
        raise process_binding.ProcessBindingError(f"its launch agent is unreadable: {exc}") from exc
    if not isinstance(manifest, dict):
        raise process_binding.ProcessBindingError("its launch agent is not a Runtime service declaration")
    return manifest


def _installed_runtime_launch_agent():
    """The label and manifest of the launch agent this install registered, else refuse.

    An R0-to-R1 handoff records ``service_label`` in both the selection record
    and the program's install marker; that recorded label is authoritative and
    its plist must declare exactly it. A plain install records no label, so
    the one plist under ``~/Library/LaunchAgents`` that declares itself a
    Runtime service names it. Nothing here guesses: a record whose plist is
    missing or disagrees, or no single Runtime declaration, refuses. An
    unreadable plist that is not the selected declaration is no evidence
    either way, so it never decides the label.
    """
    home = Path.home()
    agents = home / "Library" / "LaunchAgents"
    selection = _read_install_json(home / ".local" / "share" / "astrid-install.json")
    program_root = selection.get("program_root") if selection else None
    if program_root is not None and (not isinstance(program_root, str) or not Path(program_root).is_absolute()):
        raise process_binding.ProcessBindingError("the install records a malformed program root")
    records = [selection]
    if program_root:
        records.append(_read_install_json(Path(program_root) / "install.json"))
    recorded = None
    for document in records:
        if document is None:
            continue
        label = document.get("service_label")
        if "service_label" in document and not _valid_launch_label(label):
            raise process_binding.ProcessBindingError("the install records a malformed launch agent label")
        if recorded is not None and label is not None and label != recorded:
            raise process_binding.ProcessBindingError("the install records disagree about the launch agent label")
        recorded = recorded or label
    if recorded is not None:
        manifest = _load_launch_agent(agents / f"{recorded}.plist")
        if manifest.get("Label") != recorded:
            raise process_binding.ProcessBindingError(
                f"its recorded launch agent label {recorded!r} does not match its manifest")
        if not _declares_runtime_service(manifest, selection):
            raise process_binding.ProcessBindingError("its recorded launch agent is not the selected Runtime service")
        return recorded, manifest
    try:
        names = sorted(path.name for path in agents.iterdir() if path.name.endswith(".plist"))
    except OSError as exc:
        raise process_binding.ProcessBindingError(f"its launch agents are unreadable: {exc}") from exc
    runtime_services = []
    for name in names:
        path = agents / name
        if path.is_symlink() or not path.is_file():
            continue
        try:
            manifest = _load_launch_agent(path)
        except process_binding.ProcessBindingError:
            continue
        label = manifest.get("Label")
        if _valid_launch_label(label) and _declares_runtime_service(manifest, selection):
            runtime_services.append((label, manifest))
    if len(runtime_services) != 1:
        raise process_binding.ProcessBindingError(
            f"no single installed Runtime launch agent was found ({len(runtime_services)} candidates)")
    return runtime_services[0]


def _valid_launch_label(label):
    return (isinstance(label, str) and label not in ("", ".", "..")
            and all(c.isascii() and (c.isalnum() or c in ".-_") for c in label))


def _declares_runtime_service(manifest, selection=None):
    """Whether a launch agent manifest declares the Runtime's service command."""
    arguments = manifest.get("ProgramArguments")
    if not (isinstance(arguments, list) and arguments
            and all(isinstance(argument, str) and argument for argument in arguments)):
        return False
    if len(arguments) >= 3 and arguments[-2] == "-c" and "from astrid_runtime.cli import main" in arguments[-1]:
        return True
    # BoundaryRegistration installs the generated launcher, not a Python -c
    # command. Bind both roots to this install, even during R0 handoff.
    if not selection or selection.get("uninstalled"):
        return False
    root = selection.get("program_root")
    data = selection.get("r1_data_root", selection.get("data_root"))
    if not (isinstance(root, str) and Path(root).is_absolute()
            and isinstance(data, str) and Path(data).is_absolute()):
        return False
    return arguments == [str(Path(root) / "bin" / "runtime"), "run", "--profile", "astrid",
                         "--data-root", data]


def _launch_agent_arguments(label, manifest):
    """The installed launch agent's declared ProgramArguments, else refuse."""
    arguments = manifest.get("ProgramArguments")
    if (manifest.get("Label") != label
            or not isinstance(arguments, list) or not arguments
            or any(not isinstance(argument, str) or not argument for argument in arguments)):
        raise process_binding.ProcessBindingError("its launch agent is not a Runtime service declaration")
    return list(arguments)


def _launchctl_service_record(shown):
    """The one service's ``state``, ``pid`` and rendered ``arguments``."""
    fields = {"state": None, "pid": None, "arguments": None}
    lines, index = shown.splitlines(), 0
    while index < len(lines):
        key, separator, value = lines[index].strip().partition(" = ")
        index += 1
        if not separator or key not in fields:
            continue
        if key == "arguments" and fields[key] is None and value.strip() == "{":
            collected = []
            while index < len(lines) and lines[index].strip() != "}":
                collected.append(lines[index].strip())
                index += 1
            fields[key] = collected
        elif fields[key] is None:
            fields[key] = value.strip()
    if fields["state"] != "running" or not (fields["pid"] or "").isdigit() or fields["arguments"] is None:
        raise process_binding.ProcessBindingError(
            f"launchd does not report it running (state={fields['state']}, pid={fields['pid']})")
    return {"state": fields["state"], "pid": int(fields["pid"]), "program_arguments": fields["arguments"]}


def launchd_service_main(pid):
    """This user's own launchd's record that ``pid`` runs the installed Runtime launch agent.

    The kernel names nothing here. The launch agent the install actually
    registered is derived from the install's own records (never assumed), the
    installed manifest must declare it, and the user's launchd must report
    that same label running as exactly this PID with the manifest's
    ProgramArguments. All are read afresh on every call, so the caller can
    repeat them around the retained Mach right. A rendered argument list that
    differs from the manifest refuses; that is the safe direction.
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise process_binding.ProcessBindingError("its PID is invalid")
    label, manifest = _installed_runtime_launch_agent()
    arguments = _launch_agent_arguments(label, manifest)
    target = f"gui/{os.getuid()}/{label}"
    try:
        shown = subprocess.run(
            ["launchctl", "print", target], check=True, capture_output=True, text=True,
            timeout=10, stdin=subprocess.DEVNULL,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise process_binding.ProcessBindingError(f"launchd could not describe {target}: {exc}") from exc
    record = _launchctl_service_record(shown)
    if record["pid"] != pid or record["program_arguments"] != arguments:
        raise process_binding.ProcessBindingError(
            f"launchd reports {target} as pid {record['pid']}, not this owner")
    return {"label": label, "pid": pid, "program_arguments": arguments}


def _retain_darwin_service_main(expected, *, attest):
    """Pin a pre-rendezvous Darwin owner its own launchd attests, by Mach right.

    Only for a Release 9 (or earlier) macOS Runtime owner, which never binds
    the owner-peer rendezvous. ``attest(pid)`` must return the caller's own
    launchd's record that this exact PID runs the installed Runtime launch
    agent as the manifest declares, or raise. The record is read before and
    again after the Mach right is held, and the held right must still name the
    expected kernel incarnation and audit token, so a reused PID, a replaced
    job or an exec replacement refuses. Deliberately not a general retain_pid.
    """
    from . import darwin_process_binding as darwin
    if not callable(attest):
        raise process_binding.ProcessBindingError("Darwin service-manager attestation is unavailable")
    pid = expected.get("pid") if isinstance(expected, Mapping) else None
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise process_binding.ProcessBindingError("native Darwin owner PID is invalid")
    handle = None
    try:
        before = attest(pid)
        if not before:
            raise process_binding.ProcessBindingError("launchd does not attest the expected owner")
        native, row, value = darwin._capture(pid, expected=expected)
        try:
            handle = darwin.PeerHandle(native, row, value, _factory=darwin._FACTORY)
        except BaseException as error:
            native._release_after_failure(error)
            raise
        if attest(pid) != before:
            raise process_binding.ProcessBindingError(
                "launchd attestation changed while retaining the owner")
        handle.verify(expected)
        return handle
    except BaseException as primary:
        if handle is not None:
            try:
                handle.close()
            except BaseException as cleanup:
                _append_release_error(primary, cleanup)
        raise


def retain_legacy_darwin_service_owner(absent: OwnerPeerAbsent, *, expected, recorded_identity, attest=None):
    """Retain a positively identified Release 9 owner, which serves no rendezvous.

    ``recorded_identity`` is the startup identity the selected owner itself
    recorded in its discovery file and serves from health, agreeing. Unless it
    is exactly a Release 9 install's, ``absent`` is re-raised unchanged: a
    missing rendezvous alone never selects this path. For a Release 9 owner,
    the user's own launchd must report the installed Runtime launch agent
    running as the exact PID, with the manifest's ProgramArguments, and the
    retained Mach right must name that same kernel incarnation and audit
    token. Both are read before and again after the right is held. Release 9's
    operator stopped its own owner after the caller's identity fences; those
    fences still run.
    """
    if not isinstance(absent, OwnerPeerAbsent):
        raise process_binding.ProcessBindingError("native Darwin Runtime owner authority unavailable")
    if recorded_identity != RELEASE_9_OWNER_IDENTITY:
        raise absent
    service = attest if attest is not None else launchd_service_main
    try:
        return _retain_darwin_service_main(expected, attest=service)
    except process_binding.ProcessBindingError as exc:
        raise process_binding.ProcessBindingError(
            f"{absent} (the owner records Release 9, which serves no owner-peer rendezvous; "
            f"legacy ownership was not proven: {exc})"
        ) from exc
