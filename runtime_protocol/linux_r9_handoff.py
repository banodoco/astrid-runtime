"""Positive proof for exactly the Linux R0-to-R9 service handed to the updater.

R9's generated bin/runtime.py sets its install identity *inside* Python. The
kernel's initial environment therefore has no installer stamp. Bind the real
systemd invocation to the selected launcher, interpreter, realm and immutable
install instead. No raw PID or pathname alone confers signal authority.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from . import native_owner_peer as peer, process_binding
from .process_binding import ProcessBindingError

_UNIT = "astrid-r1.service"
_RELEASE = peer.RELEASE_9_OWNER_IDENTITY
# The published Linux handoff's installer and Runtime, not every build called 9.
_AGENT = "709492fa5f4850b9caf0cea4a4c543023b73fa0a"
_RUNTIME = "f4c7a4623c84da077daac3e3a9366fc2e6a55051"


# Agent 709492fa, astrid/installer/boundary_registration.py::_wrapper().
_WRAPPER_SHA256 = "b54136e7b9e6d9939058538af9208004bb7c9454f251caeba9cc94c81285e410"


def _require(ok, reason):
    if not ok:
        raise ProcessBindingError("Linux Release 9 handoff refused: " + reason)


def _unique(items):
    result = {}
    for key, value in items:
        _require(key not in result, "duplicate evidence field")
        result[key] = value
    return result


def _read(path, files, *, raw=False):
    """Reject links, unowned, writable or changing evidence, including aliases."""
    _require(path.is_absolute() and path.resolve(strict=True) == path, "indirect install path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and info.st_uid == os.getuid() and not info.st_mode & 0o022
                 and info.st_size <= 1024 * 1024, "unsafe install record")
        value = stream.read(info.st_size + 1)
        _require(len(value) == info.st_size and os.path.samestat(info, path.lstat()),
                 "replaced install record")
    files.append((info.st_dev, info.st_ino, info.st_ctime_ns, hashlib.sha256(value).digest()))
    if raw:
        return value.decode("utf-8")
    result = json.loads(value, object_pairs_hook=_unique)
    _require(isinstance(result, dict), "malformed install record")
    return result


def _r9(identity):
    return identity == _RELEASE and type(identity["release"]) is int


def _installation(realm_root):
    files = []
    home = Path.home()
    records = Path(os.environ.get("XDG_DATA_HOME") or home / ".local/share")
    config = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    selected = _read(records / "astrid-install.json", files)
    program = Path(selected["program_root"])
    marker = _read(program / "install.json", files)
    registration = _read(records / "astrid-r1-registration.json", files)
    data = selected["data_root"]
    source = selected["retained_r0_data_root"]
    realm = selected["realm_id"]
    # The update normalizes both records before stop. The marker no longer
    # carries the version identity. The selection, registration and version do.
    _require(Path(source).is_absolute() and data == source + "-r1"
             and program.is_absolute() and str(program) == selected["program_root"]
             and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", realm)
             and Path(data) / "runtime/realms" / realm == realm_root
             and selected["realm_root"] == str(realm_root)
             and realm_root.resolve(strict=True) == realm_root, "different selected realm")
    for record in (selected, marker):
        _require(record["owner"] == "haus.astrid.runtime" and record["service_label"] == _UNIT
                 and record["data_root"] == data and record["retained_r0_data_root"] == source
                 and "r1_data_root" not in record and "r1_realm_root" not in record
                 and record.get("program_root", str(program)) == str(program)
                 and record.get("managed_by") is None and not record.get("uninstalled"),
                 "conflicting install selection")
    current = _read(program / "current", files, raw=True)
    _require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\n", current), "invalid version pointer")
    root = program / "versions" / current[:-1]
    version = _read(root / "version.json", files)
    manifest = _read(root / "manifest.json", files)
    python = root / "py/bin/python"
    _require("identity" not in marker and _r9(selected["identity"])
             and version == selected["version"] == registration["candidate"]
             and all(_r9(item["identity"]) for item in (version, selected["version"], registration["candidate"]))
             and version["root"] == str(root) and version["python"] == str(python)
             and version["profile"] == str(root / "profile.json")
             and version["env"]["ASTRID_INSTALL_RELEASE"] == "9"
             and version["env"]["ASTRID_INSTALL_MANAGED_BY"] == ""
             and type(manifest["release"]) is int and manifest["release"] == 9
             and manifest["agent"]["sha"] == _AGENT and manifest["runtime"]["sha"] == _RUNTIME,
             "wrong selected install or manifest")
    _require(registration["system"] == "linux" and type(registration["version"]) is int
             and registration["version"] == 1 and registration["phase"] == "disabled"
             and registration["program_root"] == str(program) and registration["realm_id"] == realm
             and registration["r0_data_root"] == source and registration["r1_data_root"] == data,
             "registration differs from selection")
    # Registration's "disabled" phase records its pre-activation definition;
    # activation leaves that journal intact. Only the manager proves liveness.
    unit = config / "systemd/user" / _UNIT
    action = [str(program / "bin/runtime"), "run", "--profile", "astrid", "--data-root", data]
    # Admit only unambiguous systemd argv renderings. Unknown quoting fails closed.
    _require(all(re.fullmatch(r"[A-Za-z0-9_./-]+", arg) for arg in action), "ambiguous launcher")
    _require(python.parent.resolve(strict=True) == python.parent, "indirect interpreter directory")
    # Normalization rewrites the selected script while the service is running.
    # Require private stable files, not a byte match against the original R9 script.
    wrapper = _read(program / "bin/runtime", files, raw=True)
    _require(hashlib.sha256(wrapper.encode()).hexdigest() == _WRAPPER_SHA256, "changed handoff wrapper")
    _read(root / "bin/runtime.py", files, raw=True)
    shell = _read(root / "bin/runtime", files, raw=True)
    _require(shell == f'#!/bin/sh\nset -eu\nexec {python} -X utf8 -I {root}/bin/runtime.py "$@"\n',
             "different interpreter launcher")
    declared = "ExecStart=" + " ".join(f'"{arg}"' for arg in action)
    lines = _read(unit, files, raw=True).splitlines()
    _require(lines[0:5] == ["[Unit]", "Description=Astrid Runtime R1", "", "[Service]", declared]
             and lines[5:9] == ["Restart=on-failure", "RestartSec=5", "KillMode=mixed", "TimeoutStopSec=90"]
             and lines[9:11] == [f'{key}="append:{registration["log"]}"' for key in ("StandardOutput", "StandardError")]
             and lines[11:] == ["", "[Install]", "WantedBy=default.target"], "wrong registered unit")
    actual = [str(python), "-X", "utf8", "-I", str(root / "bin/runtime.py"), *action[1:]]
    return unit, action, actual, tuple(files)


def _manager(pid, unit, action):
    group = peer._service_control_group(pid)
    uid = os.getuid()
    _require(group.startswith(f"/user.slice/user-{uid}.slice/user@{uid}.service/")
             and group.endswith("/" + _UNIT), "not this user's handoff unit")
    required = {
        "Id": _UNIT, "MainPID": str(pid), "ControlGroup": group,
        "ActiveState": "active", "SubState": "running", "LoadState": "loaded",
        "FragmentPath": str(unit), "DropInPaths": "", "NeedDaemonReload": "no",
    }
    names = [*required, "InvocationID", "ExecStart"]
    shown = subprocess.run(
        ["systemctl", "--user", "show", _UNIT, "--all", "--property=" + ",".join(names)],
        check=True, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL,
    ).stdout
    fields = _unique(line.split("=", 1) for line in shown.splitlines())
    _require(fields.keys() == set(names) and all(fields[key] == value for key, value in required.items()),
             "systemd main process or registration differs")
    stamp = fields["InvocationID"]
    _require(re.fullmatch(r"[0-9a-f]{32}", stamp) and stamp != "0" * 32, "invalid service invocation")
    prefix = "{ path=" + action[0] + " ; argv[]=" + " ".join(action) + " ; ignore_errors=no ; "
    tail = (r"start_time=\[[^\]\n]*\] ; stop_time=\[[^\]\n]*\] ; "
            + f"pid={pid} ; " + r"code=[^;{}]* ; status=[^;{}]* \}")
    _require(re.fullmatch(re.escape(prefix) + tail, fields["ExecStart"]), "manager runs a different launcher")
    return stamp, group


def _process(pid, argv, invocation):
    proc = Path("/proc") / str(pid)
    environ = (proc / "environ").read_bytes().split(b"\0")
    # INVOCATION_ID is exported by the manager *before* exec. Any inherited
    # install stamp is unexpected for this specific generated launcher.
    _require([item for item in environ if item.startswith(b"INVOCATION_ID=")]
             == [b"INVOCATION_ID=" + invocation.encode("ascii")]
             and not any(item.startswith((b"ASTRID_INSTALL_RELEASE=", b"ASTRID_INSTALL_MANAGED_BY="))
                         for item in environ), "wrong initial environment or invocation")
    _require((proc / "cmdline").read_bytes() == b"".join(os.fsencode(arg) + b"\0" for arg in argv),
             "wrong process arguments")
    executable = (proc / "exe").stat()
    _require(os.path.samestat(executable, Path(argv[0]).stat()), "wrong running interpreter")
    return executable.st_dev, executable.st_ino


class Release9Handoff:
    """One stop only. Repeat the entire proof on each side of pidfd acquisition."""

    def __init__(self, realm_root, read_identity):
        self.realm_root = realm_root
        self.read_identity = read_identity
        self._evidence = None

    def _attest(self, pid, *, draining=False):
        try:
            if not draining:
                _require(_r9(self.read_identity()), "discovery and live health do not agree")
            unit, action, argv, files = _installation(self.realm_root)
            invocation, group = _manager(pid, unit, action)
            executable = _process(pid, argv, invocation)
            return pid, files, invocation, group, executable
        except ProcessBindingError:
            raise
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
            raise ProcessBindingError("Linux Release 9 handoff evidence unavailable") from exc

    def retain(self, absent, *, expected):
        _require(isinstance(absent, peer.OwnerPeerAbsent) and self._evidence is None,
                 "missing peer or fresh custody not established")

        def attest(pid):
            evidence = self._attest(pid)
            if self._evidence is None:
                self._evidence = evidence
            return evidence

        return process_binding.retain_service_main(expected, attest=attest)

    def recheck(self, pid, *, draining=False):
        # TERM can withdraw discovery. Even then the same invocation, launcher,
        # installation and retained pidfd must still identify the draining owner.
        _require(self._evidence == self._attest(pid, draining=draining), "owner evidence changed")
