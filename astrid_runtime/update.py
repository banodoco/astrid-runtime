"""F1 admission, durable acceptance and read-only job status.

Preparation and short record updates run in the selected installation, so a
standalone Runtime has no agent import dependency. Runtime never stops an owner
or writes installer records or the C2 journal itself.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import logging
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback

from runtime_protocol import platform
from runtime_protocol.errors import AuthorizationError, ConflictError, InvalidRequestError
from runtime_protocol.lifecycle import assert_interruption_safe
from .identity import normalize_startup_identity
from .paths import INSTALL_RECORD_OWNER, _install_record_path

_LOGGER = logging.getLogger(__name__)

MANIFEST_URL = "https://astrid.haus/install-manifest.json"
BOOTSTRAP_URL = "https://astrid.haus/install"
WINDOWS_BOOTSTRAP_URL = "https://astrid.haus/install.ps1"
MAX_METADATA_BYTES = 1024 * 1024
_STATUS_REASONS = frozenset({"busy", "autostart-off", "unsupported-service-manager",
                             "windows-upgrade-unsupported"})
# Helper refusals that describe a steady install state, not a failed probe. Status reuses
# them like a normal availability answer, so a steady poll starts no helper (UR-R2.4).
_SETTLED_REFUSAL_REASONS = frozenset({"windows-upgrade-unsupported"})
# GET /v1/update/status may also say these; a helper or POST refusal may not.
# "source" is the POST refusal's own reason; "none" means the Runtime can update.
# "local-launcher" is status-only too: POST keeps refusing a source Runtime with source.
_REPORTED_REASONS = _STATUS_REASONS | {"needs-repair", "managed-elsewhere", "source", "local-launcher"}


class UpdateRefusal(ConflictError):
    def __init__(self, reason, message, *, remediation=None):
        details = {"reason": reason}
        if remediation in {"M1", "M2", "M3", "M4", "M5", "M6", "wait"}:
            details["remediation"] = remediation
        super().__init__(message, details=details)


def _path(value):
    if not isinstance(value, str) or not value or not Path(value).is_absolute():
        raise ValueError("absolute managed path required")
    result = Path(os.path.abspath(value))
    for part in (result, *result.parents):
        if part.is_symlink() or (getattr(part.lstat(), "st_file_attributes", 0) &
                                getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            raise ValueError("linked managed path")
    return result


def _bytes(path, limit=MAX_METADATA_BYTES):
    _path(str(path))
    with path.open("rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("ordinary metadata file required")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("metadata is too large")
    return raw


def _json(path, snapshots):
    raw = _bytes(path)
    snapshots[path] = raw
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("metadata object required")
    return value


def _assert_autostart_supported(selected, *, post=False):
    # The saved choice is the Agent's choices.autostart, which the Agent validates as a bool. Absent means
    # no refusal. A malformed saved value is never read as on. Status (GET) reports it as needs-repair;
    # POST may not say needs-repair, so it refuses with its own unreadable-selection reason.
    # preferences.autostart is not read: no released Agent wrote it to the selection record.
    choices = selected.get("choices") if isinstance(selected, dict) else None
    if choices is None:
        return
    if not isinstance(choices, dict) or ("autostart" in choices and type(choices["autostart"]) is not bool):
        if post:
            raise UpdateRefusal("selection-or-inputs-invalid",
                                "The selected installation or update inputs do not match this running Astrid.")
        raise UpdateRefusal("needs-repair", "The saved install choices are unreadable; repair the installation.")
    if choices.get("autostart") is False:
        raise UpdateRefusal(
            "autostart-off",
            "In-app update is unavailable while start at sign-in is off. "
            "Update from a terminal instead; your choice stays off.",
        )


# Every helper action the request path sends (prepare is the request with no
# action key). Helpers that cannot list their actions are older than this
# contract and read as not self-updating.
_SELF_UPDATE_ACTIONS = frozenset({"availability", "reconcile", "prepare", "accept", "launch"})


# Pack management v1 is one fixed JSON operation served beside the installer
# update routes. It dispatches to its own helper in the selected installation,
# which owns the transaction; the Runtime only validates the envelope, requires
# change permission at the door and cancels locally.
PACK_MANAGEMENT_VERSION = 1
PACK_MANAGEMENT_HELPER = "astrid.installer.pack_management"
_PACK_MANAGEMENT_ACTIONS = frozenset({"view", "preview", "commit", "cancel"})
_PACK_MANAGEMENT_SELECTION_ACTIONS = frozenset({"preview", "commit"})
# The fixed envelope: exactly these fields, per action, and nothing else.
_PACK_MANAGEMENT_FIELDS = {
    "view": frozenset({"version", "action"}),
    "preview": frozenset({"version", "action", "revision", "selected", "declined"}),
    "commit": frozenset({"version", "action", "revision", "selected", "declined", "identities", "review", "attempt_id"}),
    "cancel": frozenset({"version", "action", "attempt_id"}),
}
_PACK_MANAGEMENT_ATTEMPT_ID = re.compile(r"[0-9a-f]{32}")
_PACK_MANAGEMENT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~:-]{0,255}")
_PACK_MANAGEMENT_IDENTITIES = 64


# Status reuses the helper's availability answer for this long when nothing changes, and
# re-observes a possibly dead worker at most this often while an update job is unresolved.
_AVAILABILITY_TTL = 300.0
_AVAILABILITY_UNRESOLVED_TTL = 30.0


_WINDOWS_TASK_NAME = "Astrid Runtime"


def _windows_login_task_exists():
    """Whether the Astrid sign-in task exists: the Agent's Service.login_service_exists() on win32.

    The source of this predicate is astrid/installer/service.py (Agent repo, login_service_exists);
    this copy is mirrored, not imported, so it must change with that method. Only an explicit 0 or 1
    is an answer, and anything else raises, so a doubtful query never reads as absence.
    """
    executable = (Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell"
                  / "v1.0" / "powershell.exe")
    script = ("$ErrorActionPreference='Stop'; $tasks=@(Get-ScheduledTask -TaskPath '\\' -ErrorAction Stop | "
              "Where-Object { $_.TaskName -eq '" + _WINDOWS_TASK_NAME + "' -and $_.TaskPath -eq '\\' }); "
              "\"ASTRID_TASK_COUNT=$($tasks.Count)\"")
    result = subprocess.run([str(executable), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                             "-Command", script], capture_output=True, text=True, timeout=60, check=False)
    if result.returncode:
        raise ValueError("The Astrid sign-in task query failed.")
    output = result.stdout.strip()
    if output == "ASTRID_TASK_COUNT=0":
        return False
    if output == "ASTRID_TASK_COUNT=1":
        return True
    raise ValueError("The Astrid sign-in task query was ambiguous or malformed.")


def _stat_signature(path):
    try:
        info = os.stat(path, follow_symlinks=False)
    except OSError:
        return None
    return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)


def _availability_fingerprint(home, key):
    """The installed state an availability answer depends on, and whether a job is unresolved.

    Reads only the selection and install records; starts nothing. Any unreadable record
    yields no fingerprint, so the answer is never reused from an unknown state.
    """
    try:
        record = _install_record_path(home)
        selected = _read_bounded_object(record) or {}
        root = _path(selected.get("program_root"))
    except (OSError, ValueError, TypeError, KeyError):
        return None, False
    marker_path = root / "install.json"
    marker = _read_bounded_object(marker_path) or {}
    job = marker.get("update_job")
    # Only a job the worker still holds is observed often; a settled job keeps the long refresh.
    unresolved = isinstance(job, dict) and job.get("state") in _OBSERVABLE_JOB_STATES
    files = (record, marker_path, root / "update-transaction.json")
    return (key, tuple(_stat_signature(path) for path in files)), unresolved


def _parent_command_line():
    """The command line of the process that started this one, or None where it cannot be read."""
    if sys.platform == "linux":
        try:
            # /proc/<pid>/stat: pid and comm come first, so after comm's closing ')' the fields
            # start at state (field 3) and ppid (field 4) is the second one. comm may hold
            # spaces and ')', which is why the split starts after the last ')'.
            with open("/proc/self/stat", "rb") as stream:
                fields = stream.read().decode("utf-8", "replace").rpartition(")")[2].split()
            with open("/proc/%d/cmdline" % int(fields[1]), "rb") as stream:
                return [part.decode("utf-8", "replace") for part in stream.read().split(b"\0") if part]
        except (OSError, ValueError, IndexError):
            # a vanished or unreadable parent proves nothing
            return None
    if sys.platform == "darwin":
        try:
            # ps prints one command line, so a path with a space reads as several words. The
            # launcher's own arguments are plain words, which is all _launcher_command reads.
            listing = subprocess.run(["/bin/ps", "-ww", "-o", "command=", "-p", str(os.getppid())],
                                     stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                     timeout=10, check=True).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        return listing.split() or None
    # Windows publishes no parent command line this can read; ownership stays unproven there.
    return None


def _launcher_command(argv):
    """Whether `argv` is the dev:local launcher's command that starts or restarts the Runtime.

    astrid-app scripts/dev-local-workspace.mjs (runtimeCommand) runs `astrid-runtime up
    --profile astrid --data-root <root> [--source-manifest <file>] --hosted-origin <origin>
    --json`, and `restart` carries the same arguments. A service manager's `run`, Pinokio's
    start and a terminal `astrid-runtime up --profile astrid` never carry that combination.
    """
    if not argv:
        return False
    profile_astrid = any(argv[index:index + 2] == ["--profile", "astrid"] for index in range(len(argv) - 1))
    return (profile_astrid and {"--data-root", "--hosted-origin", "--json"} <= set(argv)
            and bool({"up", "restart"} & set(argv)))


class UpdateAdmission:
    def __init__(self, daemon, launcher=None):
        self.daemon = daemon
        # Tests may inject a launcher. Production delegates launch to the
        # selected installation's Python helper, which owns OS job creation.
        self.launcher = launcher if launcher is not None else getattr(daemon, "update_launcher", None)
        self._lock = threading.Lock()
        # The last helper answer and the install state it was read from. Status polls reuse
        # it while that state is unchanged, so a steady poll starts no helper (UR-R2.4).
        self._availability_cache = None
        # The launcher starts the Runtime through `astrid-runtime up`, a CLI that exits once the
        # owner is ready, so its command line is readable only while this daemon starts. A poll
        # never re-reads it: the parent is gone by then, and no file or environment flag stands in.
        self._launcher_started = _launcher_command(_parent_command_line())

    def status(self):
        """Project update availability without admitting or reconciling an update."""
        home = Path.home()
        if self._lock.locked():
            # POST answers update-busy here, which the route reports as busy with remediation wait.
            return read_update_status(home, available=False, reason="busy", remediation="wait")
        reason = None
        remediation = None
        available = True
        self_update = False
        observed_job = None
        selection_unreadable = False
        try:
            # A pending journal is status evidence, not permission for GET to
            # recover it. POST reaches the Agent's locked reconciler instead.
            try:
                selection = self._selection(allow_pending=True, windows_task_only=True)
            except (OSError, ValueError, KeyError, TypeError):
                # POST cannot read this selection either (selection-or-inputs-invalid).
                selection_unreadable = True
                raise
            except UpdateRefusal as refusal:
                if refusal.details.get("reason") == "autostart-off":
                    # POST checks autostart only after it has read the selection, so whether
                    # POST could read it is asked without the autostart guard. Read-only.
                    try:
                        self._selection(allow_pending=True, require_autostart=False, windows_task_only=True)
                    except (OSError, ValueError, KeyError, TypeError):
                        selection_unreadable = True
                    except UpdateRefusal:
                        pass
                raise
            availability = self._status_availability(*selection[2:5], home=home)
            self_update = availability.get("self_update") is True
            observed_job = availability.get("observed_job")
            if availability["available"] is False:
                available = False
                reason = availability.get("reason")
        except UpdateRefusal as refusal:
            available = False
            candidate = refusal.details.get("reason")
            reason = "managed-elsewhere" if candidate == "pinokio" else candidate
            if candidate == "source" and self._launcher_started:
                # POST keeps the source refusal; only GET names the launcher that owns this
                # Runtime, so the App asks for npm run update instead of the hosted Update now.
                reason = "local-launcher"
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            available = False
        if available and _installer_lock_held(home):
            # POST answers installer-busy here (busy with remediation wait).
            available, reason, remediation = False, "busy", "wait"
        return read_update_status(home, available=available, reason=reason, self_update=self_update,
                                  observed_job=observed_job, remediation=remediation,
                                  selection_unreadable=selection_unreadable)

    def _status_availability(self, python, agent, runtime, *, home=None):
        """Read the Agent capability without invoking admission or recovery.

        The answer is reused while the install state it was read from is unchanged. While an
        update job is unresolved it is refreshed at most every few seconds, because a dead
        worker shows only in that answer. Otherwise it is refreshed on the bounded interval.
        """
        home = Path.home() if home is None else home
        fingerprint, unresolved = _availability_fingerprint(home, (str(python), str(agent), str(runtime)))
        now = time.monotonic()
        cache = self._availability_cache
        if fingerprint is not None and cache is not None and cache["fingerprint"] == fingerprint:
            ttl = _AVAILABILITY_UNRESOLVED_TTL if unresolved else _AVAILABILITY_TTL
            if now - cache["at"] < ttl:
                if cache["value"] is None:  # cached: no version pointer and no sign-in task
                    raise ValueError("no selected version and no Windows sign-in task")
                return cache["value"]
        if python is None:
            # Windows R0 with no version pointer (see _selection): the helper answers only when the
            # sign-in task exists. The negative answer is cached like a settled one, so steady
            # polls start neither PowerShell nor the helper.
            if not _windows_login_task_exists():
                if fingerprint is not None:
                    self._availability_cache = {"fingerprint": fingerprint, "at": now, "value": None}
                raise ValueError("no selected version and no Windows sign-in task")
            python = Path(sys.executable)
        value, settled = self._probe_availability(python, agent, runtime)
        # Only a well-formed answer from a successful helper is reused. A failed or malformed
        # probe is re-run on the next poll, so a transient failure clears at once.
        if settled and fingerprint is not None:
            self._availability_cache = {"fingerprint": fingerprint, "at": now, "value": value}
        else:
            self._availability_cache = None
        return value

    def _probe_availability(self, python, agent, runtime):
        """Return (answer, settled). settled is True only for a well-formed helper reply."""
        try:
            availability = self._helper(python, agent, runtime, {"action": "availability"})
        except UpdateRefusal as refusal:
            reason = refusal.details.get("reason")
            return ({"available": False, **({"reason": reason} if reason in _STATUS_REASONS else {})},
                    reason in _SETTLED_REFUSAL_REASONS)
        except (OSError, subprocess.SubprocessError):
            return {"available": False}, False
        if not isinstance(availability, dict) or type(availability.get("available")) is not bool:
            return {"available": False}, False
        actions = availability.get("actions")
        supported = (isinstance(actions, list) and all(isinstance(item, str) for item in actions)
                     and _SELF_UPDATE_ACTIONS <= set(actions))
        observed_job = _observed_job(availability.get("observed_job"))
        observed = {"observed_job": observed_job} if observed_job is not None else {}
        if availability["available"]:
            return {"available": True, "self_update": supported, **observed}, True
        reason = availability.get("reason")
        return {"available": False, "self_update": supported,
                **({"reason": reason} if reason in _STATUS_REASONS else {}), **observed}, True

    def _helper(self, python, agent, runtime, payload):
        script = ("import sys; sys.path[:0]=sys.argv[1:3]; "
                  "from astrid.installer.update_job import main; main()")
        env = {key: value for key, value in os.environ.items()
               if key not in {"ASTRID_INSTALL_MANIFEST_URL", "PYTHONPATH", "PYTHONHOME"}}
        result = subprocess.run([str(python), "-I", "-B", "-c", script, str(agent), str(runtime)],
                                input=json.dumps(payload), text=True, capture_output=True,
                                timeout=300, env=env)
        failure_reason = "update-record-failed" if payload.get("action") == "accept" else "inputs-unavailable"
        failure_message = ("The update request could not be saved safely." if failure_reason == "update-record-failed"
                           else "Update inputs are unavailable or invalid.")
        try:
            value = json.loads(result.stdout)
        except (TypeError, json.JSONDecodeError):
            raise UpdateRefusal(failure_reason, failure_message) from None
        if result.returncode:
            helper_reason = value.get("reason") if isinstance(value, dict) else None
            helper_message = value.get("message") if isinstance(value, dict) else None
            if helper_reason in _STATUS_REASONS:
                raise UpdateRefusal(helper_reason, helper_message or failure_message)
            raise UpdateRefusal(failure_reason, failure_message)
        if not isinstance(value, dict):
            raise UpdateRefusal(failure_reason, failure_message)
        return value

    def _selection(self, *, allow_pending=False, require_autostart=True, windows_task_only=False):
        daemon = self.daemon
        identity = normalize_startup_identity(daemon.startup_identity)
        if identity["managed_by"] == "source":
            raise UpdateRefusal("source", "This Astrid runs from source checkouts; update those instead.")
        if identity["managed_by"] == "pinokio":
            raise UpdateRefusal("pinokio", "Update Astrid using Pinokio's Update button.")
        if daemon.startup_identity_instance_id != daemon.instance_id:
            raise ValueError("startup identity is not bound to the live owner")
        snapshots = {}
        selection_path = _install_record_path(Path.home())
        selected = _json(selection_path, snapshots)
        if require_autostart:
            _assert_autostart_supported(selected)
        if selected.get("owner") != INSTALL_RECORD_OWNER or selected.get("uninstalled"):
            raise ValueError("installer ownership required")
        root = _path(selected.get("program_root"))
        data = _path(selected.get("data_root"))
        if (_path(selected.get("realm_root")) != daemon.root
                or selected.get("realm_id") != daemon.service.realm["id"]
                or daemon.support_root != data / "runtime"):
            raise ValueError("selected workspace does not match the live owner")
        marker = _json(root / "install.json", snapshots)
        for record in (selected, marker):
            if (record.get("owner") != INSTALL_RECORD_OWNER or record.get("managed_by") is not None
                    or _path(record.get("data_root")) != data):
                raise ValueError("installer owner, management or data root mismatch")
        journal = root / "update-transaction.json"
        if journal.exists() or journal.is_symlink():
            transaction = _json(journal, snapshots)
            if not allow_pending and transaction.get("step") not in {"complete", "rolled_back"}:
                raise UpdateRefusal("recovery-needed", "The installer must recover its pending update first. Run the install line.")
        try:
            pointer = _bytes(root / "current")
        except FileNotFoundError:
            # A Windows R0 install has no version pointer. Status may hand it to the helper, which
            # refuses the upgrade; the sign-in task check runs there, on a cache miss. Any other
            # case, and any pending journal, refuses as before.
            if not windows_task_only or sys.platform != "win32" or journal.exists() or journal.is_symlink():
                raise
            return (selection_path, snapshots, None, _path(daemon._identity_agent_checkout),
                    _path(daemon._identity_runtime_checkout), 0)
        snapshots[root / "current"] = pointer
        name = pointer.decode("utf-8").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
            raise ValueError("invalid current version")
        folder = root / "versions" / name
        version = _json(folder / "version.json", snapshots)
        manifest = _json(folder / "manifest.json", snapshots)
        release = manifest.get("release", 0)
        if type(release) is not int or release < 0 or release != identity["release"]:
            raise ValueError("installed release differs from the live owner")
        if normalize_startup_identity(version.get("identity", identity)) != identity:
            raise ValueError("version identity differs from the live owner")
        if "identity" in selected and normalize_startup_identity(selected["identity"]) != identity:
            raise ValueError("selection identity differs from the live owner")
        if _path(version.get("root")) != folder:
            raise ValueError("current version is outside the managed directory")
        profile_path = _path(version.get("profile"))
        if not profile_path.is_relative_to(folder):
            raise ValueError("profile is outside the selected version")
        profile = _json(profile_path, snapshots)
        if profile.get("profile") != "astrid":
            raise ValueError("selected profile is not astrid")
        agent = _path(profile.get("source_checkout"))
        runtime = _path(profile.get("runtime_checkout"))
        if (not agent.is_relative_to(folder) or not runtime.is_relative_to(folder)
                or agent != Path(daemon._identity_agent_checkout or "")
                or runtime != Path(daemon._identity_runtime_checkout or "")):
            raise ValueError("selected checkouts do not match the live owner")
        python = Path(version.get("python", ""))
        # A venv interpreter itself may be a link; its containing directories
        # must belong to this selected version.
        if not python.is_absolute() or not _path(str(python.parent)).is_relative_to(folder) or not python.is_file():
            raise ValueError("selected Python is outside the version")
        return selection_path, snapshots, python, agent, runtime, release

    @contextmanager
    def _installer_idle(self, selection_path):
        lock_path = _installer_lock_path(selection_path)
        # Do not create installer state on refusal. An absent lock has no
        # active holder; future execution must reacquire the real installer lock.
        if not lock_path.exists() and not lock_path.is_symlink():
            yield
            return
        _path(str(lock_path))
        with lock_path.open("r+b") as stream:
            try:
                platform.lock_file(stream.fileno(), blocking=False)
            except BlockingIOError:
                raise UpdateRefusal("installer-busy", "The Astrid installer is already running.") from None
            try:
                yield
            finally:
                platform.unlock_file(stream.fileno())

    def pack_management_installation(self):
        """The selected installation's (python, agent, runtime) when it carries the
        pack-management helper, else None.

        Reads only the selection and install records, starts nothing and never
        raises: an unreadable or helper-less installation simply omits support.
        """
        try:
            selection = self._selection(allow_pending=True, require_autostart=False)
        except (UpdateRefusal, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return None
        python, agent, runtime = selection[2:5]
        if python is None or not _pack_management_helper_path(agent).is_file():
            return None
        return python, agent, runtime

    def request(self):
        if not self._lock.acquire(blocking=False):
            raise UpdateRefusal("update-busy", "An update request is already being prepared.")
        try:
            # The Agent owns the locked reconciliation. It must decide whether
            # an earlier operation continues, has a terminal result, or allows
            # a new preparation before Runtime fetches any update inputs.
            selection_path, snapshots, python, agent, runtime, installed = self._selection(
                allow_pending=True, require_autostart=False)
            selected_record = json.loads(snapshots[selection_path])
            root = Path(selected_record["program_root"])
            data = Path(selected_record["data_root"])
            old_version_name = snapshots[root / "current"].decode("utf-8").strip()
            old_version = json.loads(snapshots[root / "versions" / old_version_name / "version.json"])
            p1 = self._helper(python, agent, runtime, {
                "action": "reconcile", "root": str(root), "data_root": str(data),
                "selection_path": str(selection_path), "old_instance_id": self.daemon.instance_id,
                "old_identity": self.daemon.startup_identity, "old_version": old_version,
            })
            if not isinstance(p1, dict):
                raise UpdateRefusal("busy", "The update reconciliation result is incomplete; no job was launched.")
            disposition, prior = p1.get("disposition"), p1.get("job")
            if disposition == "continued-existing":
                operation_id = prior.get("operation_id") if isinstance(prior, dict) else None
                if (not isinstance(operation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", operation_id)
                        or prior.get("state") not in {"launching", "active"}):
                    raise UpdateRefusal("busy", "The continued update is not safely acknowledged; no job was launched.")
                # The locked reconciler already performed the sole native
                # submission. This response must never launch it again.
                return {"accepted": True, "state": "accepted", "operation_id": operation_id,
                        "message": "Update continued."}
            if disposition in {"recovered-this-request", "confirmed-prior"}:
                operation_id = prior.get("operation_id") if isinstance(prior, dict) else None
                state = prior.get("state") if isinstance(prior, dict) else None
                if (not isinstance(operation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", operation_id)
                        or state not in {"updated", "rolled_back", "failed"}):
                    raise UpdateRefusal("busy", "The reconciled update result is incomplete; no job was launched.")
                # The HTTP boundary consumes this private discriminator to
                # create H3.  It never crosses the frozen accepted POST wire
                # contract because this path is a 409 reconciliation result.
                return {"accepted": False, "state": state, "operation_id": operation_id,
                        "message": prior.get("message") or prior.get("result") or state,
                        "disposition": disposition}
            if disposition != "prepare-new":
                remediation = p1.get("remediation") if isinstance(p1, dict) else None
                raise UpdateRefusal("busy", "The update reconciliation did not grant preparation; no job was launched.",
                                    remediation=remediation or "M1")

            _assert_autostart_supported(selected_record, post=True)
            temporary = None
            accepted = False
            operation_id = None
            try:
                temporary_base = Path(tempfile.gettempdir()).resolve(strict=True)
                temporary = Path(tempfile.mkdtemp(prefix="astrid-update-", dir=temporary_base))
                platform.owner_only(temporary, directory=True)
                with self._installer_idle(selection_path):
                    # C1 owns the blocker report and the final destructive fence.
                    # This is only its read-only preflight; no stop authority here.
                    assert_interruption_safe(self.daemon.root)
                    request = {"directory": str(temporary), "installed_release": installed,
                               "manifest_url": MANIFEST_URL,
                               "bootstrap_url": WINDOWS_BOOTSTRAP_URL if sys.platform == "win32" else BOOTSTRAP_URL}
                    metadata = self._helper(python, agent, runtime, request)
                    # Validate selected bytes again in the parent at the point
                    # of consumption; helper metadata is not upstream verification.
                    from hashlib import sha256
                    for input_name in ("manifest", "bootstrap"):
                        path = temporary / input_name
                        if not platform.is_owner_only(path):
                            raise ValueError("selected input is no longer private")
                        raw = _bytes(path, limit=2 * MAX_METADATA_BYTES)
                        if sha256(raw).hexdigest() != metadata[input_name + "_sha256"]:
                            raise ValueError("selected input changed")
                    target = metadata["release"]
                    if type(target) is not int or target <= installed:
                        raise ValueError("target release must be an integer newer than installed")
                    for path, raw in snapshots.items():
                        if _bytes(path) != raw:
                            raise ValueError("selected installation changed during preparation")
                    from uuid import uuid4
                    operation_id = uuid4().hex
                    job_name = "astrid-update-" + operation_id
                    log_path = root / "logs" / (job_name + ".log")
                    durable = {
                        "action": "accept", "root": str(root), "data_root": str(data),
                        "selection_path": str(selection_path), "old_instance_id": self.daemon.instance_id,
                        "old_identity": self.daemon.startup_identity, "old_version": old_version,
                        "metadata": {
                            "manifest_path": str(temporary / "manifest"),
                            "bootstrap_path": str(temporary / "bootstrap"),
                            "manifest_sha256": metadata["manifest_sha256"],
                            "bootstrap_sha256": metadata["bootstrap_sha256"],
                            "release": target,
                        },
                        "job_name": job_name, "operation_id": operation_id, "log_path": str(log_path),
                    }
                # The helper owns the K2 lock/write. Release the F1a read-only
                # probe lock first so accept can reacquire the real installer lock.
                try:
                    job = self._helper(python, agent, runtime, durable)
                except Exception:
                    current = _read_bounded_object(root / "install.json") or {}
                    current_job = current.get("update_job")
                    if isinstance(current_job, dict) and current_job.get("operation_id") == operation_id:
                        accepted = True
                        raise UpdateRefusal("accept-acknowledgement-unknown", "The update request was saved; check update status before taking another action.") from None
                    raise
                if not isinstance(job, dict):
                    raise UpdateRefusal("busy", "The update acceptance result is incomplete; no job was launched.")
                returned_operation = job.get("operation_id")
                returned_state = job.get("state")
                if returned_operation != operation_id:
                    # The Agent may have reconciled an older operation under
                    # the installer lock. That explicit recovery ends this
                    # request; only a newly accepted matching ID may launch.
                    if returned_state in {"updated", "rolled_back", "failed"}:
                        # A legacy accept reply lacks the durable confirmation
                        # needed to report a terminal recovery result.
                        raise UpdateRefusal(
                            "acknowledgement-unknown",
                            "The update result is uncertain. Check update status before taking another action.",
                        )
                    raise UpdateRefusal("busy", "The unresolved update was not safely reconciled; no job was launched.")
                if returned_state not in {"accepted", "launching", "active"}:
                    raise UpdateRefusal("busy", "The update is not accepted for launch.")
                accepted = True
                # Launcher acknowledgement can be lost after OS acceptance.
                # Keep the durable job active and never retry it here.
                try:
                    if self.launcher is not None:
                        launch_result = self.launcher(job)
                    else:
                        launch_result = self._helper(
                            python, agent, runtime,
                            {"action": "launch", "root": str(root), "operation_id": operation_id},
                        )
                    if isinstance(launch_result, dict) and launch_result.get("launch_status") in {"failed", "refused"}:
                        reason = str(launch_result.get("launch_error") or "The operating system rejected the update job.")
                        raise UpdateRefusal("launch-failed", "Update launch failed: " + " ".join(reason.split())[:180])
                    if isinstance(launch_result, dict) and launch_result.get("launch_status") in {"unknown", "launching"}:
                        raise UpdateRefusal("launch-acknowledgement-unknown", "The update may have launched; check update status before taking another action.")
                except UpdateRefusal as exc:
                    if exc.details.get("reason") in {"launch-failed", "updater-unavailable"}:
                        raise
                    raise UpdateRefusal("launch-acknowledgement-unknown", "The update was accepted; check update status before taking another action.") from None
                except Exception:
                    raise UpdateRefusal("launch-acknowledgement-unknown", "The update was accepted; check update status before taking another action.") from None
                return {"accepted": True, "state": job.get("state", "accepted"),
                        "operation_id": operation_id, "message": "Update accepted."}
            finally:
                # Inputs belong to the durable job after acceptance; cleanup
                # remains with the worker/job lifecycle owner.
                if not accepted and temporary is not None:
                    shutil.rmtree(temporary, ignore_errors=True)
        except ConflictError:
            raise
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            # Runtime log only: the exception text must never reach the response.
            # The step is the innermost traceback frame (function, file, line).
            frames = traceback.extract_tb(exc.__traceback__)
            last = frames[-1] if frames else None
            _LOGGER.warning(
                "update request refused as selection-or-inputs-invalid; swallowed %s: %s (step=%s at %s:%s)",
                type(exc).__name__, " ".join(str(exc).split())[:500],
                last.name if last else "unknown", Path(last.filename).name if last else "unknown",
                last.lineno if last else 0)
            raise UpdateRefusal("selection-or-inputs-invalid", "The selected installation or update inputs do not match this running Astrid.") from None
        finally:
            self._lock.release()


def update_admission(daemon):
    if daemon is None:
        raise AuthorizationError("update owner context is unavailable")
    return daemon.update_admission


class PackManagementRefusal(ConflictError):
    """A pack-management v1 operation the selected installation cannot serve."""

    def __init__(self, reason, message):
        super().__init__(message, details={"reason": reason})


def _pack_management_helper_path(agent):
    # The managed helper entry beside astrid/installer/update_job.py in the
    # selected installation's Agent checkout.
    return Path(agent) / "astrid" / "installer" / "pack_management.py"


def _pack_management_ids(value, field):
    if not isinstance(value, list) or len(value) > _PACK_MANAGEMENT_IDENTITIES:
        raise InvalidRequestError(f"pack management {field} must be a bounded list of ids")
    ids = []
    for item in value:
        if not isinstance(item, str) or not _PACK_MANAGEMENT_ID.fullmatch(item):
            raise InvalidRequestError(f"pack management {field} must contain ids only")
        ids.append(item)
    if len(set(ids)) != len(ids):
        raise InvalidRequestError(f"pack management {field} must not repeat an id")
    return ids


def _pack_management_identities(value):
    if not isinstance(value, dict) or len(value) > _PACK_MANAGEMENT_IDENTITIES:
        raise InvalidRequestError("pack management identities must be a bounded object")
    for pack_id, identity in value.items():
        if (not isinstance(pack_id, str) or not _PACK_MANAGEMENT_ID.fullmatch(pack_id)
                or not isinstance(identity, str) or not identity or len(identity) > 256):
            raise InvalidRequestError("pack management identities must map pack ids to staged identities")
    return dict(value)


def _pack_management_review(value):
    """Pass the bounded staged decision through intact. The Agent re-stages it."""
    fields = {"commit", "release", "source", "decision", "roots", "staged", "removed", "dependents"}
    if not isinstance(value, dict) or set(value) != fields:
        raise InvalidRequestError("pack management requires the complete staged review")
    for field in ("commit", "release", "source", "decision"):
        pattern = r"[a-f0-9]{40}" if field == "commit" else r"[a-f0-9]{64}"
        if not isinstance(value[field], str) or not re.fullmatch(pattern, value[field]):
            raise InvalidRequestError(f"pack management review has invalid {field}")
    review = dict(value)
    for field in ("roots", "removed", "dependents"):
        review[field] = _pack_management_ids(value[field], field)
    review["staged"] = _pack_management_identities(value["staged"])
    if any(not re.fullmatch(r"[a-f0-9]{64}", digest) for digest in review["staged"].values()):
        raise InvalidRequestError("pack management review has an invalid staged digest")
    if not review["roots"] or not set(review["roots"]).issubset(review["staged"]):
        raise InvalidRequestError("pack management review is missing a staged root")
    return review


def _pack_management_payload(body):
    """Validate the fixed pack-management v1 request envelope."""
    if not isinstance(body, dict):
        raise InvalidRequestError("pack management request must be a JSON object")
    if type(body.get("version")) is not int or body["version"] != PACK_MANAGEMENT_VERSION:
        raise InvalidRequestError("pack management version must be 1")
    action = body.get("action")
    if action not in _PACK_MANAGEMENT_ACTIONS:
        raise InvalidRequestError("pack management action must be view, preview, commit or cancel")
    if set(body) - _PACK_MANAGEMENT_FIELDS[action]:
        raise InvalidRequestError("pack management request has an unexpected field")
    payload = {"version": PACK_MANAGEMENT_VERSION, "action": action}
    if action in _PACK_MANAGEMENT_SELECTION_ACTIONS:
        revision = body.get("revision")
        if type(revision) is not int or revision < 0:
            raise InvalidRequestError("pack management revision must be a non-negative integer")
        payload["revision"] = revision
        payload["selected"] = _pack_management_ids(body.get("selected"), "selected")
        payload["declined"] = _pack_management_ids(body.get("declined"), "declined")
    if action == "commit":
        payload["identities"] = _pack_management_identities(body.get("identities"))
        payload["review"] = _pack_management_review(body.get("review"))
    if action == "commit" or action == "cancel":
        # The Agent helper's own contract: 32 lowercase hex, forwarded unchanged.
        attempt_id = body.get("attempt_id")
        if not isinstance(attempt_id, str) or not _PACK_MANAGEMENT_ATTEMPT_ID.fullmatch(attempt_id):
            raise InvalidRequestError("pack management attempt_id must be 32 lowercase hex characters")
        payload["attempt_id"] = attempt_id
    return payload


def _run_pack_management_helper(python, agent, runtime, payload):
    """Run one pack-management action in the selected installation's Python.

    A staged install runs its installed package. Prepending the checkout
    shadows site-packages and prevents Agent from authenticating its own
    version-owned release manifest. Never fall back to source in that case.
    """
    prefix = Path(python).parent.parent
    if prefix.name == "py" and prefix.parent.parent.name == "versions":
        script = (
            "import sys; from pathlib import Path; "
            "prefix = Path(sys.prefix); "
            "prefix == Path(sys.executable).parent.parent or sys.exit(1); "
            f"import {PACK_MANAGEMENT_HELPER} as helper; "
            "Path(helper.__file__).resolve().is_relative_to(prefix) or sys.exit(1); "
            "helper.main()"
        )
    else:
        # Legacy checkout-only installations have no version-owned Python package.
        script = ("import sys; sys.path[:0]=sys.argv[1:3]; "
                  f"from {PACK_MANAGEMENT_HELPER} import main; main()")
    env = {key: value for key, value in os.environ.items()
           if key not in {"ASTRID_INSTALL_MANIFEST_URL", "PYTHONPATH", "PYTHONHOME"}}
    try:
        # The helper's bounded runtime is the authority: 300 seconds, however
        # much shorter the caller's own request timeout (the client's is 30).
        result = subprocess.run([str(python), "-I", "-B", "-c", script, str(agent), str(runtime)],
                                input=json.dumps(payload), text=True, capture_output=True,
                                timeout=300, env=env)
    except (OSError, subprocess.SubprocessError):
        # A selected interpreter that cannot start, or a helper that overruns,
        # is an installation that cannot serve pack management: refuse cleanly
        # rather than surfacing an internal error.
        raise PackManagementRefusal(
            "helper-unavailable", "Pack management is unavailable in this installation.") from None
    try:
        value = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError):
        raise PackManagementRefusal("helper-unavailable", "Pack management is unavailable in this installation.") from None
    if result.returncode:
        reason = value.get("reason") if isinstance(value, dict) else None
        message = value.get("message") if isinstance(value, dict) else None
        raise PackManagementRefusal(reason or "refused", message or "Pack management was refused.")
    if not isinstance(value, dict):
        raise PackManagementRefusal("helper-unavailable", "Pack management is unavailable in this installation.")
    return value


class PackManagementAdmission:
    """Pack management v1 for the door: one fixed JSON operation.

    The Runtime validates the envelope and cancels locally; the selected
    installation's Python owns the view, the add/remove preview and the commit.
    No installer record, pack inventory entry, lease or project element is
    written here.
    """

    def __init__(self, daemon):
        self.daemon = daemon

    def request(self, body):
        payload = _pack_management_payload(body)
        if payload["action"] == "cancel":
            # Cancellation is local: an attempt holds nothing durable to release.
            return {"version": PACK_MANAGEMENT_VERSION, "cancelled": True,
                    "attempt_id": payload["attempt_id"]}
        installation = self._installation()
        if installation is None:
            raise PackManagementRefusal("helper-unavailable", "Pack management is unavailable in this installation.")
        return _run_pack_management_helper(*installation, payload)

    def _installation(self):
        admission = getattr(self.daemon, "update_admission", None)
        return admission.pack_management_installation() if admission is not None else None


def pack_management_admission(daemon):
    if daemon is None:
        raise AuthorizationError("pack management owner context is unavailable")
    return PackManagementAdmission(daemon)


_JOB_STATES = {"accepted", "launching", "active", "updated", "rolled_back", "failed", "recovery-needed"}
def _read_bounded_object(path):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_METADATA_BYTES:
            return None
        raw = path.read_bytes()
        if len(raw) > MAX_METADATA_BYTES:
            return None
        value = json.loads(raw)
        return value if isinstance(value, dict) else None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None


def _terminal_success_verified(root, selected, job, transaction, state):
    """Corroborate the selected version and live owner without changing either."""
    try:
        name = _bytes(root / "current").decode("utf-8").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
            return False
        folder = root / "versions" / name
        version = _json(folder / "version.json", {})
        expected = transaction.get("candidate" if state == "updated" else "old")
        if (not isinstance(expected, dict) or version != expected
                or version.get("root") != str(folder)):
            return False
        identity = normalize_startup_identity(version.get("identity"))
        if state == "updated":
            if identity != {"release": job.get("target_release"), "managed_by": None}:
                return False
        elif version != job.get("old_version") or identity != normalize_startup_identity(job.get("old_identity")):
            return False
        if "identity" in selected and normalize_startup_identity(selected["identity"]) != identity:
            return False
        data = _path(selected.get("data_root"))
        discovery = _json(data / "runtime" / "discovery.json", {})
        instance = discovery.get("runtime_instance_id")
        endpoint = discovery.get("endpoint") or discovery.get("door_endpoint")
        old_instance = job.get("old_instance_id")
        if (not isinstance(old_instance, str) or not old_instance
                or not isinstance(instance, str) or not instance or instance == old_instance
                or not isinstance(endpoint, str) or not endpoint):
            return False
        from .identity import validate_live_owner_identity
        from .runtime_boundary import LocalRuntimeBoundary
        health = LocalRuntimeBoundary().owner_startup_identity(endpoint=endpoint, instance_id=instance)
        return (isinstance(health, dict) and health.get("status") == "ok"
                and validate_live_owner_identity(health, instance_id=instance) == identity)
    except (OSError, ValueError, TypeError, KeyError, UnicodeDecodeError):
        return False


_OBSERVED_STATES = frozenset({"failed", "recovery-needed"})
# install.json states a positively dead worker can still leave unresolved.
_OBSERVABLE_JOB_STATES = frozenset({"launching", "active"})


def _observed_job(value):
    """Return the Agent's observed_job when it is a well-formed, unpersisted observation, else None."""
    if not isinstance(value, dict):
        return None
    operation_id = value.get("operation_id")
    message = value.get("message")
    if (value.get("state") not in _OBSERVED_STATES or value.get("persisted") is not False
            or not isinstance(operation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", operation_id)
            or not isinstance(message, str)):
        return None
    return value


def read_update_status(home=None, *, available=False, reason=None, self_update=False, observed_job=None,
                       remediation=None, selection_unreadable=False):
    """Project update status: self_update, and a reason in every state ("none" when available).

    The reason is for the App to explain itself; anything not classified reads
    needs-repair. Older Apps ignore keys they do not know. An observed_job from
    the Agent's availability reply is applied read-only; nothing is written.

    State recovery-needed says what POST /v1/update says for the same cause, never a policy
    reason such as autostart-off. A source, launcher-started or Pinokio Runtime keeps source,
    local-launcher or managed-elsewhere, which POST refuses with before any recovery.
    Otherwise: busy with remediation M1 (wait while another request holds the update lock), as
    the route normalizes a recovery refusal; or needs-repair where install.json, the journal or
    the selection is unreadable or mismatched, which POST refuses as selection-or-inputs-invalid.
    """
    result = dict(_read_update_status(home, available=available, observed_job=observed_job))
    cause = result.pop("_cause", None)
    result["self_update"] = self_update is True
    if result.get("state") == "recovery-needed":
        if reason in {"source", "managed-elsewhere", "local-launcher"}:
            # POST refuses a source or launcher-owned Runtime by identity, before any recovery.
            result["reason"] = reason
        elif cause == "unreadable" or selection_unreadable:
            result["reason"] = "needs-repair"
        else:
            result["reason"] = "busy"
            result["remediation"] = "wait" if remediation == "wait" else "M1"
    elif result["available"]:
        result["reason"] = "none"
    else:
        result["reason"] = reason if reason in _REPORTED_REASONS else "needs-repair"
    return result


def _read_update_status(home=None, *, available=False, observed_job=None):
    """Read the authoritative accepted job and C2 journal without recovery."""
    def none():
        return {"available": bool(available), "state": "none"}

    def recovery_needed(cause="update"):
        # _cause is private: read_update_status drops it after choosing the reason.
        return {"available": bool(available), "state": "recovery-needed", "result": "Recovery needed.",
                "_cause": cause}

    home = Path(home) if home is not None else Path.home()
    selected = _read_bounded_object(_install_record_path(home)) or {}
    if selected.get("owner") != INSTALL_RECORD_OWNER:
        return none()
    root_text = selected.get("program_root")
    if not isinstance(root_text, str) or not Path(root_text).is_absolute():
        return none()
    try:
        root = _path(root_text)
    except (OSError, ValueError):
        return none()
    try:
        install_path = _path(str(root / "install.json"))
    except (OSError, ValueError):
        return none()
    install = _read_bounded_object(install_path)
    if install is None:
        return recovery_needed("unreadable")
    if (install.get("owner") != INSTALL_RECORD_OWNER
            or install.get("data_root") != selected.get("data_root")):
        return recovery_needed("unreadable")
    job = install.get("update_job")
    journal_path = root / "update-transaction.json"
    journal_exists = journal_path.exists() or journal_path.is_symlink()
    transaction = _read_bounded_object(journal_path) if journal_exists else None
    journal_corrupt = (journal_exists and (transaction is None
                       or not isinstance(transaction.get("step"), str) or not transaction.get("step")))
    # POST cannot read an unreadable journal (selection-or-inputs-invalid); the Agent reconciles the rest.
    cause = "unreadable" if journal_exists and transaction is None else "update"
    if not isinstance(job, dict):
        if journal_corrupt or (transaction and transaction.get("step") not in {"complete", "rolled_back"}):
            return recovery_needed(cause)
        return none()
    raw_state = job.get("state")
    state = raw_state
    if state not in _JOB_STATES:
        state = "recovery-needed"
    operation_id = job.get("operation_id")
    if not isinstance(operation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", operation_id):
        state = "recovery-needed"
    transaction = transaction or {}
    step = transaction.get("step")
    terminal_steps = {"complete", "rolled_back"}
    journal_job = transaction.get("update_job")
    if isinstance(journal_job, dict) and "operation_id" in journal_job:
        matched = (journal_job.get("operation_id") == operation_id
                   and (job.get("transaction_id") is None
                        or job.get("transaction_id") == transaction.get("operation_id")))
    else:
        matched = (job.get("transaction_id") is not None
                   and job.get("transaction_id") == transaction.get("operation_id"))
    if journal_corrupt:
        state = "recovery-needed"
    elif (state == "accepted"
          or (state == "launching" and job.get("launch_status") != "acknowledged")):
        # A durable acceptance or registration is not proof of a native launch
        # acknowledgement. It stays unresolved until an explicit Update asks
        # the installer to reconcile it.
        state = "recovery-needed"
    elif state in {"updated", "rolled_back", "failed", "recovery-needed"} and step and step not in terminal_steps:
        # A terminal result cannot be validated by an unfinished transaction.
        state = "recovery-needed"
    elif step and step not in terminal_steps:
        state = "active" if matched and _installer_lock_held(home) else "recovery-needed"
    elif step in terminal_steps and matched and state in {"accepted", "active"}:
        # C2 finished but its durable F1 result did not. A held installer lock
        # means the worker still owns the final result write; after release,
        # report the unresolved handoff without inferring success or rollback.
        state = "active" if _installer_lock_held(home) else "recovery-needed"
    elif state in {"updated", "rolled_back", "failed"}:
        transaction_id = job.get("transaction_id")
        bound = (state != "failed" or "transaction_id" in job
                 or (isinstance(journal_job, dict) and journal_job.get("operation_id") == operation_id))
        if bound:
            linked = (transaction.get("format") == "astrid-install-update/v1"
                      and step in terminal_steps and isinstance(journal_job, dict)
                      and journal_job.get("operation_id") == operation_id
                      and isinstance(transaction_id, str) and bool(re.fullmatch(r"[0-9a-f]{32}", transaction_id))
                      and transaction_id == transaction.get("operation_id"))
            expected_step = {"updated": "complete", "rolled_back": "rolled_back"}.get(state)
            if (not linked or (expected_step is not None
                    and (step != expected_step or not _terminal_success_verified(root, selected, job, transaction, state)))):
                state = "recovery-needed"
    # A positively dead worker's observation settles only an install.json job still
    # launching or active, for this operation. A terminal record is never overridden.
    observed = _observed_job(observed_job)
    if not (observed is not None and raw_state in _OBSERVABLE_JOB_STATES
            and observed["operation_id"] == operation_id):
        observed = None
    else:
        state = observed["state"]
    outcome = state if state in {"updated", "rolled_back", "failed"} else None
    api_state = "active" if state in {"accepted", "launching", "active"} else "terminal" if outcome else state
    result = "Recovery needed." if state == "recovery-needed" else job.get("result") or job.get("message") or (outcome or api_state)
    if observed is not None:
        result = observed["message"]
    if not isinstance(result, str):
        result = state
    result = " ".join(result.split())[:240]
    output = {"available": bool(available), "state": api_state, "operation_id": str(operation_id or "")[:80],
              "result": result}
    if outcome:
        output["outcome"] = outcome
    if observed is not None:
        output["persisted"] = False
    for key in ("target_release", "accepted_at"):
        if isinstance(job.get(key), (int, str)):
            output[key] = job[key]
    job_name = job.get("job_name")
    if isinstance(job_name, str) and job_name:
        output["job_name"] = " ".join(job_name.split())[:160]
    for key, limit in (("launch_status", 80), ("launch_error", 240),
                       ("cleanup_status", 80), ("cleanup_error", 240)):
        value = job.get(key)
        if isinstance(value, str) and value:
            output[key] = " ".join(value.split())[:limit]
    residue = job.get("cleanup_residue", job.get("residue"))
    if isinstance(residue, str) and residue:
        output["cleanup_residue"] = " ".join(residue.split())[:160]
    elif isinstance(residue, list):
        items = [" ".join(item.split())[:120] for item in residue if isinstance(item, str) and item.strip()]
        if items:
            output["cleanup_residue"] = items[:5]
    historical_residue = install.get("update_job_residue")
    if isinstance(historical_residue, list):
        rows = []
        for item in historical_residue[-5:]:
            if not isinstance(item, dict):
                continue
            row = {}
            for key, limit in (("operation_id", 32), ("cleanup_status", 80),
                               ("cleanup_error", 200), ("residue", 160)):
                value = item.get(key)
                if isinstance(value, str) and value:
                    row[key] = " ".join(value.split())[:limit]
            descriptor = item.get("descriptor")
            if isinstance(descriptor, dict) and isinstance(descriptor.get("name"), str):
                row["job_name"] = " ".join(descriptor["name"].split())[:160]
            if row:
                rows.append(row)
        if rows:
            output["owned_residue"] = rows
    log = job.get("log_path")
    if isinstance(log, str) and Path(log).is_absolute():
        try:
            log_path = Path(os.path.abspath(log))
            if log_path.is_relative_to(root):
                safe = True
                for candidate in (log_path, *log_path.parents):
                    if candidate == root:
                        break
                    if candidate.exists() or candidate.is_symlink():
                        if candidate.is_symlink():
                            safe = False
                            break
                if (safe and len(str(log_path)) <= 1024 and log_path.is_file() and not log_path.is_symlink()
                        and stat.S_ISREG(log_path.stat().st_mode) and platform.is_owner_only(log_path)):
                    output["log_path"] = str(log_path)
        except (OSError, ValueError):
            pass
    if state == "none":
        output.pop("result", None)
    output["_cause"] = cause
    return output


def _installer_lock_path(selection_path):
    # The selection record is the installer lock's sibling on every platform.
    return selection_path.parent / "astrid-install.lock"


def _installer_lock_held(home):
    lock_path = _installer_lock_path(_install_record_path(Path(home)))
    if lock_path.is_symlink() or not lock_path.is_file():
        return False
    try:
        _path(str(lock_path))
        with lock_path.open("r+b") as stream:
            try:
                platform.lock_file(stream.fileno(), blocking=False)
            except BlockingIOError:
                return True
            platform.unlock_file(stream.fileno())
            return False
    except (OSError, ValueError):
        # Inability to determine lock ownership is not evidence of a worker.
        return False
