"""Real retained custody spawn of the Agent host with installed packs (E1, installed host-spawn matrix).

The Runtime is started for real (``runtime_protocol start --worker-profile``), its
local worker start spawns the real Agent generic host under retained custody, and
the installed collection holds one verified pack and one whose definitions record
was edited after install. The evidence is the assertions:

* the verified host argv carries ``--pack-root`` for the installed granted root and
  none for the refused one;
* the granted pack's executor registers and a task on it runs to ``succeeded``;
* the ungranted pack is named in discovery.json with its reason and never registers.

The automatic host-spawn matrix installs both distributions into the same interpreter.
A missing installed RECORD or git prerequisite is a failure on every OS.
"""
from __future__ import annotations

import hashlib
import importlib.metadata as metadata
import json
import os
import subprocess
import sys
import sysconfig
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest


PACK_YAML = """schema_version: 3
id: {pack}
name: {name}
version: 1.0.0
pack_api: "2.3"
documentation: {{kind: none, reason: Custody spawn fixture.}}
"""


def _executor(pack):
    return json.dumps({"schema_version": 1, "id": f"{pack}.echo", "name": "Echo", "kind": "external", "version": "1.0",
        "command": {"argv": ["{python_exec}", "-c",
            f"from pathlib import Path; Path('{{out}}/answer.txt').write_text('{pack} ran')"]},
        "outputs": [{"name": "answer", "type": "file", "path_template": "{out}/answer.txt", "artifact_type": "text/plain"}],
        "metadata": {"resource_keys": ["cpu"], "estimated_scratch_bytes": 1}})


def _source_repository(root):
    for pack in ("granted", "ungranted"):
        folder = root / "packs" / pack
        (folder / "executors" / "echo").mkdir(parents=True)
        (folder / "pack.yaml").write_text(PACK_YAML.format(pack=pack, name=pack.title()))
        (folder / "executors" / "echo" / "executor.yaml").write_text(_executor(pack))
    git = ["git", "-C", str(root), "-c", "user.name=fixture", "-c", "user.email=fixture@example.test"]
    subprocess.run([*git, "init", "-q", "-b", "main"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "fixture"], check=True)
    return root


def _installed_record(name, site):
    """RECORD of the installed dist-info; ambient sys.path entries (a checkout's *.egg-info) have none."""
    for dist in metadata.Distribution.discover(name=name, path=[str(site)]):
        record = dist.read_text("RECORD")
        if record is not None:
            return record
    raise AssertionError(f"{name} has no installed RECORD beneath {site}")


def _selected_interpreter_identity(python):
    """Pin the selected launcher and its live kernel image before host spawn.

    A macOS framework launcher execs Python.app; resolving its filesystem
    aliases does not identify that image. This fixture selects its own
    installed interpreter, so query that process independently of the host.
    """
    from runtime_protocol import platform as runtime_platform

    assert python == Path(os.path.abspath(sys.executable)), "fixture must select its installed interpreter"
    observed = Path(runtime_platform.process_executable(os.getpid()))
    assert observed.is_absolute(), "selected interpreter kernel image is not absolute"
    kernel = observed.resolve(strict=True)
    assert kernel.is_file(), "selected interpreter kernel image is not a file"
    return {
        "host_executable": str(python),
        "host_artifact_digest": "sha256:" + hashlib.sha256(python.read_bytes()).hexdigest(),
        "host_os_executable": str(kernel),
        "host_os_artifact_digest": "sha256:" + hashlib.sha256(kernel.read_bytes()).hexdigest(),
    }


def _worker_profile(base, support, python, *, include_granted_pack=False):
    from astrid.core.gateway.dispatch import compose_profile_handoff
    from runtime_protocol import platform as runtime_platform
    from runtime_protocol.local_worker import _digest
    from runtime_protocol.local_worker_composition import _owner_machine_id
    from runtime_protocol.verified_host_launch import raw_digest, source_checkout_closure

    site = Path(sysconfig.get_paths()["purelib"]).resolve()
    records = {name: hashlib.sha256(_installed_record(name, site).encode()).hexdigest()
        for name in ("astrid", "astrid-runtime")}
    interpreter = _selected_interpreter_identity(python)
    print(json.dumps({"installed_profile_interpreter": interpreter}, sort_keys=True))
    runtime_platform.private_directory(support)
    assert runtime_platform.is_owner_only(support, directory=True), support
    boot = support / "astrid-host" / "boot-manifest.json"
    handoff = compose_profile_handoff(boot, support_root=support)  # its "sha256" is the stamped pin the host verifies
    capability_matrix = None
    if include_granted_pack:
        packaged_matrix = site / "astrid" / "resources" / "astrid-beta-capabilities.json"
        matrix = json.loads(packaged_matrix.read_text(encoding="utf-8"))
        matrix["capabilities"].append({
            "id": "granted.echo",
            "disposition": "optional",
            "evidence_reason": "Granted installed-pack custody fixture.",
            "adapter_family": "cpu",
            "resource_keys": ["cpu"],
        })
        matrix_path = support / "custody-capability-matrix.json"
        matrix_path.write_text(json.dumps(matrix), encoding="utf-8")
        capability_matrix = str(matrix_path)
    launch = {"source_checkout": str(site), "pack_root": str(site / "astrid" / "packs"), "boot_manifest_path": str(boot),
        "boot_manifest_hash": "sha256:" + handoff["sha256"], "capability_matrix": capability_matrix,
        "environment": {}, "max_concurrency": 2}
    profile = {"execution_mode": "host_only_cpu", "profile_id": "astrid", "machine_id": _owner_machine_id(),
        **interpreter, "session_config_digest": _digest(launch), "profile_revision": "1",
        "profile_digest": "sha256:" + "1" * 64, "release_digest": "sha256:" + raw_digest(records),
        "host_protocol": {"version": "runtime.local-execution-current-roles/v1", "module": "astrid.core.execution.generic_host",
            "source_closure_digest": source_checkout_closure(site)["digest"]},
        **launch, "worker_timeout_seconds": 60}
    path = base / "worker-profile.json"
    path.write_text(json.dumps(profile))
    return path


def _capability_catalog(call, *, deadline, log_tail):
    """Read the canonical page envelope, including every refusal candidate."""
    capabilities = {}
    cursor = None
    seen = set()
    while True:
        path = "/v1/capabilities"
        if cursor is not None:
            path += "?" + urllib.parse.urlencode({"cursor": cursor})
        status, listing = call("GET", path)
        assert status == 200, (listing, log_tail())
        for item in listing["items"]:
            capability_id = item["capability_id"]
            assert capability_id not in capabilities, (listing, log_tail())
            capabilities[capability_id] = item
        cursor = listing["next_cursor"]
        if cursor is None:
            return capabilities
        assert isinstance(cursor, str) and cursor and cursor not in seen, (listing, log_tail())
        seen.add(cursor)
        assert time.monotonic() < deadline, (capabilities, log_tail())


SETTLE_INSTALLED_PACKS = """
import sys
from pathlib import Path

from astrid.core.execution.generic_host import GenericPackHost
from astrid.core.pack.transaction import refresh_pending
from astrid.personal_packs_root import resolve_personal_packs_root

collection = Path(sys.argv[1]).resolve()
assert resolve_personal_packs_root() == collection
assert refresh_pending(packs_root=collection)
host = GenericPackHost(pack_roots=[], personal_collection=True)
assert host.acknowledge_pack_refresh(), host._pack_refresh_reason
assert {"granted.echo", "ungranted.echo"} <= host.capabilities.keys()
assert not refresh_pending(packs_root=collection)
"""


# Records the exact argv the Runtime's custody build hands the verified launcher (the
# launcher passes it to the host unchanged); nothing else in the Runtime is altered.
RECORDING_RUNTIME = """
import json, runpy, sys
from runtime_protocol import verified_host_launch as gate
record = sys.argv.pop(1)
original = gate.TrustedLocalHostLaunchVerifier.verify
def verify(self, *, host_argv, **kwargs):
    with open(record, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(list(host_argv)) + "\\n")
    return original(self, host_argv=host_argv, **kwargs)
gate.TrustedLocalHostLaunchVerifier.verify = verify
sys.argv[0] = "runtime_protocol"
runpy.run_module("runtime_protocol", run_name="__main__", alter_sys=True)
"""


def _isolated_environment(home):
    environment = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    environment["HOME"] = str(home)
    if os.name == "nt":
        environment["USERPROFILE"] = str(home)
    return environment


def _create_spawn_realm(python, realm, realm_id, *, environment, cwd):
    subprocess.run([str(python), "-m", "runtime_protocol", "create", "--root", str(realm), "--realm-id", realm_id],
        check=True, env=environment, cwd=str(cwd))
    if sys.platform == "win32":
        from runtime_protocol import platform as runtime_platform

        database = realm / "realm.sqlite3"
        assert database.is_file(), database
        runtime_platform.owner_only(database)
        assert runtime_platform.is_owner_only(database), database


@pytest.mark.host_spawn
def test_core_hivemind_custody_requires_the_measured_installed_root(tmp_path):
    from astrid.core.execution.generic_host import HostError, _RuntimeSourceCustody
    from runtime_protocol import platform as runtime_platform
    from runtime_protocol.external_pack_sources import _state_path
    from runtime_protocol.local_execution_handoff import write_protected
    from runtime_protocol.verified_host_launch import _RuntimeExternalSources, canonical, raw_digest, source_checkout_closure

    site = Path(sysconfig.get_paths()["purelib"]).resolve()
    assert _installed_record("astrid", site) and _installed_record("astrid-runtime", site)
    closure = source_checkout_closure(site)
    support = tmp_path.resolve() / "support"
    scope = {"operation_id": "operation", "channel_id": "channel", "owner_epoch": "owner", "custody_scope": "scope"}
    profile = {"execution_mode": "host_only_cpu", "workspace_uuid": str(uuid.uuid4()), "support_root": str(support),
        "host_launch": {"source_checkout": str(site), "pack_root": str(site / "astrid" / "packs")},
        "host_protocol": {"source_closure_digest": closure["digest"]}}
    state = _state_path(support)
    runtime_platform.private_directory(state.parent)
    write_protected(state, {"workspace_uuid": profile["workspace_uuid"], "grants": []})

    def bind(selected_profile):
        capture = canonical({"scope": scope, "selected_profile_digest": raw_digest(selected_profile), "sources": []})
        custody = _RuntimeSourceCustody(_RuntimeExternalSources(capture))
        custody.bind({**scope, "profile": selected_profile})
        return custody

    def record(root, capability_id="hivemind.search"):
        return SimpleNamespace(id=capability_id, source_root=root, manifest_path=root / "pack.yaml")

    core_hivemind = record(site / "astrid" / "core" / "hivemind")
    installed = bind(profile)
    assert installed.select(core_hivemind) is None
    outside = tmp_path.resolve() / "other" / "astrid" / "core" / "hivemind"
    outside.mkdir(parents=True)
    (outside / "pack.yaml").write_bytes(core_hivemind.manifest_path.read_bytes())
    with pytest.raises(HostError, match="^external source has no Runtime owner grant$"):
        installed.select(record(outside))

    editable = bind({**profile, "execution_mode": "worker_engine"})
    assert editable.select(record(site / "astrid" / "packs" / "rendering", "rendering.timeline_prepare_import")) is None
    with pytest.raises(HostError, match="^external source has no Runtime owner grant$"):
        editable.select(core_hivemind)



def _observe_granted_child_selection(runtime):
    """Observe only this fixture's descendants; retain booleans, not authority bytes."""
    import stat
    import threading

    stop = threading.Event()
    observed = []

    def descendants():
        pending = [runtime.pid]
        seen = set()
        while pending and len(seen) < 256:
            pid = pending.pop()
            if pid in seen:
                continue
            seen.add(pid)
            try:
                for thread in (Path("/proc") / str(pid) / "task").iterdir():
                    try:
                        pending.extend(int(child) for child in (thread / "children").read_text().split())
                    except (OSError, ValueError):
                        continue
            except OSError:
                continue
            if pid != runtime.pid:
                yield Path("/proc") / str(pid)

    def identity(process):
        # The start tick identifies this process even if a PID is recycled.
        return (process / "stat").read_text().rsplit(")", 1)[1].split()[19]

    def compare(process):
        try:
            before = identity(process)
            argv = (process / "cmdline").read_bytes().split(b"\0")
            if b"--external-source-fd" not in argv or b"--pack-command" not in argv:
                return None
            if not any(b"astrid.core.execution.generic_host_worker" in arg for arg in argv):
                return None
            control = json.loads(argv[argv.index(b"--pack-command") + 1])
            if not isinstance(control, dict) or not isinstance(control.get("argv"), list):
                return None
            # This exact fixture is the only command whose operands we observe.
            if not any(isinstance(arg, str) and "'granted ran'" in arg for arg in control["argv"]):
                return None
            number = int(argv[argv.index(b"--external-source-fd") + 1])
            if number < 3:
                return None
            # Only a regular file, opened read-only; pread cannot consume or
            # move the child's retained descriptor offset.
            fd = os.open(process / "fd" / str(number), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or not 0 < info.st_size <= 12 * 1024 * 1024):
                    return None
                raw = os.pread(fd, info.st_size, 0)
                if len(raw) != info.st_size:
                    return None
                selected = json.loads(raw)
            finally:
                os.close(fd)
            if identity(process) != before:
                return None
            if not isinstance(selected, dict) or set(selected) not in (
                    {"scope", "selected_profile_digest", "source", "definition"},
                    {"scope", "selected_profile_digest", "source", "definition", "snapshot_root"}):
                return None
            root = Path(control["root"]).resolve(strict=True)
            selected_root = Path(selected.get("snapshot_root") or selected["source"]["root"])
            prefix = selected["definition"]["capability_id"].startswith(control["pack_id"] + ".")
            # No argv, descriptor, path, digest, capability or raw data escapes.
            return (root == selected_root, prefix, bool(selected.get("snapshot_root")))
        except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError):
            return None

    def watch():
        while not stop.is_set() and runtime.poll() is None:
            for process in descendants():
                if stop.is_set():
                    return
                result = compare(process)
                if result is not None:
                    observed.append(result)
                    return
            stop.wait(0.01)

    thread = threading.Thread(target=watch, daemon=True)
    thread.start()

    def finish():
        stop.set()
        thread.join(timeout=2)
        return observed[0] if observed else None

    return finish


def _report_granted_child_failure(current, log_tail, endpoint, token, selection):
    """Report only the exact attempt's numeric exit and fixed child/lease classes."""
    import re
    import signal

    task = current.get("data") or current
    result = task.get("result") or {}
    error = result.get("error") or {}
    message = error.get("message") if isinstance(error, dict) else None
    message = message if isinstance(message, str) else ""
    # Match the pinned host's _run_command_definition nonzero-exit branch.
    match = re.search(r"capability 'granted\.echo' exited (-?\d{1,3}):", message)
    rc = int(match.group(1)) if match else None
    if rc is not None and not -64 <= rc <= 255:
        rc = None
    terminating_signal = -rc if rc is not None and rc < 0 else None
    # POSIX reports signals as negative returncodes, not 128+N.
    if terminating_signal is not None and terminating_signal not in signal.valid_signals():
        terminating_signal = None
    stderr = message[match.end():] if match else ""
    # Prefer the exact attempt's durable stderr when already published.
    try:
        from astrid_runtime_client import WorkspaceClient

        owner = WorkspaceClient(endpoint, token)
        rows, _cursor = owner.list_managed_outputs(task["task_id"])
        candidates = [
            row for row in rows
            if row.attempt_id == task.get("attempt_id")
            and row.role == "log" and row.variant_key == "job.stderr"
            and type(row.size) is int and 0 < row.size <= 65536
        ]
        if len(candidates) == 1:
            raw = owner.get_object(candidates[0].object_id).data
            if isinstance(raw, bytes) and len(raw) == candidates[0].size:
                stderr = raw.decode("utf-8", errors="replace")
    except Exception:
        # Optional observation must not change the retained test verdict.
        pass
    stderr = stderr[-65536:]
    exception_names = {
        "AssertionError", "AttributeError", "BrokenPipeError", "ChildProcessError",
        "ConnectionAbortedError", "ConnectionError", "ConnectionRefusedError",
        "ConnectionResetError", "EOFError", "FileExistsError", "FileNotFoundError",
        "ImportError", "IndexError", "InterruptedError", "IsADirectoryError",
        "KeyError", "LookupError", "MemoryError", "ModuleNotFoundError", "NameError",
        "NotADirectoryError", "NotImplementedError", "OSError", "PermissionError",
        "RecursionError", "RuntimeError", "StopIteration", "SyntaxError", "SystemError",
        "SystemExit", "TimeoutError", "TypeError", "UnicodeDecodeError",
        "UnicodeEncodeError", "ValueError", "ZeroDivisionError", "JSONDecodeError",
        "HostError", "PackCaptureError", "BindingError", "ConflictError",
        "ValidationError", "AstridError", "AstridValueError", "CalledProcessError",
        "RemoteDisconnected", "IncompleteRead", "Error", "UnpicklingError",
    }
    # CPython traceback final lines carry an exception class before the colon.
    # Never publish an arbitrary matched identifier, message or frame path.
    exception_type = "unobserved"
    traceback_seen = "Traceback (most recent call last):" in stderr
    if traceback_seen:
        for line in stderr.splitlines():
            candidate = re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*\.)*([A-Za-z_][A-Za-z0-9_]*)(?::.*)?", line)
            if candidate and candidate.group(1) in exception_names:
                exception_type = candidate.group(1)
    # The retained test has already checked activated host registration and
    # waited for terminal settlement. The leaf has no independent parked-host
    # activation protocol: classify its worker entry from observed frames.
    host_activation = "registered" if match else "unobserved"
    worker_frames = re.findall(
        r'(?m)^  File "[^"\r\n]*generic_host_worker\.py", line \d+, in ([A-Za-z_][A-Za-z0-9_]*)',
        stderr,
    )
    child_activation = "unobserved"
    if traceback_seen:
        if "_run_pack_command" in worker_frames:
            pack_frame = re.search(r'(?m)^  File "[^"\r\n]*generic_host_worker\.py", line \d+, in _run_pack_command', stderr)
            after_pack_frame = stderr[pack_frame.end():] if pack_frame else ""
            child_activation = (
                "command_body" if re.search(r'(?m)^  File "<string>", line \d+, in <module>', after_pack_frame)
                else "pack_command"
            )
        elif "_read_captured_source" in worker_frames:
            child_activation = "source_descriptor"
        elif "_run_child_command" in worker_frames:
            child_activation = "child_command"
        elif "generic_host_worker.py" in stderr:
            child_activation = "worker_module"
        elif match:
            child_activation = "bootstrap_or_unobserved"
    # Restrict the ValueError message to exact equality with known constant
    # messages. Use the last traceback block, including any continuation of
    # its message; do not strip message whitespace or accept substrings.
    value_category = "not_value_error"
    raising_function = "unobserved"
    if exception_type == "ValueError":
        value_category = "other_value_error"
        traceback = stderr.rsplit("Traceback (most recent call last):", 1)[-1]
        exception = re.search(r"(?m)^ValueError(?:: (.*))?$", traceback)
        if exception:
            value = (exception.group(1) or "") + traceback[exception.end():].rstrip("\r\n")
            value_category = {
                "invalid selected pack command": "invalid_selected_pack_command",
                "external command differs from Runtime selection": "external_command_differs",
                "admitted capability source digest changed": "source_digest_changed",
            }.get(value, "other_value_error")
            frames = re.findall(r'(?m)^  File "[^"\r\n]+", line \d+, in ([A-Za-z_][A-Za-z0-9_]*)', traceback[:exception.start()])
            # These are known function identifiers from the pinned worker and
            # its pack/import helpers. Never emit an arbitrary frame identifier.
            allowed_functions = {
                "_run_pack_command", "_read_captured_source", "_run_child_command",
                "pack_command_args", "pack_module_path", "install_pack_imports",
                "validate_selected_pack_map", "selected_pack_environment",
                "pack_digest", "_require_digest_covered_path", "_load_manifest_payload",
                "resolve", "relative_to", "decode", "raw_decode", "loads",
                "exec_module", "find_spec", "_get_module_details",
            }
            if value_category == "other_value_error" and frames and frames[-1] in allowed_functions:
                raising_function = frames[-1]
    root_matches, prefix_matches, snapshot_present = selection if selection is not None else (None, None, None)

    def fixed_boolean(value):
        return "true" if value is True else "false" if value is False else "unobserved"

    print("38-10U_VALUE "
          f"category={value_category} raising_function={raising_function} "
          f"root_matches_selected={fixed_boolean(root_matches)} "
          f"capability_prefix_matches={fixed_boolean(prefix_matches)} "
          f"snapshot_present={fixed_boolean(snapshot_present)}",
          flush=True)
    lease_eof = False
    lease_refusal = False
    lease_observed = False
    lease_transport_fault = False
    eof_types = {"EOFError", "RemoteDisconnected", "IncompleteRead"}
    transport_types = {"BrokenPipeError", "ConnectionResetError", "ConnectionAbortedError", "ConnectionRefusedError"}
    for line in log_tail()[-4000:].splitlines()[-32:]:
        lease_match = re.search(r"generic host: lease(?:-pump)? (\{.*\})$", line)
        if not lease_match:
            continue
        try:
            event = json.loads(lease_match.group(1))
        except (ValueError, TypeError):
            continue
        if not isinstance(event, dict) or event.get("task_id") != task.get("task_id"):
            continue
        lease_observed = True
        reason = event.get("reason")
        code = event.get("runtime_code")
        verdict = event.get("verdict")
        lease_eof |= isinstance(reason, str) and reason in eof_types
        lease_transport_fault |= isinstance(reason, str) and reason in transport_types
        lease_refusal |= (isinstance(code, str) and code in {"lease_fenced", "unauthorized", "forbidden", "not_found"})
        lease_refusal |= verdict == "publication_rejected" or event.get("category") == "publication_refused"
    # Unknown or absent evidence is not a negative claim.
    print("38-10U_CHILD "
          f"exit={rc if rc is not None else 'unobserved'} "
          f"signal={terminating_signal if terminating_signal is not None else ('none' if rc is not None and rc >= 0 else 'unobserved')} "
          f"exception={exception_type} host_activation={host_activation} "
          f"child_activation={child_activation} "
          f"lease_eof={'observed' if lease_eof else ('not_observed' if lease_observed else 'unobserved')} "
          f"lease_refusal={'observed' if lease_refusal else ('not_observed' if lease_observed else 'unobserved')} "
          f"lease_transport_fault={'observed' if lease_transport_fault else ('not_observed' if lease_observed else 'unobserved')}",
          flush=True)


def _report_custody_spawn_failure(current, state, log_tail):
    """Emit only fixed classifications; never print payloads, IDs or raw log text."""
    task = current.get("data") or current
    error = (task.get("result") or {}).get("error") or {}
    error = error if isinstance(error, dict) else {}
    progress = task.get("progress") or {}
    progress = progress if isinstance(progress, dict) else {}
    codes = {
        "executor_failed", "selected_pack_capture_failed", "storage_envelope",
        "storage_exhausted", "insufficient_storage", "evidence_cap",
        "timeout", "cancelled", "lease_lost", "deadline_exceeded",
        "execution_deadline_exceeded", "invalid_request", "conflict",
        "authorization_error", "validation_error", "worker_lost",
    }
    phases = {"admission", "preparation", "execution", "collection", "publication", "settlement"}
    code = error.get("code")
    code = code if isinstance(code, str) and code in codes else "unclassified"
    phase = progress.get("phase")
    phase = phase if isinstance(phase, str) and phase in phases else "unobserved"
    state = state if state in ("failed", "cancelled", "succeeded") else "unexpected"
    # Match stable messages in the pinned implementation, never interpolate them.
    signatures = (
        ("external source has no Runtime owner grant", "source_grant_missing"),
        ("external source owner grant was revoked", "source_grant_revoked"),
        ("external source custody changed", "source_custody_changed"),
        ("external source owner scope changed", "source_scope_changed"),
        ("external definition changed after discovery", "definition_changed"),
        ("external definition has no exact Runtime selection", "selection_missing"),
        ("selected pack map must be a nonempty mapping", "selected_map_empty"),
        ("selected pack snapshot digest mismatch", "snapshot_digest_mismatch"),
        ("selected pack changed during snapshot capture", "snapshot_source_changed"),
        ("cannot make or verify selected pack snapshot", "snapshot_verification_failed"),
        ("selected pack snapshot capture refused", "snapshot_capture_refused"),
        ("selected pack snapshot cleanup failed", "snapshot_cleanup_failed"),
        ("admitted capability source digest changed", "source_digest_changed"),
        ("selected pack differs from admitted map", "selected_map_mismatch"),
        ("selected pack differs from verified relocation", "relocation_mismatch"),
        ("selected pack dependency", "selected_dependency_unavailable"),
        ("executor registration refresh is blocked", "registration_refresh_blocked"),
        ("task storage exhausted", "free_disk_floor"),
        ("exceed task output limit", "output_budget"),
        ("exceed task scratch limit", "scratch_budget"),
        ("whole-task storage_estimate", "storage_estimate_missing"),
        ("unsupported selected Python command", "unsupported_python_command"),
        ("captured external commands require the admitted Python interpreter", "interpreter_mismatch"),
        ("host network hook context differs", "network_hook_mismatch"),
        ("capability 'granted.echo' exited", "granted_child_nonzero"),
        ("PermissionError", "permission_error"),
        ("ModuleNotFoundError", "module_not_found"),
        ("FileNotFoundError", "file_not_found"),
        ("ImportError", "import_error"),
        ("No space left on device", "no_space"),
        ("produced no typed settled outputs", "typed_outputs_missing"),
        ("output capture failed", "output_capture_failed"),
        ("terminal publication rejected", "publication_rejected"),
        ("terminal publication recorded", "publication_recorded"),
        ("ceded terminal publication", "publication_ceded"),
        ("execution lease lost", "lease_lost"),
        ("execution deadline exceeded", "deadline_exceeded"),
        ("lease-pump", "lease_pump"),
        ("lease loss", "lease_loss"),
    )
    def categories(value):
        if not isinstance(value, str):
            return []
        return [label for fragment, label in signatures if fragment in value]
    matches = categories(error.get("message"))[:8]
    diagnostic = error.get("diagnostic") or {}
    category = diagnostic.get("category") if isinstance(diagnostic, dict) else None
    known_categories = {
        "insufficient_storage", "output_overrun", "scratch_overrun", "publication_rejected",
        "publication_refused", "lease_loss_unclassified", "task_state_changed",
        "attempt_changed", "fence_changed", "runtime_epoch_changed", "heartbeat_exception",
    }
    category = category if isinstance(category, str) and category in known_categories else "unobserved"
    tail = [label for line in log_tail()[-4000:].splitlines()[-32:] for label in categories(line)][-8:]
    print("38-10U_DIAG "
          f"state={state} code={code} phase={phase} category={category} "
          f"failure={','.join(matches) or 'unclassified'} log_tail={','.join(tail) or 'unclassified'}",
          flush=True)


@pytest.mark.host_spawn
def test_real_custody_spawn_launches_granted_installed_pack_and_refuses_ungranted(tmp_path, owned_process_groups):
    base = tmp_path.resolve()
    home, realm, support = base / "home", base / "realm", base / "support"
    home.mkdir()
    python = Path(os.path.abspath(sys.executable))
    environment = _isolated_environment(home)
    source = _source_repository(base / "source")
    for pack in ("granted", "ungranted"):
        subprocess.run([str(python), "-c", "import sys; from astrid.core.pack.cli import main; sys.exit(main(sys.argv[1:]))",
            "add", "--pack-id", pack, "--subpath", "packs/" + pack, "--revision", "main", "--yes", str(source)],
            check=True, env=environment, capture_output=True, cwd=str(base))
    collection = home / "Astrid" / "packs"
    # Settle the intact install through normal refresh before the custody refusal.
    subprocess.run([str(python), "-c", SETTLE_INSTALLED_PACKS, str(collection)],
        check=True, env=environment, cwd=str(base), timeout=120)
    granted, ungranted = collection / "granted", collection / "ungranted"
    record_path = ungranted / ".build" / "definitions.json"
    record = json.loads(record_path.read_text())
    record["definitions"][0]["capability_id"] = "ungranted.forged"
    record_path.write_text(json.dumps(record))
    profile = _worker_profile(base, support, python, include_granted_pack=True)

    realm_id = str(uuid.uuid4())
    _create_spawn_realm(python, realm, realm_id, environment=environment, cwd=base)
    argv_record = base / "host-argv.jsonl"
    log_path = base / "runtime.log"
    with log_path.open("w") as log:
        runtime = owned_process_groups.popen([str(python), "-c", RECORDING_RUNTIME, str(argv_record), "start",
            "--root", str(realm), "--support-root", str(support), "--realm-id", realm_id, "--worker-profile", str(profile)],
            env=environment, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
            cwd=str(base))  # not the checkout: its *.egg-info would shadow the installed dist-info

    def stop_runtime():
        # Graceful first, so the Runtime retires its custody host; the group kill follows.
        if runtime.poll() is None:
            runtime.terminate()
            runtime.wait(30)
    owned_process_groups.add_cleanup(stop_runtime)

    def log_tail():
        return log_path.read_text(errors="replace")[-4000:]

    discovery_path = support / "discovery.json"
    deadline = time.monotonic() + 60
    while not discovery_path.exists():
        assert runtime.poll() is None, "Runtime exited before discovery:\n" + log_tail()
        assert time.monotonic() < deadline, "Runtime published no discovery:\n" + log_tail()
        time.sleep(0.1)
    while True:
        try:
            endpoint = json.loads(discovery_path.read_text())["endpoint"]
            break
        except (ValueError, KeyError):
            assert time.monotonic() < deadline, "Runtime discovery is unreadable:\n" + log_tail()
            time.sleep(0.1)
    token = (support / "credentials" / "owner.token").read_text().strip()

    def call(method, path, body=None, *, key=None):
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        if key:
            headers["Idempotency-Key"] = key
        request = urllib.request.Request(endpoint + path, method=method, headers=headers,
            data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode(errors="replace")
        except (urllib.error.URLError, ConnectionError) as error:  # the Runtime dropped the call
            return None, repr(error)

    status, started = call("POST", "/v1/control/local-worker/start",
        {"profile_id": "astrid", "expected_workspace_uuid": realm_id})
    assert status == 200, (started, log_tail())

    # (1) The verified host argv carries the granted installed root, never the refused one.
    launches = [json.loads(line) for line in argv_record.read_text().splitlines()]
    assert launches, "custody build handed no argv to the verified launcher:\n" + log_tail()
    argv = launches[-1]
    roots = [argv[i + 1] for i, value in enumerate(argv) if value == "--pack-root"]
    assert str(granted) in roots
    assert str(ungranted) not in argv and str(collection) not in roots

    # (2) The ungranted pack is a named refusal in discovery.json.
    named = json.loads((support / "external-pack-sources" / "discovery.json").read_text())
    assert named["installed_pack_root"] == str(collection)
    assert named["refusals"] == [{"pack_id": "ungranted", "root": str(ungranted),
        "reason": "installed pack ungranted is excluded from host discovery: "
                  "installed pack definitions record differs from its admission digest"}]

    # (3) The real spawn succeeded; the granted executor registers (the ungranted one
    # never does) and runs.
    deadline = time.monotonic() + 60
    while True:
        capabilities = _capability_catalog(call, deadline=deadline, log_tail=log_tail)
        if capabilities.get("granted.echo", {}).get("status") == "ready" and "hivemind.search" in capabilities:
            break
        assert runtime.poll() is None, "Runtime exited before registration:\n" + log_tail()
        assert time.monotonic() < deadline, (capabilities, log_tail())
        time.sleep(0.25)
    assert not {name for name in capabilities if name.startswith("ungranted.")}
    status, project = call("POST", "/v1/projects", {"slug": "custody-spawn", "name": "Custody spawn", "metadata": {}},
        key="custody-spawn-project")
    assert status in (200, 201), project
    finish_selection_observation = _observe_granted_child_selection(runtime)
    owned_process_groups.add_cleanup(finish_selection_observation)
    status, task = call("POST", "/v1/tasks", {"project": project["data"]["project_id"], "capability_id": "granted.echo",
        "capability_digest": capabilities["granted.echo"]["definition_digest"], "input_object_ids": [], "spec": {}},
        key="custody-spawn-granted")
    assert status in (200, 201), task
    task_id = task["data"]["task_id"]
    deadline = time.monotonic() + 120
    while True:
        status, current = call("GET", f"/v1/tasks/{task_id}")
        assert status == 200, current
        state = (current.get("data") or current)["state"]
        if state not in ("queued", "claimed", "running", "pending"):
            break
        assert time.monotonic() < deadline, (current, log_tail())
        time.sleep(0.25)
    selection_observation = finish_selection_observation()
    if state != "succeeded":
        _report_custody_spawn_failure(current, state, log_tail)
        _report_granted_child_failure(current, log_tail, endpoint, token, selection_observation)
    assert state == "succeeded", (current, log_tail())
