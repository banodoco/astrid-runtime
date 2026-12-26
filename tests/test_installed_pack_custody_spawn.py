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


def _framework_python_image():
    """Locate the configured framework image without observing a process."""
    if sys.platform == "darwin" and sysconfig.get_config_var("PYTHONFRAMEWORK"):
        framework = sysconfig.get_config_var("PYTHONFRAMEWORK")
        return Path(sys.base_prefix) / "Resources" / "Python.app" / "Contents" / "MacOS" / framework
    return None


def _spawn_python():
    """Select the real installed interpreter, not a second-exec framework stub."""
    image = _framework_python_image()
    if image is not None:
        from runtime_protocol import platform as runtime_platform

        assert image.is_file(), "framework interpreter is unavailable"
        assert image.resolve(strict=True) == Path(runtime_platform.process_executable(os.getpid())).resolve(strict=True)
        return image
    return Path(os.path.abspath(sys.executable))


def _selected_interpreter_identity(python):
    """Pin the selected launcher and its live kernel image before host spawn.

    A macOS framework launcher execs Python.app; resolving its filesystem
    aliases does not identify that image. This fixture selects its own
    installed interpreter, so query that process independently of the host.
    """
    from runtime_protocol import platform as runtime_platform

    launcher = Path(os.path.abspath(sys.executable))
    framework_image = _framework_python_image()
    assert python == launcher or (framework_image is not None and python == framework_image), \
        "fixture must select its installed interpreter"
    observed = Path(runtime_platform.process_executable(os.getpid()))
    assert observed.is_absolute(), "selected interpreter kernel image is not absolute"
    kernel = observed.resolve(strict=True)
    assert kernel.is_file(), "selected interpreter kernel image is not a file"
    if python != launcher:
        assert python.resolve(strict=True) == kernel, "selected framework image differs from live interpreter"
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


@pytest.mark.host_spawn
def test_real_custody_spawn_launches_granted_installed_pack_and_refuses_ungranted(tmp_path, owned_process_groups):
    base = tmp_path.resolve()
    home, realm, support = base / "home", base / "realm", base / "support"
    home.mkdir()
    python = _spawn_python()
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

    _printed_full_log = []
    def log_tail():
        # Disposable diagnosis (RULING R19-RUNTIME-190-RECONCILIATION-HOLD, b): emit the *entire* host
        # runtime.log to stdout so CI carries the raw traceback the in-test [-4000:] window truncates.
        text = log_path.read_text(errors="replace")
        if not _printed_full_log:
            _printed_full_log.append(True)
            print("=== RUNTIME.LOG (full) ===\n" + text + "\n=== END RUNTIME.LOG ===", flush=True)
        return text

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
    assert state == "succeeded", (current, log_tail())
