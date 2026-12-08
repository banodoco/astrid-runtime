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

