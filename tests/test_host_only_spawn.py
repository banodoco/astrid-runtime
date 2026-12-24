"""Installed host-only execution of a shipped, read-only built-in action (E1)."""
from __future__ import annotations

import json
import subprocess
import time
import urllib.error
import urllib.request
import uuid

import pytest

from tests.test_installed_pack_custody_spawn import _capability_catalog, _create_spawn_realm, _isolated_environment, _spawn_python, _worker_profile


@pytest.mark.host_spawn
def test_real_host_spawn_runs_builtin_task(tmp_path, owned_process_groups):
    base = tmp_path.resolve()
    home, realm, support = base / "home", base / "realm", base / "support"
    home.mkdir()
    python = _spawn_python()
    environment = _isolated_environment(home)
    profile = _worker_profile(base, support, python)

    realm_id = str(uuid.uuid4())
    _create_spawn_realm(python, realm, realm_id, environment=environment, cwd=base)
    log_path = base / "runtime.log"
    with log_path.open("w") as log:
        runtime = owned_process_groups.popen([str(python), "-m", "runtime_protocol", "start",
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

    deadline = time.monotonic() + 60
    while True:
        capabilities = _capability_catalog(call, deadline=deadline, log_tail=log_tail)
        if capabilities.get("rendering.timeline_prepare_import", {}).get("status") == "ready":
            break
        assert runtime.poll() is None, "Runtime exited before registration:\n" + log_tail()
        assert time.monotonic() < deadline, (capabilities, log_tail())
        time.sleep(0.25)
    status, project = call("POST", "/v1/projects", {"slug": "builtin-host-spawn", "name": "Built-in host spawn", "metadata": {}},
        key="builtin-host-spawn-project")
    assert status in (200, 201), project
    status, task = call("POST", "/v1/tasks", {"project": project["data"]["project_id"], "capability_id": "rendering.timeline_prepare_import",
        "capability_digest": capabilities["rendering.timeline_prepare_import"]["definition_digest"], "input_object_ids": [], "spec": {"inputs": {"project": project["data"]["project_id"],
            "manifest": {"format": "astrid.timeline/1", "elements": []}, "check_only": True}}},
        key="builtin-host-spawn-task")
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
