"""PK-9-runtime: pack management v1 on the Runtime door.

One dedicated versioned operation beside the installer update routes: a door
route, capability negotiation of pack management v1 (separate from asset
inventory and from installer updates) and dispatch of a fixed JSON payload to
the selected installation's Python. Support is omitted when the helper is
absent, change permission is required and cancellation is local. Pack
inventory, leases and installer updates are unchanged.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from astrid_runtime import update
from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.door import (
    DoorConfig,
    INSTALLER_PRODUCT_SCOPES,
    LEGACY_PRODUCT_SCOPES,
    PACK_MANAGEMENT_CAPABILITY,
    PACK_MANAGEMENT_SCOPE,
    PRODUCT_SCOPES,
)
from tests.door_helpers import DoorWorld, HOSTED, PRODUCT_ACTOR, create_realm, write_owner_only

RELEASE = 4
ATTEMPT = "a" * 32
PATH = "/api/runtime/v1/packs/management"
REVIEW = {
    "commit": "f" * 40, "release": "1" * 64, "source": "2" * 64, "decision": "3" * 64,
    "roots": ["host"], "staged": {"host": "a" * 64, "nkd": "b" * 64},
    "removed": ["ramp", "retired"], "dependents": ["other"],
}
COMMIT = {
    "version": 1, "action": "commit", "revision": 2, "selected": ["nkd"], "declined": ["ramp"],
    "identities": {"nkd": "b" * 64, "ramp": "c" * 64}, "attempt_id": ATTEMPT, "review": REVIEW,
}


# The managed helper entry the Runtime dispatches to, written into the selected
# installation's Agent checkout. It records every invocation so a test can prove
# which actions reached the installation.
HELPER_SOURCE = '''\
import json
import os
import sys


def main():
    request = json.loads(sys.stdin.read())
    action = request["action"]
    with open(os.path.join(os.path.dirname(__file__), "invoked"), "a", encoding="utf-8") as handle:
        handle.write(action + "\\n")
    if action == "view":
        result = {"version": 1, "view": {"packs": [{"id": "steerable_motion"}]}}
    elif action == "preview":
        result = {"version": 1, "preview": {"add": request["selected"], "remove": request["declined"]}}
    else:
        result = {"version": 1, "receipt": {"attempt_id": request["attempt_id"], "revision": request["revision"], "review": request["review"]}}
    sys.stdout.write(json.dumps(result))


if __name__ == "__main__":
    main()
'''


def _write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))
    return path


def _started_world(tmp_path, monkeypatch, *, helper=True, scopes=None):
    """A selected installation whose Agent checkout carries (or lacks) the helper."""
    home, root, data = (tmp_path / name for name in ("home", "program", "data"))
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setenv("ASTRID_INSTALL_RELEASE", str(RELEASE))
    monkeypatch.setenv("ASTRID_INSTALL_MANAGED_BY", "")
    folder = root / "versions" / "old"
    agent, runtime = folder / "agent", folder / "runtime"
    agent.mkdir(parents=True)
    runtime.mkdir()
    if helper:
        module = agent / "astrid" / "installer" / "pack_management.py"
        module.parent.mkdir(parents=True)
        module.write_text(HELPER_SOURCE)
    python = folder / "bin" / "python"
    python.parent.mkdir()
    python.symlink_to(sys.executable)
    profile = _write(folder / "profile.json", {
        "profile": "astrid", "source_checkout": str(agent), "runtime_checkout": str(runtime)})
    identity = {"release": RELEASE, "managed_by": None}
    _write(folder / "version.json", {
        "root": str(folder), "python": str(python), "profile": str(profile), "identity": identity})
    _write(folder / "manifest.json", {"release": RELEASE})
    (root / "current").write_text("old\n")
    realm = data / "runtime" / "realms" / "test"
    # HOME changes the user site, so make the checkout importable by the CLI.
    with monkeypatch.context() as cli_env:
        cli_env.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1]), prepend=os.pathsep)
        create_realm(realm)
    credential = home / "astrid.json"
    daemon = RuntimeDaemon(
        realm, support_root=data / "runtime",
        door=DoorConfig(origin=HOSTED, port=0, credential_file=credential),
        agent_checkout=agent, runtime_checkout=runtime,
    ).start()
    world = DoorWorld(tmp_path, daemon, credential)
    record = {"owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(data),
              "realm_id": daemon.service.realm["id"], "realm_root": str(realm), "identity": identity}
    _write(update._install_record_path(home), record)
    _write(root / "install.json", record)
    if scopes is None:
        world.provision()
    else:
        _reprovision(world, scopes)
    return world, root, data, agent


def _reprovision(world, scopes):
    """Install a product credential with an exact scope set, as an older Runtime would."""
    token, _ = world.daemon.credentials.provision(PRODUCT_ACTOR, list(scopes), rotate=True)
    write_owner_only(world.credential_file, {
        "version": 1, "scope": "astrid", "actor_id": PRODUCT_ACTOR, "token": token})
    world.product_token = token
    return token


def _post(world, body, path=PATH):
    return world.call(path, "POST", body=json.dumps(body).encode())


def _handshake(world, scopes=None):
    return world.call("/api/runtime/v1/handshake", "POST", body=json.dumps({
        "client": "astrid-browser", "client_version": "test",
        "requested_scopes": list(scopes if scopes is not None else PRODUCT_SCOPES),
    }).encode())


def _invocations(agent):
    marker = agent / "astrid" / "installer" / "invoked"
    return marker.read_text().split() if marker.exists() else []


# --- capability negotiation -------------------------------------------------


def test_handshake_negotiates_pack_management_v1_separately(tmp_path, monkeypatch):
    world, _root, _data, _agent = _started_world(tmp_path, monkeypatch)
    try:
        reply = _handshake(world)
        assert reply.status == 200, reply.body
        handshake = reply.json()
        assert PACK_MANAGEMENT_CAPABILITY in handshake["capabilities"]
        assert sorted(handshake["scopes"]) == sorted(PRODUCT_SCOPES)
        # Pack management is its own capability: never implied by asset
        # inventory or by installer updates.
        assert PACK_MANAGEMENT_SCOPE not in INSTALLER_PRODUCT_SCOPES
        assert PACK_MANAGEMENT_SCOPE not in LEGACY_PRODUCT_SCOPES
        assert "objects:read" in INSTALLER_PRODUCT_SCOPES
        assert "installer:update" in INSTALLER_PRODUCT_SCOPES
    finally:
        world.stop()


def test_older_credential_cannot_negotiate_pack_management(tmp_path, monkeypatch):
    world, _root, _data, _agent = _started_world(
        tmp_path, monkeypatch, scopes=INSTALLER_PRODUCT_SCOPES)
    try:
        refusal = _handshake(world)
        assert refusal.status == 401, refusal.body
        assert refusal.json()["details"]["scopes"] == [PACK_MANAGEMENT_SCOPE]
        # The same credential still negotiates the installer update surface.
        accepted = _handshake(world, scopes=INSTALLER_PRODUCT_SCOPES)
        assert accepted.status == 200, accepted.body
        assert PACK_MANAGEMENT_CAPABILITY in accepted.json()["capabilities"]
    finally:
        world.stop()


def test_absent_helper_omits_support(tmp_path, monkeypatch):
    world, _root, _data, agent = _started_world(tmp_path, monkeypatch, helper=False)
    try:
        handshake = _handshake(world)
        assert handshake.status == 200, handshake.body
        assert PACK_MANAGEMENT_CAPABILITY not in handshake.json()["capabilities"]
        refused = _post(world, {"version": 1, "action": "view"})
        assert refused.status == 409, refused.body
        assert refused.json()["details"]["reason"] == "helper-unavailable"
        assert _invocations(agent) == []
    finally:
        world.stop()


# --- change permission ------------------------------------------------------


def test_read_only_credential_is_refused(tmp_path, monkeypatch):
    world, _root, _data, agent = _started_world(
        tmp_path, monkeypatch, scopes=INSTALLER_PRODUCT_SCOPES)
    try:
        refused = _post(world, {"version": 1, "action": "view"})
        assert refused.status == 401, refused.body
        assert refused.json()["details"]["scope"] == PACK_MANAGEMENT_SCOPE
        assert _invocations(agent) == []
    finally:
        world.stop()


def test_direct_listener_refuses_pack_management(tmp_path, monkeypatch):
    world, _root, _data, _agent = _started_world(tmp_path, monkeypatch)
    try:
        status, body = world.owner("POST", "/v1/packs/management", {"version": 1, "action": "view"})
        assert status == 401, body
        assert json.loads(body)["code"] == "unauthorized"
    finally:
        world.stop()


# --- the operation ----------------------------------------------------------


def test_view_preview_and_commit_dispatch_to_the_installation(tmp_path, monkeypatch):
    world, _root, _data, agent = _started_world(tmp_path, monkeypatch)
    try:
        view = _post(world, {"version": 1, "action": "view"})
        assert view.status == 200, view.body
        assert view.json() == {"version": 1, "view": {"packs": [{"id": "steerable_motion"}]}}

        preview = _post(world, {"version": 1, "action": "preview", "revision": 2,
                                "selected": ["nkd"], "declined": ["ramp"]})
        assert preview.status == 200, preview.body
        assert preview.json()["preview"] == {"add": ["nkd"], "remove": ["ramp"]}

        commit = _post(world, COMMIT)
        assert commit.status == 200, commit.body
        assert commit.json()["receipt"] == {"attempt_id": ATTEMPT, "revision": 2, "review": REVIEW}
        assert _invocations(agent) == ["view", "preview", "commit"]
    finally:
        world.stop()


def test_cancel_is_local_and_writes_nothing(tmp_path, monkeypatch):
    world, root, data, agent = _started_world(tmp_path, monkeypatch)
    try:
        sources = [update._install_record_path(Path(os.environ["HOME"])), root / "install.json"]
        before = {path: path.read_bytes() for path in sources}
        reply = _post(world, {"version": 1, "action": "cancel", "attempt_id": ATTEMPT})
        assert reply.status == 200, reply.body
        assert reply.json() == {"version": 1, "cancelled": True, "attempt_id": ATTEMPT}
        assert {path: path.read_bytes() for path in sources} == before
        assert _invocations(agent) == []
    finally:
        world.stop()


@pytest.mark.parametrize("body", [
    {"action": "view"},
    {"version": 2, "action": "view"},
    {"version": 1, "action": "install"},
    {"version": 1, "action": "view", "extra": True},
    {"version": 1, "action": "preview", "revision": -1, "selected": [], "declined": []},
    {"version": 1, "action": "preview", "revision": 0, "selected": ["a", "a"], "declined": []},
    {"version": 1, "action": "preview", "revision": 0, "selected": ["a"], "declined": ["a/b"]},
    {"version": 1, "action": "commit", "revision": 0, "selected": [], "declined": [],
     "identities": {"nkd": 4}, "attempt_id": ATTEMPT},
    {"version": 1, "action": "commit", "revision": 0, "selected": [], "declined": [],
     "identities": {}, "attempt_id": "not-an-attempt", "review": REVIEW},
    {k: v for k, v in COMMIT.items() if k != "review"},
    {**COMMIT, "review": {**REVIEW, "command": "ignored"}},
    {**COMMIT, "review": {**REVIEW, "staged": {"host": "malformed"}}},
    {"version": 1, "action": "cancel"},
    {"version": True, "action": "view"},
    {"version": 1.0, "action": "view"},
])
def test_malformed_envelope_is_refused(tmp_path, monkeypatch, body):
    world, _root, _data, agent = _started_world(tmp_path, monkeypatch)
    try:
        refused = _post(world, body)
        assert refused.status == 400, refused.body
        assert refused.json()["code"] == "invalid_request"
        assert _invocations(agent) == []
    finally:
        world.stop()


def test_helper_execution_failure_is_a_clean_refusal(tmp_path, monkeypatch):
    # The selected installation carries the helper, but its interpreter cannot
    # serve the operation: the door refuses cleanly instead of surfacing an
    # internal error, and nothing durable changes.
    world, root, _data, agent = _started_world(tmp_path, monkeypatch)
    try:
        sources = [update._install_record_path(Path(os.environ["HOME"])), root / "install.json"]
        before = {path: path.read_bytes() for path in sources}

        def explode(*_args, **_kwargs):
            raise subprocess.TimeoutExpired("python", 300)

        with monkeypatch.context() as patched:
            patched.setattr(update.subprocess, "run", explode)
            refused = _post(world, {"version": 1, "action": "view"})
        assert refused.status == 409, refused.body
        assert refused.json()["details"]["reason"] == "helper-unavailable"
        assert {path: path.read_bytes() for path in sources} == before
        assert _invocations(agent) == []
    finally:
        world.stop()


def test_query_and_extra_path_are_refused(tmp_path, monkeypatch):
    world, _root, _data, _agent = _started_world(tmp_path, monkeypatch)
    try:
        assert _post(world, {"version": 1, "action": "view"}, PATH + "?limit=1").status == 400
        assert _post(world, {"version": 1, "action": "view"}, PATH + "/extra").status == 404
    finally:
        world.stop()


# --- unchanged neighbours ---------------------------------------------------


def test_inventory_leases_and_installer_update_are_unchanged(tmp_path, monkeypatch):
    world, _root, _data, _agent = _started_world(tmp_path, monkeypatch)
    try:
        inventory = world.call("/api/runtime/packs/inventory")
        assert inventory.status == 200, inventory.body
        assert inventory.json() == {"version": 1, "revision": 0, "packs": []}

        # A lease for an unadmitted revision is still the pack route's own refusal.
        lease = world.call("/api/runtime/packs/leases/steerable_motion/" + "c" * 64, "POST")
        assert lease.status == 404, lease.body

        status = world.call("/api/runtime/v1/update/status")
        assert status.status == 200, status.body
        assert status.json()["state"] == "none"

        # The installer update POST still requires zero body bytes.
        update_post = world.call("/api/runtime/v1/update", "POST", body=b"")
        assert update_post.status in (202, 409), update_post.body
    finally:
        world.stop()


@pytest.mark.parametrize("missing", sorted(REVIEW))
def test_requires_every_review_field(missing):
    with pytest.raises(update.InvalidRequestError):
        update._pack_management_payload({**COMMIT, "review": {k: v for k, v in REVIEW.items() if k != missing}})


@pytest.mark.parametrize("change", [
    {"commit": "a" * 41}, {"decision": None}, {"source": "opaque"}, {"release": "X" * 64},
    {"roots": []}, {"roots": ["unseen"]}, {"staged": {}}, {"removed": ["bad/path"]},
    {"removed": ["x", "x"]}, {"dependents": [str(i) for i in range(65)]},
])
def test_review_is_bounded(change):
    with pytest.raises(update.InvalidRequestError):
        update._pack_management_payload({**COMMIT, "review": {**REVIEW, **change}})


def test_versioned_interpreter_uses_installed_helper_and_never_falls_back(tmp_path):
    import venv

    folder = tmp_path / "versions" / "r19"
    prefix = folder / "py"
    venv.EnvBuilder(with_pip=False).create(prefix)
    python = prefix / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    site = Path(subprocess.check_output(
        [str(python), "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"], text=True).strip())
    agent = folder / "agent"
    runtime = folder / "runtime"
    runtime.mkdir()
    module = Path("astrid/installer/pack_management.py")
    checkout = agent / module
    checkout.parent.mkdir(parents=True)
    checkout.write_text(HELPER_SOURCE)
    request = {"version": 1, "action": "view"}
    # A source helper alone cannot authenticate a managed release.
    with pytest.raises(update.PackManagementRefusal):
        update._run_pack_management_helper(python, agent, runtime, request)
    installed = site / module
    installed.parent.mkdir(parents=True)
    installed.write_text(HELPER_SOURCE)
    reply = update._run_pack_management_helper(python, agent, runtime, request)
    assert reply["view"]["packs"] == [{"id": "steerable_motion"}]
    assert _invocations(site) == ["view"]
    assert _invocations(agent) == []


def test_choices_has_no_selection_and_restoration_is_explicit():
    request = {"version": 1, "action": "choices"}
    assert update._pack_management_payload(request) == request
    with pytest.raises(update.InvalidRequestError):
        update._pack_management_payload({**request, "selected": []})
    for body in ({"version": 1, "action": "preview", "revision": 0, "selected": [], "declined": []}, COMMIT):
        assert update._pack_management_payload(body) == body
        assert update._pack_management_payload({**body, "restored": ["dials"]})["restored"] == ["dials"]
        for invalid in ("dials", ["dials", "dials"], ["bad id"], [None]):
            with pytest.raises(update.InvalidRequestError):
                update._pack_management_payload({**body, "restored": invalid})
