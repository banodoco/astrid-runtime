"""Real receiving-authority witnesses for user settings and preferences."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

import pytest

from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.errors import ConflictError
from runtime_protocol.store import RealmStore
from tests.test_app_state import ledger_snapshot, provision, verified_authority
from tests.test_project_document_actor_ownership import request


KEYS = ("settings.travel", "preferences.generations")


def bound(route, authority):
    return route + "?" + urlencode({"expected_authority": json.dumps(authority)})


def mutation(authority, version=0, content=None):
    return {"content": {"count": 3} if content is None else content,
            "expected_version": version, "expected_authority": authority}


def assert_refused(daemon, token, method, route, body=None, key=None):
    before = ledger_snapshot(daemon)
    status, error = request(daemon, token, method, route, body, key)
    assert status == 409 and error["code"] == "conflict"
    assert error["details"] == {"reason": "app_state_authority_mismatch"}
    assert not ({"data", "content", "version", "receipt", "actor_id"} & error.keys())
    assert ledger_snapshot(daemon) == before


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("version", [0, 1], ids=["absent", "equal-nonzero"])
def test_app_state_receiver_refuses_retarget_before_read_write_and_replay(tmp_path, key, version):
    for name in ("first", "second"):
        RealmStore.initialize(tmp_path / name).close()
    with RuntimeDaemon(tmp_path / "first", support_root=tmp_path / "support-a") as a, \
            RuntimeDaemon(tmp_path / "second", support_root=tmp_path / "support-b") as b:
        alice, bob, other_alice = provision(a, "alice"), provision(a, "bob"), provision(b, "alice")
        original = verified_authority(a, alice, "alice")
        bob_authority = verified_authority(a, bob, "bob")
        other_authority = verified_authority(b, other_alice, "alice")
        assert original["realm_id"] != other_authority["realm_id"]
        assert original["runtime_instance_id"] != other_authority["runtime_instance_id"]
        route = "/v1/app-state/user/" + key

        for daemon, token, authority in ((a, bob, bob_authority), (b, other_alice, other_authority)):
            # Seed through the ordinary authenticated API so omission keeps
            # its existing semantics and each retarget has real owner data.
            seed = {"content": {"original": authority["actor_id"]}, "expected_version": 0}
            if version:
                status, saved = request(daemon, token, "PUT", route, seed, "seed")
                assert status == 200 and saved["data"]["version"] == version
            ordinary = request(daemon, token, "GET", route)
            assert ordinary[0] == 200 and ordinary[1]["version"] == version
            assert ordinary[1]["actor_id"] == authority["actor_id"]

            # The bearer or receiving daemon really changed after the
            # original authority was verified; isolate all four fields too.
            for stale in (original, *({**authority, field: "wrong-" + field} for field in authority)):
                assert_refused(daemon, token, "GET", bound(route, stale))
                assert_refused(daemon, token, "GET", bound(route + ".absent", stale))
                assert_refused(daemon, token, "PUT", route, mutation(stale, version), "pending")
                if version:
                    assert_refused(daemon, token, "PUT", route,
                                   {**seed, "expected_authority": stale}, "seed")

            assert request(daemon, token, "GET", bound(route, authority)) == ordinary
            pending = mutation(authority, version)
            status, saved = request(daemon, token, "PUT", route, pending, "pending")
            assert status == 200 and saved["receipt"] is None
            assert saved["data"]["actor_id"] == authority["actor_id"]
            assert saved["data"]["version"] == version + 1 and saved["data"]["content"] == {"count": 3}
            assert request(daemon, token, "GET", bound(route, authority)) == (200, saved["data"])
            assert request(daemon, token, "PUT", route, pending, "pending") == (200, saved)


@pytest.mark.parametrize("key", KEYS)
def test_app_state_receiver_refuses_previous_boot_before_read_and_replay(tmp_path, key):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    daemon = RuntimeDaemon(root, support_root=tmp_path / "support")
    route = "/v1/app-state/user/" + key
    with daemon:
        token = provision(daemon, "alice")
        old = verified_authority(daemon, token, "alice")
        first_body = mutation(old, content={"keep": True, "remove": True})
        status, first = request(daemon, token, "PUT", route, first_body, "first")
        assert status == 200 and first["data"]["version"] == 1
        status, second = request(daemon, token, "PUT", route, mutation(old, 1, {"keep": True}), "second")
        assert status == 200 and second["data"]["version"] == 2
        assert second["data"]["content"] == {"keep": True}
        assert request(daemon, token, "PUT", route, first_body, "first") == (200, first)

    with daemon:
        token = provision(daemon, "alice")
        current = verified_authority(daemon, token, "alice")
        assert current["actor_id"] == old["actor_id"] and current["realm_id"] == old["realm_id"]
        assert current["runtime_instance_id"] != old["runtime_instance_id"]
        assert current["runtime_session_id"] != old["runtime_session_id"]
        assert_refused(daemon, token, "GET", bound(route, old))
        assert_refused(daemon, token, "PUT", route, first_body, "first")
        assert_refused(daemon, token, "PUT", route, mutation(old, 2), "pending")
        before = ledger_snapshot(daemon)
        assert request(daemon, token, "GET", bound(route, current)) == (200, second["data"])
        assert request(daemon, token, "PUT", route,
                       {**first_body, "expected_authority": current}, "first") == (200, first)
        assert ledger_snapshot(daemon) == before
        assert request(daemon, token, "PUT", route, mutation(current, 2), "pending")[1]["data"]["version"] == 3


@pytest.mark.parametrize("key", KEYS)
def test_app_state_expected_authority_rejects_malformed_and_unauthenticated_requests(tmp_path, key):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / "support") as daemon:
        token = provision(daemon, "alice")
        authority = verified_authority(daemon, token, "alice")
        route = "/v1/app-state/user/" + key
        before = ledger_snapshot(daemon)
        # A present null, scalar or malformed object must never become an
        # unconditioned read or write.
        for malformed in (None, [], "authority", {}, {**authority, "extra": "no"},
                          *({name: value for name, value in authority.items() if name != field}
                            for field in authority),
                          *({**authority, field: value} for field in authority for value in ("", " ", None, 1))):
            expected = 422 if isinstance(malformed, dict) else 400
            assert request(daemon, token, "GET", bound(route, malformed))[0] == expected
            assert request(daemon, token, "PUT", route, mutation(malformed), "bad")[0] == expected

        encoded = urlencode({"expected_authority": json.dumps(authority)})
        for query in ("expected_authority=", encoded + "&" + encoded, encoded + "&actor_id=alice"):
            assert request(daemon, token, "GET", route + "?" + query)[0] == 400
        assert request(daemon, token, "PUT", bound(route, authority), mutation(authority), "query")[0] == 400

        duplicated = json.dumps(authority).replace('"actor_id": "alice"', '"actor_id": "bob", "actor_id": "alice"')
        for malformed_json in (duplicated, json.dumps({**authority, "actor_id": float("nan")})):
            assert request(daemon, token, "GET", route + "?" + urlencode({"expected_authority": malformed_json}))[0] == 400
            raw = '{"content": {}, "expected_version": 0, "expected_authority": ' + malformed_json + '}'
            wire = Request(daemon.endpoint + route, data=raw.encode(), method="PUT", headers={
                "Authorization": "Bearer " + token, "Content-Type": "application/json", "Idempotency-Key": "raw",
            })
            with pytest.raises(HTTPError) as error:
                urlopen(wire, timeout=20)
            assert error.value.code == 400

        reader, _ = daemon.credentials.provision("reader", ["handshake", "projects:read"])
        reader_authority = verified_authority(daemon, reader, "reader")
        assert request(daemon, reader, "GET", bound(route, reader_authority))[0] == 200
        assert request(daemon, reader, "PUT", route, mutation(reader_authority), "reader")[0] == 401
        for field in ("actor_id", "owner", "scope"):
            assert request(daemon, token, "PUT", route, {**mutation(authority), field: "bob"}, "owner")[0] == 400
        assert request(daemon, token, "PUT", route, mutation(authority))[0] == 400
        revoked = provision(daemon, "revoked")
        revoked_authority = verified_authority(daemon, revoked, "revoked")
        daemon.credentials.revoke("revoked")
        for credential, expected_authority in (("unknown", authority), (revoked, revoked_authority)):
            assert request(daemon, credential, "GET", bound(route, expected_authority))[0] == 401
            assert request(daemon, credential, "PUT", route, mutation(expected_authority), "denied")[0] == 401
        assert ledger_snapshot(daemon) == before


@pytest.mark.parametrize("key", KEYS)
def test_app_state_read_keeps_its_unbound_contract(tmp_path, key):
    """A user app-state read is not one of the bound enumeration/event reads.

    S35-2b3 binds project-scoped enumeration and lifecycle-event reads to the
    frozen authority. Settings and preferences keep the S35-2dS contract: an
    actor's own ordinary authenticated read never depends on the condition, a
    condition that does not match the receiving Runtime is refused 409 before
    any lookup, and a present-but-malformed condition still fails closed.
    """
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / "support") as daemon:
        alice, bob = provision(daemon, "alice"), provision(daemon, "bob")
        authority = verified_authority(daemon, alice, "alice")
        route = "/v1/app-state/user/" + key
        status, saved = request(daemon, alice, "PUT", route, mutation(authority), "seed")
        assert status == 200 and saved["data"]["version"] == 1
        before = ledger_snapshot(daemon)

        # Omission stays an ordinary authenticated read of the caller's record.
        assert request(daemon, alice, "GET", route) == (200, saved["data"])
        assert daemon.service.get_app_state(key, identity={"actor": "alice"}) == saved["data"]

        # Presence is not omission: an empty or repeated condition fails closed
        # without disclosing the record.
        encoded = urlencode({"expected_authority": json.dumps(authority)})
        for query in ("?expected_authority", "?" + encoded + "&" + encoded):
            status, error = request(daemon, alice, "GET", route + query)
            assert status == 400 and error["code"] == "protocol_error"
            assert not ({"data", "content", "version", "actor_id"} & error.keys())

        # The generated client omits the condition instead of inventing one.
        from astrid_runtime_client import WorkspaceClient
        unbound = WorkspaceClient(daemon.endpoint, alice).get_user_app_state(key)
        assert (unbound.actor_id, unbound.key, unbound.version) == ("alice", key, 1)
        assert unbound.content == saved["data"]["content"]

        # A different actor's frozen authority is refused before any lookup.
        assert_refused(daemon, bob, "GET", bound(route, authority))
        assert ledger_snapshot(daemon) == before


def test_app_state_expected_authority_requires_receiving_listener_and_durable_boot(tmp_path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / "support") as daemon:
        token = provision(daemon, "alice")
        authority = verified_authority(daemon, token, "alice")
        route = "/v1/app-state/user/" + KEYS[0]
        before = ledger_snapshot(daemon)
        with pytest.raises(ConflictError, match="app-state authority mismatch"):
            daemon.service.get_app_state(KEYS[0], identity={"actor": "alice"}, expected_authority=authority)
        with pytest.raises(ConflictError, match="app-state authority mismatch"):
            daemon.service.update_app_state(KEYS[0], {}, 0, "direct", identity={"actor": "alice"},
                                            expected_authority=authority)
        assert ledger_snapshot(daemon) == before
        with daemon.service.store._mutex:
            daemon.service.store.conn.execute("UPDATE runtime_lifecycle SET boot_id=? WHERE id=1", ("other-boot",))
        try:
            assert_refused(daemon, token, "GET", bound(route, authority))
            assert_refused(daemon, token, "PUT", route, mutation(authority), "moved-boot")
        finally:
            with daemon.service.store._mutex:
                daemon.service.store.conn.execute("UPDATE runtime_lifecycle SET boot_id=? WHERE id=1",
                                                 (authority["runtime_session_id"],))
        assert request(daemon, token, "PUT", route, mutation(authority), "moved-boot")[0] == 200


@pytest.mark.parametrize("key", KEYS)
def test_generated_python_app_state_client_binds_reads_and_writes(tmp_path, key):
    from astrid_runtime_client import ApiError, WorkspaceClient

    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / "support") as daemon:
        alice, bob = provision(daemon, "alice"), provision(daemon, "bob")
        authority = verified_authority(daemon, alice, "alice")
        bob_authority = verified_authority(daemon, bob, "bob")
        client = WorkspaceClient(daemon.endpoint, bob)
        saved = client.update_user_app_state(key, {"count": 5}, 0, "seed", expected_authority=bob_authority)
        before = ledger_snapshot(daemon)
        for operation in (lambda: client.get_user_app_state(key, expected_authority=authority),
                          lambda: client.update_user_app_state(key, {"count": 5}, 0, "seed", expected_authority=authority),
                          lambda: client.update_user_app_state(key, {"count": 7}, 1, "pending", expected_authority=authority)):
            with pytest.raises(ApiError) as error:
                operation()
            assert error.value.status == 409
            assert error.value.details == {"reason": "app_state_authority_mismatch"}
        assert ledger_snapshot(daemon) == before
        assert client.get_user_app_state(key, expected_authority=bob_authority) == saved
        assert client.update_user_app_state(key, {"count": 7}, 1, "pending", expected_authority=bob_authority).version == 2


def test_generated_typescript_app_state_clients_refuse_real_retarget_without_fallback(tmp_path):
    root = Path(__file__).parents[1]
    compiler = shutil.which("tsc")
    assert compiler, "focused proof requires the locked TypeScript compiler"
    output = tmp_path / "client-js"
    sources = ("packages/typescript/src/generated", "conformance/typescript/generated")
    subprocess.run([compiler, "--target", "ES2022", "--module", "commonjs", "--strict",
                    "--skipLibCheck", "--outDir", str(output), "--rootDir", str(root),
                    *(str(root / (source + ".ts")) for source in sources)],
                   cwd=root, check=True, capture_output=True, text=True)
    realm = tmp_path / "realm"
    RealmStore.initialize(realm).close()
    script = r"""
const assert = require("node:assert/strict");
const config = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const calls = [];
const originalFetch = globalThis.fetch;
globalThis.fetch = async (url, options) => {
  calls.push({ url: new URL(url), method: options.method,
    body: options.body ? JSON.parse(new TextDecoder().decode(options.body)) : undefined });
  return originalFetch(url, options);
};
async function refused(operation) {
  const count = calls.length;
  await assert.rejects(operation(), error => {
    assert.equal(error.status, 409);
    assert.deepEqual(error.details, { reason: "app_state_authority_mismatch" });
    return true;
  });
  assert.equal(calls.length, count + 1, "a bound refusal must not retry without authority");
}
async function check(path, index) {
  const { WorkspaceClient } = require(path);
  const client = new WorkspaceClient(config.endpoint, config.bob);
  const key = "settings.ts-" + index;
  const content = { count: 5 };
  const saved = await client.updateUserAppState(key, content, 0, "seed", config.current);
  assert.equal(saved.actor_id, "bob");
  assert.equal(saved.version, 1);
  assert.deepEqual(calls.at(-1).body, { content, expected_version: 0, expected_authority: config.current });
  assert.deepEqual(await client.getUserAppState(key, config.current), saved);
  assert.equal(calls.at(-1).method, "GET");
  assert.equal(calls.at(-1).url.pathname, "/v1/app-state/user/" + key);
  assert.deepEqual(JSON.parse(calls.at(-1).url.searchParams.get("expected_authority")), config.current);
  await refused(() => client.getUserAppState(key, config.original));
  await refused(() => client.updateUserAppState(key, content, 0, "seed", config.original));
  await refused(() => client.updateUserAppState(key, { count: 7 }, 1, "pending", config.original));
  assert.deepEqual(await client.getUserAppState(key), saved);
  assert.equal(calls.at(-1).url.search, "");
  const updated = await client.updateUserAppState(key, { count: 7 }, 1, "pending", config.current);
  assert.equal(updated.version, 2);
  assert.deepEqual(updated.content, { count: 7 });
}
(async () => {
  for (const [index, path] of process.argv.slice(1).entries()) await check(path, index);
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
    with RuntimeDaemon(realm, support_root=tmp_path / "support") as daemon:
        alice, bob = provision(daemon, "alice"), provision(daemon, "bob")
        config = {"endpoint": daemon.endpoint, "bob": bob,
                  "original": verified_authority(daemon, alice, "alice"),
                  "current": verified_authority(daemon, bob, "bob")}
        result = subprocess.run(["node", "-e", script, *(str(output / (source + ".js")) for source in sources)],
                                input=json.dumps(config), capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stderr
        rows, receipts = ledger_snapshot(daemon)
        assert len(rows) == 2 and len(receipts) == 4
        for index in range(2):
            state = daemon.service.get_app_state("settings.ts-" + str(index), identity={"actor": "bob"})
            assert state["version"] == 2 and state["content"] == {"count": 7}
