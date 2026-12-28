"""Transport contract of the browser door: admission, CORS, preflight, bodies, caching, limits, cancellation, audit.

Every test starts its own daemon with a door on an ephemeral port (see tests/door_helpers.py).
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import socket
import threading
import time
import urllib.parse

import pytest

from http_helpers import receiving_authority
from tests.door_helpers import HOSTED, start_door_world, write_owner_only

API_RUNTIME = "/api/runtime"
EXPOSED = ["content-type", "content-length", "content-range", "accept-ranges", "etag", "last-modified"]
EVIL = "https://evil.test"


def _unwrap(value):
    return value["data"] if isinstance(value, dict) and "data" in value else value


def _new_project(world, key="project-1", name="Door"):
    status, body = world.owner("POST", "/v1/projects", {"name": name}, headers={"Idempotency-Key": key})
    assert status == 201, body
    return _unwrap(json.loads(body))["project_id"]


def _ingest(world, project_id, data, key="ingest-1"):
    status, body = world.owner(
        "POST", f"/v1/projects/{project_id}/objects", raw=data,
        headers={"Content-Type": "application/octet-stream", "Idempotency-Key": key},
    )
    assert status == 201, body
    return _unwrap(json.loads(body))


def _assert_health_answers(world):
    """Hang guard only: the door must answer health again after the abandoned connection."""
    for _ in range(100):
        reply = world.call(f"{API_RUNTIME}/v1/health")
        if reply.status == 200:
            return
        time.sleep(0.1)
    raise AssertionError("door did not answer health after the abandoned connection")


def _read_complete_audit_lines(path, expected_count):
    """Wait briefly for handler-finally audit writes that follow the HTTP response."""
    deadline = time.monotonic() + 1.0
    raw = ""
    while True:
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raw = ""
        if raw.endswith("\n"):
            lines = [json.loads(line) for line in raw.splitlines()]
            if len(lines) >= expected_count:
                return lines
        if time.monotonic() >= deadline:
            return [json.loads(line) for line in raw.splitlines()]
        time.sleep(0.01)


# 1. Admission order -----------------------------------------------------------

def test_admission_order_host_origin_and_route(tmp_path):
    world = start_door_world(tmp_path)
    try:
        port = world.port
        path = f"{API_RUNTIME}/v1/health"

        reply = world.call(path, origin=None)
        assert reply.status == 403
        assert reply.json() == {"error": "hosted_origin_required"}

        reply = world.call(path, origin=EVIL)
        assert reply.status == 403
        assert reply.json() == {"error": "hosted_origin_required"}
        assert "access-control-allow-origin" not in reply.headers

        for host in ["evil.test", f"localhost:{port}", f"[::1]:{port}", f"127.0.0.1:{port + 1}", "127.0.0.1",
                     f"127.0.0.1.evil.test:{port}"]:
            reply = world.call(path, origin=HOSTED, host=host)
            assert reply.status == 403, host
            assert reply.json() == {"error": "invalid_host"}, host

        for unlisted in ["/session/abc/api/runtime/v1/health", "/v1/health", "/api/runtime/v1/doctor",
                         "/api/astrid/generation/compose", "/api/other/v1/health", "/"]:
            reply = world.call(unlisted, origin=EVIL)
            assert reply.status == 403, unlisted
            assert reply.json() == {"error": "hosted_origin_required"}, unlisted

            reply = world.call(unlisted, origin=None)
            assert reply.status == 403, unlisted

            # Control: with the hosted Origin the same path is a 404 from the door itself, with CORS.
            reply = world.call(unlisted, origin=HOSTED)
            assert reply.status == 404, unlisted
            assert reply.json() == {"error": "route_not_allowed"}, unlisted
            assert reply.headers.get("access-control-allow-origin") == HOSTED, unlisted
    finally:
        world.stop()


# 2. Allowed reads -------------------------------------------------------------

@pytest.mark.parametrize("prefix", ["/api/runtime", "/api/astrid"])
def test_allowed_health_read_and_response_headers(tmp_path, prefix):
    world = start_door_world(tmp_path)
    try:
        reply = world.call(f"{prefix}/v1/health")
        assert reply.status == 200
        body = reply.json()
        assert body["status"] == "ok"
        assert body["protocol"] == "workspace.v1"
        assert body.get("runtime_instance_id") or body.get("runtime_session_id")

        headers = reply.headers
        assert headers["access-control-allow-origin"] == HOSTED
        assert headers["vary"] == "Origin"
        exposed = [item.strip() for item in headers["access-control-expose-headers"].split(",")]
        assert set(EXPOSED) <= set(exposed)
        assert headers["cache-control"] == "no-store"
        for hidden in ("x-request-id", "server", "set-cookie"):
            assert hidden not in headers
    finally:
        world.stop()


def test_diagnostics_route_is_narrow_and_owner_authenticated(tmp_path):
    world = start_door_world(tmp_path)
    try:
        reply = world.call(f"{API_RUNTIME}/v1/diagnostics")
        assert reply.status == 200, reply.body
        assert "Astrid diagnostics" in reply.json()["report"]
        assert "This Runtime's support state: ready (healthy=True)" in reply.json()["report"]
        assert "App build:" not in reply.json()["report"]
        assert "App release:" not in reply.json()["report"]
        assert world.call(f"{API_RUNTIME}/v1/diagnostics/anything").status == 404
        assert world.call(f"{API_RUNTIME}/v1/doctor").status == 404
    finally:
        world.stop()


def test_diagnostics_download_reports_real_doctor_issues(tmp_path):
    world = start_door_world(tmp_path)
    try:
        # The store doctor reads the real catalog and detects invalid JSON.
        (world.support / "catalog.json").write_text("{invalid", encoding="utf-8")
        reply = world.call(f"{API_RUNTIME}/v1/diagnostics")
        assert reply.status == 200, reply.body
        report = reply.json()["report"]
        assert "This Runtime's support state: unhealthy (healthy=False)" in report
        assert "catalog_invalid" in report
    finally:
        world.stop()


@pytest.mark.parametrize("step", ["complete", "rolled_back"])
def test_diagnostics_download_reads_installer_journal_and_log(tmp_path, monkeypatch, step):
    from astrid_runtime.paths import _install_record_path
    from runtime_protocol import platform

    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    root = tmp_path / "program"
    root.mkdir()
    record = _install_record_path(tmp_path / "home")
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text(json.dumps({"owner": "haus.astrid.runtime", "program_root": str(root), "data_root": str(tmp_path / "workspace")}))
    (root / "install.json").write_text(json.dumps({"owner": "haus.astrid.runtime", "data_root": str(tmp_path / "workspace")}))
    log = root / "installer.log"
    log.write_text("installer output\nCookie: sid=secret-cookie\n")
    platform.owner_only(log)
    (root / "update-transaction.json").write_text(json.dumps({"step": step, "log_path": str(log)}))
    world = start_door_world(tmp_path)
    try:
        reply = world.call(f"{API_RUNTIME}/v1/diagnostics")
        assert reply.status == 200, reply.body
        report = reply.json()["report"]
        assert f"Last update result: {step}" in report
        assert "installer output" in report and "[REDACTED]" in report
        assert "secret-cookie" not in report
    finally:
        world.stop()


def test_health_reports_pinokio_only_as_a_door_extension(tmp_path, monkeypatch):
    monkeypatch.delenv("ASTRID_INSTALL_RELEASE", raising=False)
    monkeypatch.delenv("ASTRID_INSTALL_MANAGED_BY", raising=False)
    world = start_door_world(tmp_path)
    try:
        reply = world.call(f"{API_RUNTIME}/v1/health")
        assert reply.status == 200
        assert "install" not in reply.json()

        # The live door follows the owner's startup snapshot; changing the
        # process environment after startup cannot change its marker.
        monkeypatch.setenv("ASTRID_INSTALL_RELEASE", "8")
        monkeypatch.setenv("ASTRID_INSTALL_MANAGED_BY", "pinokio")
        reply = world.call(f"{API_RUNTIME}/v1/health")
        assert reply.status == 200
        assert "install" not in reply.json()

        pinokio_root = tmp_path / "pinokio"
        pinokio_root.mkdir()
        monkeypatch.setenv("ASTRID_INSTALL_MANAGED_BY", "pinokio")
    finally:
        world.stop()

    pinokio_world = start_door_world(pinokio_root)
    try:
        reply = pinokio_world.call(f"{API_RUNTIME}/v1/health")
        assert reply.status == 200
        assert reply.json()["install"] == {"managed_by": "pinokio"}

        monkeypatch.setenv("ASTRID_INSTALL_MANAGED_BY", "other")
        reply = pinokio_world.call(f"{API_RUNTIME}/v1/health")
        assert reply.status == 200
        assert reply.json()["install"] == {"managed_by": "pinokio"}

        status, body = pinokio_world.owner("GET", "/v1/health")
        assert status == 200
        assert "install" not in json.loads(body)
    finally:
        pinokio_world.stop()


def test_realm_read_through_the_door(tmp_path):
    world = start_door_world(tmp_path)
    try:
        reply = world.call(f"{API_RUNTIME}/v1/realm")
        assert reply.status == 200
        assert reply.json()["realm_id"] == world.daemon.service.realm["id"]
    finally:
        world.stop()


# 3. Browser credentials -------------------------------------------------------

def test_browser_credentials_are_refused(tmp_path):
    world = start_door_world(tmp_path)
    try:
        path = f"{API_RUNTIME}/v1/health"
        reply = world.call(path, headers={"Authorization": f"Bearer {world.product_token}"})
        assert reply.status == 403
        assert reply.json() == {"error": "browser_credentials_forbidden"}

        reply = world.call(path, headers={"Cookie": "a=b"})
        assert reply.status == 403
        assert reply.json() == {"error": "browser_credentials_forbidden"}

        object_path = f"{API_RUNTIME}/v1/objects/sha256:{'0' * 64}"
        for method in ("GET", "HEAD"):
            reply = world.call(object_path, method, origin=None, headers={"Referer": HOSTED + "/"})
            assert reply.status == 403, method
            if method == "GET":
                assert reply.json() == {"error": "hosted_origin_required"}
    finally:
        world.stop()


# 4. Preflight -----------------------------------------------------------------

def test_preflight_allows_listed_request(tmp_path):
    world = start_door_world(tmp_path)
    try:
        reply = world.call(
            f"{API_RUNTIME}/v1/projects", "OPTIONS",
            headers={
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type, idempotency-key",
                "Access-Control-Request-Private-Network": "true",
            },
        )
        assert reply.status == 204
        assert reply.headers["access-control-allow-methods"] == "POST"
        assert reply.headers["access-control-allow-headers"] == "content-type, idempotency-key"
        assert reply.headers["access-control-allow-private-network"] == "true"
        assert reply.headers["access-control-max-age"] == "300"
        assert reply.headers["access-control-allow-origin"] == HOSTED
    finally:
        world.stop()


def test_preflight_refusals(tmp_path):
    world = start_door_world(tmp_path)
    try:
        projects = f"{API_RUNTIME}/v1/projects"
        method_header = {"Access-Control-Request-Method": "POST"}

        reply = world.call(projects, "OPTIONS", origin=EVIL, headers=method_header)
        assert reply.status == 403

        reply = world.call(projects, "OPTIONS", headers={"Access-Control-Request-Method": "DELETE"})
        assert reply.status == 404
        assert reply.json() == {"error": "route_not_allowed"}

        reply = world.call(f"{API_RUNTIME}/v1/doctor", "OPTIONS", headers={"Access-Control-Request-Method": "GET"})
        assert reply.status == 404

        for header in ("authorization", "x-output-binding"):
            reply = world.call(projects, "OPTIONS", headers={
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": f"content-type, {header}",
            })
            assert reply.status == 403, header
            assert reply.json() == {"error": "header_not_allowed"}, header

        reply = world.call("/api/astrid/acp/connect", "OPTIONS", headers={
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        })
        assert reply.status == 204
    finally:
        world.stop()


# 5. Projects and renameTimeline -----------------------------------------------

def test_project_create_and_timeline_rename_through_the_door(tmp_path):
    world = start_door_world(tmp_path)
    try:
        reply = world.call(
            f"{API_RUNTIME}/v1/projects", "POST",
            headers={"Content-Type": "application/json", "Idempotency-Key": "door-project"},
            body=json.dumps({"name": "Door"}).encode(),
        )
        assert reply.status == 201, reply.body
        project_id = _unwrap(reply.json())["project_id"]

        status, body = world.owner(
            "POST", f"/v1/projects/{project_id}/timelines", {"timeline_id": "t1", "name": "First"},
            headers={"Idempotency-Key": "timeline-t1"},
        )
        assert status == 201, body

        patch_headers = {"Content-Type": "application/json", "Idempotency-Key": "rename-1"}
        reply = world.call(f"{API_RUNTIME}/v1/projects/{project_id}/timelines/t1", "PATCH",
                           headers=patch_headers, body=json.dumps({"name": "Renamed"}).encode())
        assert reply.status == 200, reply.body

        status, body = world.owner("GET", f"/v1/projects/{project_id}/timelines/t1")
        assert status == 200, body
        assert _unwrap(json.loads(body))["name"] == "Renamed"

        for origin in (None, EVIL):
            reply = world.call(f"{API_RUNTIME}/v1/projects/{project_id}/timelines/t1", "PATCH", origin=origin,
                               headers={**patch_headers, "Idempotency-Key": f"rename-refused-{origin}"},
                               body=json.dumps({"name": "Refused"}).encode())
            assert reply.status == 403, origin

        status, body = world.owner("GET", f"/v1/projects/{project_id}/timelines/t1")
        assert _unwrap(json.loads(body))["name"] == "Renamed"
    finally:
        world.stop()


# 6. Objects, Range and caching ------------------------------------------------

def test_object_reads_range_head_and_caching(tmp_path):
    world = start_door_world(tmp_path)
    try:
        data = os.urandom(100 * 1024)
        project_id = _new_project(world)
        ingested = _ingest(world, project_id, data)
        object_id = ingested["object_id"]
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", object_id)
        size = len(data)
        path = f"{API_RUNTIME}/v1/objects/" + urllib.parse.quote(object_id, safe="")

        reply = world.call(path)
        assert reply.status == 200
        assert reply.body == data
        assert "etag" in reply.headers
        assert reply.headers["cache-control"] == "private, max-age=31536000, immutable"
        assert "x-content-digest" not in reply.headers

        reply = world.call(path, headers={"Range": "bytes=10-19"})
        assert reply.status == 206
        assert reply.body == data[10:20]
        assert reply.headers["content-range"] == f"bytes 10-19/{size}"

        reply = world.call(path, headers={"Range": "bytes=999999999-"})
        assert reply.status == 416

        reply = world.call(path, "HEAD")
        assert reply.status == 200
        assert int(reply.headers["content-length"]) == size
        assert reply.body == b""

        # An enumeration read carries the frozen receiving authority of the provisioned
        # product actor: the handshake actor/realm plus the health instance and boot session.
        health = world.call(f"{API_RUNTIME}/v1/health").json()
        handshake = world.call(f"{API_RUNTIME}/v1/handshake", "POST", body=json.dumps({
            "protocol": health["protocol"], "client_name": "door-transport", "client_version": "1", "requested_scopes": [],
        }).encode(), headers={"Content-Type": "application/json"}).json()
        reply = world.call(f"{API_RUNTIME}/v1/projects?" + urllib.parse.urlencode({
            "expected_authority": json.dumps(receiving_authority(health, handshake))}))
        assert reply.status == 200
        assert reply.headers["cache-control"] == "no-store"
    finally:
        world.stop()


def test_object_stream_outlives_idle_timeout_when_reader_pauses(tmp_path):
    """A media reader that pauses past the idle timeout must still get the whole object.

    Browsers stop consuming a media download once enough is buffered, easily
    for longer than the door idle timeout. The response has already started,
    so the stream must wait for the reader instead of aborting on idle.
    """
    idle = 0.5
    world = start_door_world(tmp_path, idle_timeout=idle)
    try:
        data = os.urandom(4 * 1024 * 1024)
        project_id = _new_project(world)
        object_id = _ingest(world, project_id, data)["object_id"]
        path = f"{API_RUNTIME}/v1/objects/" + urllib.parse.quote(object_id, safe="")
        request = (
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{world.port}\r\nOrigin: {HOSTED}\r\nConnection: close\r\n\r\n"
        ).encode()
        sock = socket.socket()
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
            sock.settimeout(10)
            sock.connect(("127.0.0.1", world.port))
            sock.sendall(request)
            received = b""
            while b"\r\n\r\n" not in received:
                chunk = sock.recv(16384)
                assert chunk, "connection closed before response headers"
                received += chunk
            head, _, body = received.partition(b"\r\n\r\n")
            assert head.split(b"\r\n", 1)[0].endswith(b"200 OK")
            assert f"Content-Length: {len(data)}".encode() in head
            # Consume a little, then pause well past the idle timeout while
            # the server is blocked sending the rest.
            while len(body) < 64 * 1024:
                chunk = sock.recv(16384)
                assert chunk, "connection closed mid-response before pause"
                body += chunk
            time.sleep(idle * 3)
            while True:
                chunk = sock.recv(262144)
                if not chunk:
                    break
                body += chunk
        finally:
            sock.close()
        assert body == data
    finally:
        world.stop()


def test_object_stream_stalled_reader_is_cut_off_after_stall_timeout(tmp_path, monkeypatch):
    """A reader that never resumes is cut off once the stall limit passes.

    The pause test above resumes within the bound and gets the whole object.
    This reader never resumes: the started body must fail at the finite,
    per-progress stall timeout, releasing the handler thread and closing
    the CAS stream, and the next request must still work.
    """
    stall = 2.0
    monkeypatch.setattr(
        "runtime_protocol.server.OBJECT_STALL_TIMEOUT_SECONDS", stall, raising=False)
    world = start_door_world(tmp_path, idle_timeout=0.5)
    opened = []
    try:
        # Far larger than any loopback send/receive buffer, so the server
        # really blocks when this reader stops consuming.
        data = os.urandom(16 * 1024 * 1024)
        project_id = _new_project(world)
        object_id = _ingest(world, project_id, data)["object_id"]

        service = world.daemon.service
        real_open_object = service.open_object

        class _TrackedStream:
            def __init__(self, raw):
                self._raw, self.closed = raw, False

            def read(self, size=-1):
                return self._raw.read(size)

            def seek(self, offset, whence=0):
                return self._raw.seek(offset, whence)

            def close(self):
                self.closed = True
                return self._raw.close()

        def tracking_open_object(digest):
            metadata, stream = real_open_object(digest)
            tracked = _TrackedStream(stream)
            opened.append(tracked)
            return metadata, tracked

        monkeypatch.setattr(service, "open_object", tracking_open_object, raising=False)
        baseline_threads = threading.active_count()

        path = f"{API_RUNTIME}/v1/objects/" + urllib.parse.quote(object_id, safe="")
        request = (
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{world.port}\r\nOrigin: {HOSTED}\r\nConnection: close\r\n\r\n"
        ).encode()
        sock = socket.socket()
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
            sock.settimeout(10)
            sock.connect(("127.0.0.1", world.port))
            sock.sendall(request)
            received = b""
            while b"\r\n\r\n" not in received:
                chunk = sock.recv(16384)
                assert chunk, "connection closed before response headers"
                received += chunk
            head, _, body = received.partition(b"\r\n\r\n")
            assert head.split(b"\r\n", 1)[0].endswith(b"200 OK")
            while len(body) < 64 * 1024:
                chunk = sock.recv(16384)
                assert chunk, "connection closed mid-response before pause"
                body += chunk
            # Never resume reading: stay paused past the stall limit, then
            # drain only to observe whether the server cut the connection.
            paused_at = time.monotonic()
            time.sleep(stall + 1.0)
            closed = False
            try:
                while True:
                    chunk = sock.recv(262144)
                    if not chunk:
                        closed = True
                        break
                    body += chunk
            except (ConnectionResetError, BrokenPipeError):
                closed = True
            except socket.timeout:
                raise AssertionError(
                    "stalled reader was never cut off; the connection is held unbounded") from None
            elapsed = time.monotonic() - paused_at
        finally:
            sock.close()
        assert closed, "server kept the stalled connection open"
        assert len(body) < len(data), (
            "reader paused past the stall limit was not cut off; "
            "the whole object arrived when reading resumed")
        assert elapsed >= stall, f"cut off after {elapsed:.2f}s, before the stall limit"
        assert elapsed < stall + 8, f"cut off only after {elapsed:.2f}s, past the stall limit"
        # The CAS stream was closed.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not (opened and opened[-1].closed):
            time.sleep(0.05)
        assert opened and opened[-1].closed, "CAS stream was not closed after the stall cutoff"
        # The handler thread was released.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and threading.active_count() > baseline_threads:
            time.sleep(0.05)
        assert threading.active_count() <= baseline_threads, "handler thread still held after cutoff"
        # The next request still works, complete.
        reply = world.call(path)
        assert reply.status == 200
        assert reply.body == data
    finally:
        world.stop()


# 7. Limits -------------------------------------------------------------------

def test_json_and_acp_body_limits(tmp_path):
    world = start_door_world(tmp_path)
    try:
        reply = world.call(f"{API_RUNTIME}/v1/projects", "POST",
                           headers={"Content-Type": "application/json", "Idempotency-Key": "too-big"},
                           body=b"x" * (1024 * 1024 + 1))
        assert reply.status == 413
        assert reply.json() == {"error": "payload_too_large"}

        reply = world.call("/api/astrid/acp/connect", "POST",
                           headers={"Content-Type": "application/json"}, body=b"x" * (128 * 1024 + 1))
        assert reply.status == 413
    finally:
        world.stop()


def test_lowered_object_cap_for_fixed_and_chunked_bodies(tmp_path, monkeypatch):
    monkeypatch.setenv("RUNTIME_MAX_OBJECT_BYTES", "4096")
    world = start_door_world(tmp_path)
    try:
        project_id = _new_project(world)
        path = f"{API_RUNTIME}/v1/projects/{project_id}/objects"
        upload = {"Content-Type": "application/octet-stream", "Idempotency-Key": "cap"}

        reply = world.call(path, "POST", headers={**upload, "Idempotency-Key": "cap-fixed"}, body=b"a" * 4097)
        assert reply.status == 413
        assert reply.json() == {"error": "payload_too_large"}

        data = b"b" * 4097
        chunked = b"1001\r\n" + data + b"\r\n0\r\n\r\n"
        reply = world.call(path, "POST", headers={**upload, "Idempotency-Key": "cap-chunked", "Transfer-Encoding": "chunked"},
                           body=chunked)
        assert reply.status == 413
        assert reply.json() == {"error": "payload_too_large"}

        reply = world.call(path, "POST", headers={**upload, "Idempotency-Key": "cap-exact"}, body=b"c" * 4096)
        assert reply.status == 201
    finally:
        world.stop()


def test_large_object_above_old_json_cap_is_accepted(tmp_path):
    world = start_door_world(tmp_path)
    try:
        data = os.urandom(65 * 1024 * 1024)
        project_id = _new_project(world)
        reply = world.call(f"{API_RUNTIME}/v1/projects/{project_id}/objects", "POST",
                           headers={"Content-Type": "application/octet-stream", "Idempotency-Key": "large"}, body=data)
        assert reply.status == 201, reply.body
        assert _unwrap(reply.json())["digest"] == "sha256:" + hashlib.sha256(data).hexdigest()
    finally:
        world.stop()


# 8. Cancellation --------------------------------------------------------------

def test_cancelled_upload_leaves_door_serving(tmp_path):
    world = start_door_world(tmp_path)
    try:
        project_id = _new_project(world)
        head = (
            f"POST {API_RUNTIME}/v1/projects/{project_id}/objects HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{world.port}\r\n"
            f"Origin: {HOSTED}\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Idempotency-Key: cancelled-upload\r\n"
            f"Content-Length: {10 * 1024 * 1024}\r\n\r\n"
        ).encode()
        sock = socket.create_connection(("127.0.0.1", world.port), timeout=10)
        try:
            sock.sendall(head + b"x" * (64 * 1024))
        finally:
            sock.close()
        _assert_health_answers(world)
    finally:
        world.stop()


def test_cancelled_download_leaves_door_serving(tmp_path):
    world = start_door_world(tmp_path)
    try:
        project_id = _new_project(world)
        object_id = _ingest(world, project_id, os.urandom(4 * 1024 * 1024))["object_id"]
        path = f"{API_RUNTIME}/v1/objects/" + urllib.parse.quote(object_id, safe="")
        request = (
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{world.port}\r\nOrigin: {HOSTED}\r\nConnection: close\r\n\r\n"
        ).encode()
        sock = socket.create_connection(("127.0.0.1", world.port), timeout=10)
        try:
            sock.sendall(request)
            received = sock.recv(1024)
            assert received.split(b"\r\n", 1)[0].split(b" ")[1:2] == [b"200"]
        finally:
            sock.close()
        _assert_health_answers(world)
    finally:
        world.stop()


# 9. Audit ---------------------------------------------------------------------

def test_audit_lines_without_credentials(tmp_path):
    audit = tmp_path / "audit.jsonl"
    world = start_door_world(tmp_path, audit_log=audit)
    try:
        data = os.urandom(2048)
        project_id = _new_project(world)
        object_id = _ingest(world, project_id, data)["object_id"]
        object_path = f"{API_RUNTIME}/v1/objects/" + urllib.parse.quote(object_id, safe="")

        assert world.call(f"{API_RUNTIME}/v1/health").status == 200
        assert world.call(object_path).status == 200
        assert world.call(f"{API_RUNTIME}/v1/health", origin=EVIL).status == 403

        lines = _read_complete_audit_lines(audit, 3)
        for entry in lines:
            assert set(entry) == {"at", "method", "path", "origin", "status", "response_bytes"}

        # Each request is audited on its own handler thread after its response,
        # so rows can land in any order; identify them by content.
        assert len(lines) == 3
        (obj,) = [entry for entry in lines if entry["path"].startswith("/v1/objects/")]
        (foreign,) = [entry for entry in lines if entry["origin"] == EVIL]
        (health,) = [entry for entry in lines if entry is not obj and entry is not foreign]
        assert health["path"] == "/v1/health"
        assert health["status"] == 200 and health["method"] == "GET"
        assert obj["path"] == f"/v1/objects/{object_id}"
        assert obj["status"] == 200
        assert obj["response_bytes"] == len(data)
        assert foreign["status"] == 403
        assert foreign["origin"] == EVIL

        assert world.product_token not in audit.read_text(encoding="utf-8")
    finally:
        world.stop()


# 10. Preflight refuses what a browser would never send, rather than reading it as nothing.


def _raw_options(world, headers):
    """OPTIONS with repeatable headers, as (name, value) pairs."""
    connection = http.client.HTTPConnection("127.0.0.1", world.port, timeout=30)
    try:
        connection.putrequest("OPTIONS", f"{API_RUNTIME}/v1/projects", skip_host=True, skip_accept_encoding=True)
        for name, value in [("Host", f"127.0.0.1:{world.port}"), ("Origin", HOSTED), ("Access-Control-Request-Method", "POST"), *headers]:
            connection.putheader(name, value)
        connection.endheaders()
        response = connection.getresponse()
        return response.status, json.loads(response.read() or b"null")
    finally:
        connection.close()


def test_preflight_refuses_repeated_request_headers_and_browser_credentials(tmp_path):
    world = start_door_world(tmp_path)
    try:
        assert _raw_options(world, [("Access-Control-Request-Headers", "content-type")])[0] == 204
        for repeated in ([("Access-Control-Request-Headers", "content-type"), ("Access-Control-Request-Headers", "authorization")],
                         [("Access-Control-Request-Headers", "content-type"), ("Access-Control-Request-Headers", "content-type")]):
            assert _raw_options(world, repeated) == (403, {"error": "header_not_allowed"}), repeated
        for credential in [("Authorization", "Bearer browser"), ("Cookie", "a=b")]:
            assert _raw_options(world, [("Access-Control-Request-Headers", "content-type"), credential]) == (403, {"error": "browser_credentials_forbidden"}), credential
    finally:
        world.stop()


# 11. PC-2: the enumerated door port, the product actor, CSRF payloads, and Range.

def test_door_port_whitelist_is_enumerated_and_enforced():
    from astrid_runtime.bootstrap import DoorSettings
    from runtime_protocol.door import ALLOWED_DOOR_PORTS, validate_door_port

    assert ALLOWED_DOOR_PORTS == frozenset(range(17340, 17350))
    # 0 stays allowed: the OS assigns the ephemeral port.
    assert validate_door_port(0) == 0
    assert DoorSettings(origin=HOSTED, port=0).port == 0
    for port in (17340, 17341, 17349):
        assert validate_door_port(port) == port
        assert DoorSettings(origin=HOSTED, port=port).port == port
    for port in (17339, 17350, 8080, 1, 65535, -1, 17340.0, "17340", True):
        with pytest.raises(ValueError):
            validate_door_port(port)
        with pytest.raises(ValueError):
            DoorSettings(origin=HOSTED, port=port)


def test_foreign_origin_and_host_are_refused_with_403(tmp_path):
    world = start_door_world(tmp_path)
    try:
        port = world.port
        path = f"{API_RUNTIME}/v1/health"
        for origin in (None, "", "null", EVIL, "https://evil.test:8443", "http://hosted.test", HOSTED + "/"):
            reply = world.call(path, origin=origin)
            assert reply.status == 403, origin
            assert reply.json() == {"error": "hosted_origin_required"}, origin
            assert "access-control-allow-origin" not in reply.headers, origin
        for host in (f"localhost:{port}", f"127.0.0.1:{port + 1}", "[::1]", f"[::1]:{port}", "evil.test",
                     f"127.0.0.1.evil.test:{port}"):
            reply = world.call(path, origin=HOSTED, host=host)
            assert reply.status == 403, host
            assert reply.json() == {"error": "invalid_host"}, host
        assert world.call(path).status == 200
    finally:
        world.stop()


def test_a_credential_naming_another_actor_is_a_503_identity_mismatch(tmp_path):
    world = start_door_world(tmp_path)
    try:
        assert world.call(f"{API_RUNTIME}/v1/health").status == 200
        original = world.credential_file.read_text(encoding="utf-8")
        for actor in ("owner", "astrid-pack-host", "someone-else"):
            write_owner_only(world.credential_file, {"version": 1, "scope": "astrid", "actor_id": actor, "token": world.product_token})
            reply = world.call(f"{API_RUNTIME}/v1/health")
            assert reply.status == 503, actor
            assert reply.json() == {"error": "runtime_identity_mismatch"}, actor
        # An unknown bearer is ordinary unavailability, not a mismatch.
        write_owner_only(world.credential_file, {"version": 1, "scope": "astrid", "actor_id": "someone-else", "token": "not-a-token"})
        assert world.call(f"{API_RUNTIME}/v1/health").json() == {"error": "runtime_unavailable"}
        world.credential_file.write_text(original, encoding="utf-8")
        assert world.call(f"{API_RUNTIME}/v1/health").status == 200
    finally:
        world.stop()


def test_cross_site_simple_payloads_are_refused_on_mutating_routes(tmp_path):
    world = start_door_world(tmp_path)
    try:
        project_id = _new_project(world, key="pc2-project", name="PC2")
        app_state = f"{API_RUNTIME}/v1/app-state/user/pc2-csrf"
        # Valid JSON: a cross-site `fetch` string sends exactly this as `text/plain`.
        forged = json.dumps({"content": {"forged": True}, "expected_version": 0}).encode()
        simple = ("application/x-www-form-urlencoded", "text/plain", "text/plain;charset=UTF-8", "multipart/form-data; boundary=pc2")
        mutating = (
            (app_state, "PUT", forged),
            (f"{API_RUNTIME}/v1/projects", "POST", forged),
            (f"{API_RUNTIME}/v1/projects/{project_id}", "PATCH", forged),
            (f"{API_RUNTIME}/v1/projects/selection", "DELETE", None),
        )
        for path, method, body in mutating:
            for content_type in simple:
                reply = world.call(path, method, headers={"Content-Type": content_type}, body=body)
                assert reply.status == 415, (path, method, content_type)
                assert reply.json() == {"error": "unsupported_content_type"}, (path, method, content_type)
                for origin in (None, EVIL):
                    refused = world.call(path, method, origin=origin, headers={"Content-Type": content_type}, body=body)
                    assert refused.status == 403, (path, method, content_type, origin)
                    assert refused.json() == {"error": "hosted_origin_required"}, (path, method, content_type, origin)

        # The refused payload never reached a handler: the same write from version 0 still succeeds.
        reply = world.call(app_state, "PUT", headers={"Content-Type": "application/json", "Idempotency-Key": "pc2-legit"},
                           body=forged)
        assert reply.status == 200, reply.body
        assert reply.json()["data"]["version"] == 1

        # Browser credentials on a mutating route are refused before the body is read.
        for header in ({"Authorization": "Bearer browser"}, {"Cookie": "sid=browser"}):
            refused = world.call(app_state, "PUT", headers={"Content-Type": "application/json", **header}, body=forged)
            assert refused.status == 403, header
            assert refused.json() == {"error": "browser_credentials_forbidden"}, header
    finally:
        world.stop()


def test_binary_object_uploads_keep_their_media_types_through_the_door(tmp_path):
    world = start_door_world(tmp_path)
    try:
        project_id = _new_project(world, key="pc2-binary", name="PC2 binary")
        path = f"{API_RUNTIME}/v1/projects/{project_id}/objects"
        for index, media_type in enumerate(("application/octet-stream", "image/png", "video/mp4", "audio/wav")):
            reply = world.call(path, "POST", headers={"Content-Type": media_type, "Idempotency-Key": f"pc2-binary-{index}"},
                               body=b"\x00\x01\x02" + media_type.encode())
            assert reply.status == 201, (media_type, reply.body)
            assert _unwrap(reply.json())["media_type"] == media_type, media_type
    finally:
        world.stop()


def test_separate_support_roots_provision_their_own_door_actor(tmp_path):
    roots = {}
    try:
        for name in ("a", "b", "c"):
            (tmp_path / name).mkdir()
            roots[name] = start_door_world(tmp_path / name, provision=False)
        tokens = {name: world.provision(actor=f"astrid-pc2-{name}") for name, world in roots.items()}
        assert len(set(tokens.values())) == len(tokens)
        for name, world in roots.items():
            health = world.call(f"{API_RUNTIME}/v1/health")
            assert health.status == 200, name
            handshake = world.call(f"{API_RUNTIME}/v1/handshake", "POST", headers={"Content-Type": "application/json"},
                                   body=json.dumps({"protocol": health.json()["protocol"], "client_name": "pc2",
                                                    "client_version": "1", "requested_scopes": []}).encode()).json()
            # The door is bound to the actor this root restored and provisioned, never another root's.
            assert handshake["actor_id"] == f"astrid-pc2-{name}", name
            written = world.credential_file.read_text(encoding="utf-8")
            assert tokens[name] in written, name
            assert all(other not in written for other_name, other in tokens.items() if other_name != name), name
            # This Runtime's own listener accepts its bearer and refuses a foreign root's.
            status, _ = world.owner("GET", "/v1/realm", headers={"Authorization": f"Bearer {tokens[name]}"})
            assert status == 200, name
            for other_name, other in tokens.items():
                if other_name == name:
                    continue
                status, _ = world.owner("GET", "/v1/realm", headers={"Authorization": f"Bearer {other}"})
                assert status in (401, 403), (name, other_name)
    finally:
        for world in roots.values():
            world.stop()


def test_authenticated_range_reads_seek_through_the_door(tmp_path):
    world = start_door_world(tmp_path)
    try:
        data = bytes(range(256)) * 8
        size = len(data)
        project_id = _new_project(world, key="pc2-range", name="PC2 range")
        object_id = _ingest(world, project_id, data, key="pc2-range-object")["object_id"]
        path = f"{API_RUNTIME}/v1/objects/" + urllib.parse.quote(object_id, safe="")

        first = world.call(path, headers={"Range": "bytes=0-9"})
        assert first.status == 206, first.body
        assert first.body == data[:10]
        assert first.headers["content-range"] == f"bytes 0-9/{size}"
        assert first.headers["accept-ranges"] == "bytes"
        assert first.headers["cache-control"] == "private, max-age=31536000, immutable"

        middle = world.call(path, headers={"Range": "bytes=1000-1999"})
        assert middle.status == 206 and middle.body == data[1000:2000]
        assert middle.headers["content-range"] == f"bytes 1000-1999/{size}"

        tail = world.call(path, headers={"Range": "bytes=2000-"})
        assert tail.status == 206 and tail.body == data[2000:]
        assert tail.headers["content-range"] == f"bytes 2000-{size - 1}/{size}"

        suffix = world.call(path, headers={"Range": "bytes=-16"})
        assert suffix.status == 206 and suffix.body == data[-16:]
        assert suffix.headers["content-range"] == f"bytes {size - 16}-{size - 1}/{size}"

        for unsatisfiable in (f"bytes={size}-", f"bytes={size + 1}-{size + 2}", "bytes=-0", "bytes=abc"):
            reply = world.call(path, headers={"Range": unsatisfiable})
            assert reply.status == 416, unsatisfiable
            assert reply.headers["content-range"] == f"bytes */{size}"
            assert reply.headers["accept-ranges"] == "bytes"

        # Only the authenticated product actor is served: a door credential naming
        # another actor is refused before the object is opened.
        original = world.credential_file.read_text(encoding="utf-8")
        write_owner_only(world.credential_file, {"version": 1, "scope": "astrid", "actor_id": "owner", "token": world.product_token})
        refused = world.call(path, headers={"Range": "bytes=0-9"})
        assert refused.status == 503
        assert refused.json() == {"error": "runtime_identity_mismatch"}
        world.credential_file.write_text(original, encoding="utf-8")
        restored = world.call(path, headers={"Range": "bytes=0-9"})
        assert restored.status == 206 and restored.body == data[:10]
    finally:
        world.stop()
