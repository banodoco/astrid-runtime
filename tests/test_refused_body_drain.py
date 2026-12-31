"""A refused oversize body reaches the client as a clean 413, not EPIPE/RST."""
import json
import socket
import threading
import time
from types import SimpleNamespace

import pytest

from runtime_protocol.server import RuntimeHandler, RuntimeHTTPServer

PATH = "/v1/projects/project-1/timelines/main/commit"
LIMIT = RuntimeHandler.TIMELINE_BODY_BYTES


class _Credentials:
    def require(self, token, scope):
        return {"actor": "editor", "scopes": [scope]}


@pytest.fixture
def address():
    server = RuntimeHTTPServer(("127.0.0.1", 0), RuntimeHandler)
    server.runtime = SimpleNamespace(reap_task_lifetimes=lambda: None)
    server.credentials = _Credentials()
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        yield server.server_address[:2]
    finally:
        server.shutdown()
        thread.join(5)
        server.server_close()


def _headers(length):
    return (f"POST {PATH} HTTP/1.1\r\nHost: runtime\r\nAuthorization: Bearer t\r\n"
            f"Idempotency-Key: k\r\nContent-Type: application/json\r\n"
            f"Content-Length: {length}\r\n\r\n").encode()


def _read_response(sock):
    data = bytearray()
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    head, _, body = bytes(data).partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), json.loads(body)


def _assert_payload_too_large(status, body, size):
    assert status == 413
    assert body["code"] == "payload_too_large"
    assert body["details"] == {"limit_bytes": LIMIT, "size_bytes": size}
    assert body["request_id"]


def test_oversize_commit_body_is_fully_sent_and_answered_with_413(address):
    size = 1_900_000
    with socket.create_connection(address, timeout=10) as sock:
        # The writer must never see EPIPE/ECONNRESET while uploading the body.
        sock.sendall(_headers(size) + b"x" * size)
        _assert_payload_too_large(*_read_response(sock), size)


def test_body_above_drain_cap_is_refused_without_reading_it(address):
    size = RuntimeHandler.REFUSED_BODY_DRAIN_BYTES + 1
    with socket.create_connection(address, timeout=10) as sock:
        started = time.monotonic()
        sock.sendall(_headers(size) + b"x" * 1024)
        # The rest of the body is never sent: the server must not wait for it.
        status, body = _read_response(sock)
        assert time.monotonic() - started < 2
        _assert_payload_too_large(status, body, size)


def test_stalled_body_drain_is_time_bounded(address, monkeypatch):
    monkeypatch.setattr(RuntimeHandler, "REFUSED_BODY_DRAIN_SECONDS", 0.3)
    size = 1_900_000
    with socket.create_connection(address, timeout=10) as sock:
        started = time.monotonic()
        sock.sendall(_headers(size) + b"x" * 1024)
        status, body = _read_response(sock)
        assert time.monotonic() - started < 3
        _assert_payload_too_large(status, body, size)
