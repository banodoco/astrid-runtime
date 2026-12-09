"""A server that refuses a body early must be heard, not reported as EPIPE."""

from __future__ import annotations

import json
import socket
import threading

import pytest

from astrid_runtime_client import ApiError, WorkspaceClient
from runtime_protocol.errors import BodyTooLargeError

LIMIT = 1024 * 1024


class _EarlyRefuser:
    """Answers 413 as soon as the headers arrive, then closes without reading the body."""

    def __init__(self, reply: bytes):
        self.reply = reply
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.endpoint = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        connection, _ = self.listener.accept()
        with connection:
            seen = b""
            while b"\r\n\r\n" not in seen:
                chunk = connection.recv(65536)
                if not chunk:
                    return
                seen += chunk
            connection.sendall(self.reply)
            # Closing with the body unread is what turns the client's send into EPIPE/ECONNRESET.

    def close(self):
        self.listener.close()
        self.thread.join(5)


def _reply(status_line: str, payload: dict) -> bytes:
    body = json.dumps(payload).encode()
    return (f"HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body


def _commit(endpoint: str, size: int):
    client = WorkspaceClient(endpoint, "token", timeout=10)
    padding = "x" * size
    return client.commit_timeline(
        "project", "timeline",
        {"commands": [{"op": "clip.delete", "padding": padding}]},
        idempotency_key="k",
    )


def test_oversize_commit_surfaces_the_servers_413_not_a_broken_pipe():
    size = 16 * 1024 * 1024
    error = BodyTooLargeError(f"request body exceeds {LIMIT} byte limit", limit=LIMIT, size=size).as_dict()
    server = _EarlyRefuser(_reply("413 Payload Too Large", error))
    try:
        with pytest.raises(ApiError) as caught:
            _commit(server.endpoint, size)
    finally:
        server.close()
    assert caught.value.status == 413
    assert caught.value.code == "payload_too_large"
    assert caught.value.details["limit_bytes"] == LIMIT
    assert caught.value.details["size_bytes"] == size


def test_send_failure_without_a_reply_still_reports_the_transport_error():
    server = _EarlyRefuser(b"")
    try:
        with pytest.raises(ApiError) as caught:
            _commit(server.endpoint, 16 * 1024 * 1024)
    finally:
        server.close()
    assert caught.value.code == "transport_error"
