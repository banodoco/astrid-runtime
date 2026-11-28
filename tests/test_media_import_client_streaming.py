from __future__ import annotations

import hashlib
import http.client
import io
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "packages" / "python"))
from astrid_runtime_client import WorkspaceClient


class _Wire:
    """Socket boundary only: urllib and http.client still build and send the request."""

    def __init__(self):
        self.request_line = None
        self.headers = {}
        self.body_size = 0
        self.body_digest = hashlib.sha256()
        self.body_chunks = []

    def sendall(self, data):
        if self.request_line is None:
            header, separator, data = bytes(data).partition(b"\r\n\r\n")
            assert separator == b"\r\n\r\n"
            request_line, *lines = header.decode("iso-8859-1").split("\r\n")
            self.request_line = request_line
            self.headers = {
                name.lower(): value.strip()
                for name, value in (line.split(":", 1) for line in lines)
            }
        if data:
            self.body_size += len(data)
            self.body_digest.update(data)
            self.body_chunks.append(len(data))

    def makefile(self, mode):
        assert mode == "rb"
        body = json.dumps({"data": {"asset_id": "asset-1"}, "receipt": {"receipt_id": "receipt-1"}}).encode()
        return io.BytesIO(
            b"HTTP/1.1 201 Created\r\nConnection: close\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode()
            + body
        )

    def close(self):
        pass


@pytest.fixture
def wire(monkeypatch):
    socket = _Wire()

    def connect(connection):
        assert connection.host == "127.0.0.1"
        connection.sock = socket

    monkeypatch.setattr(http.client.HTTPConnection, "connect", connect)
    return socket


class _ReadProbe(io.BytesIO):
    def __init__(self, raw, wire):
        super().__init__(raw)
        self.wire = wire
        self.read_sizes = []
        self.start = 0

    def __bytes__(self):
        raise AssertionError("the client must not convert the stream to bytes")

    def read(self, size=-1):
        assert 0 < size <= 64 * 1024, "unbounded body read"
        assert self.wire.request_line is not None, "read before request headers were sent"
        assert self.wire.body_size == self.tell() - self.start, "read ahead of the previous socket write"
        self.read_sizes.append(size)
        return super().read(size)


@pytest.mark.parametrize("as_stream", [True, False], ids=["stream", "bytes"])
def test_media_import_uses_real_stdlib_request_and_preserves_headers(wire, as_stream):
    raw = bytes(range(256)) * 1024 + b"tail"
    digest = hashlib.sha256(raw).hexdigest()
    # Keep the existing media-import digest representation, including its prefix.
    expected_digest = "sha256:" + digest
    stream = _ReadProbe(b"prefix" + raw, wire)
    stream.seek(len(b"prefix"))
    stream.start = stream.tell()
    data = stream if as_stream else raw
    kwargs = {"size": len(raw)} if as_stream else {}

    result = WorkspaceClient("http://127.0.0.1:8765", "owner-token").import_project_media(
        "p/one", data, media_type="video/mp4", idempotency_key="same-key",
        filename="clip.mp4", expected_digest=expected_digest, width=1920,
        height=1080, duration_seconds=3.0, **kwargs,
    )

    assert wire.request_line == "POST /v1/projects/p%2Fone/media-imports HTTP/1.1"
    assert {key: wire.headers[key] for key in (
        "content-length", "content-type", "idempotency-key", "x-original-name",
        "x-expected-digest", "x-media-width", "x-media-height",
        "x-media-duration-seconds", "authorization", "accept",
    )} == {
        "content-length": str(len(raw)), "content-type": "video/mp4",
        "idempotency-key": "same-key", "x-original-name": "clip.mp4",
        "x-expected-digest": expected_digest, "x-media-width": "1920",
        "x-media-height": "1080", "x-media-duration-seconds": "3.0",
        "authorization": "Bearer owner-token", "accept": "application/json",
    }
    assert wire.headers["x-request-id"].startswith("request-")
    assert "transfer-encoding" not in wire.headers
    assert wire.body_size == len(raw)
    assert wire.body_digest.hexdigest() == digest
    assert result["asset_id"] == "asset-1"
    assert result.receipt["receipt_id"] == "receipt-1"
    if as_stream:
        assert len(stream.read_sizes) > 2
        assert len(wire.body_chunks) > 1
        assert max(wire.body_chunks) <= 64 * 1024
        assert stream.tell() == stream.start + len(raw)
        assert not stream.closed
    else:
        assert not stream.read_sizes


@pytest.mark.parametrize("size", [None, -1, True, 1.5, "3"])
def test_media_import_rejects_invalid_stream_size_before_transport(wire, size):
    stream = _ReadProbe(b"abc", wire)
    with pytest.raises(ValueError, match="stream size"):
        WorkspaceClient("http://127.0.0.1:8765").import_project_media(
            "p", stream, size=size, media_type="image/png", idempotency_key="invalid"
        )
    assert wire.request_line is None
    assert not stream.read_sizes
    assert not stream.closed
