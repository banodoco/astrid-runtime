"""The descriptor-based clone helper and its platform guard (Plan 80 IP-2)."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from runtime_protocol import fsclone


def test_descriptor_clone_supported_matches_the_host_call() -> None:
    # ``fclonefileat`` is Darwin-only; nothing else may claim support.
    assert fsclone.descriptor_clone_supported() is (sys.platform == "darwin")


def test_windows_guard_refuses_without_touching_ctypes(monkeypatch) -> None:
    """Windows has no ``ctypes.CDLL(None)``: the guard refuses, it does not raise."""
    monkeypatch.setattr(fsclone, "_os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(
        fsclone.ctypes, "CDLL",
        lambda *args, **kwargs: pytest.fail("ctypes.CDLL(None) must never be reached on Windows"),
    )
    assert fsclone.descriptor_clone_supported() is False
    assert fsclone.clone_descriptor(0, 0, "clone.bin") is False


def test_missing_clone_call_is_an_unsupported_result_not_an_error(monkeypatch) -> None:
    monkeypatch.setattr(fsclone, "_descriptor_clone", lambda: None)
    assert fsclone.descriptor_clone_supported() is False
    assert fsclone.clone_descriptor(0, 0, "clone.bin") is False


def test_normalize_clone_sets_0600_and_clears_extended_attributes(tmp_path: Path) -> None:
    target = tmp_path / "clone.bin"
    target.write_bytes(b"clone")
    os.chmod(target, 0o644)
    if hasattr(os, "setxattr"):
        os.setxattr(target, "user.astrid_test", b"inherited")
    fd = os.open(target, os.O_RDONLY)
    try:
        fsclone.normalize_clone(fd, target)
        assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o600
        if hasattr(os, "listxattr"):
            assert "user.astrid_test" not in os.listxattr(fd)
    finally:
        os.close(fd)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


@pytest.mark.darwin_native
def test_real_clone_copies_bytes_and_leaves_the_source_unchanged(tmp_path: Path) -> None:
    payload = os.urandom(65536)
    source = tmp_path / "source.bin"
    source.write_bytes(payload)
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    before = source.stat()

    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    uploads_fd = os.open(uploads, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert fsclone.clone_descriptor(source_fd, uploads_fd, "clone.bin") is True
    finally:
        os.close(uploads_fd)
        os.close(source_fd)

    clone = uploads / "clone.bin"
    assert hashlib.sha256(clone.read_bytes()).hexdigest() == hashlib.sha256(payload).hexdigest()
    after = source.stat()
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)
