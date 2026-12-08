from __future__ import annotations

import hashlib
import json
import math
from .dirfd import filesystem as os
import stat
import subprocess
import uuid
import wave
from dataclasses import dataclass
from pathlib import Path

from .dirfd import open_directory_chain, mkdir_chain_at
from .errors import ConflictError, NotFoundError, ValidationError

IO_CHUNK_BYTES = 1024 * 1024
DEFAULT_MAX_OBJECT_BYTES = 5 * 1024 ** 3
MEDIA_PROBE_TIMEOUT_SECONDS = 30
# Forced local demuxers: a probe can never open a playlist or a URL named inside the bytes.
MEDIA_DEMUXERS = {
    "image/png": "png_pipe", "image/jpeg": "jpeg_pipe", "image/webp": "webp_pipe",
    "image/gif": "gif", "image/bmp": "bmp_pipe", "image/tiff": "tiff_pipe",
    "image/avif": "mov", "video/mp4": "mov", "video/quicktime": "mov",
    "video/webm": "matroska", "video/x-matroska": "matroska", "video/x-msvideo": "avi",
    "video/mpeg": "mpeg", "video/mp2t": "mpegts", "audio/wav": "wav",
    "audio/x-wav": "wav", "audio/mpeg": "mp3", "audio/ogg": "ogg",
    "audio/flac": "flac", "audio/aac": "aac", "audio/mp4": "mov", "audio/webm": "matroska",
}
MEDIA_PROBE_ARGS = ("-v", "error", "-max_alloc", "67108864", "-protocol_whitelist", "file,pipe",
                    "-probesize", "8388608", "-analyzeduration", "5000000")


def _positive_seconds(value):
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    return seconds if math.isfinite(seconds) and seconds > 0 else None


def file_identity(value):
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


@dataclass
class StagedObject:
    path: Path
    digest: str
    size: int

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.discard()

    def discard(self):
        self.path.unlink(missing_ok=True)


class ContentAddressedStore:
    """Append-only SHA-256 store; transfer/hash precede immutable publication."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def path_for(self, digest: str) -> Path:
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValidationError("invalid SHA-256 digest")
        return self.root / digest[:2] / digest[2:]

    def stage(self, chunks, staging_root, *, max_bytes=DEFAULT_MAX_OBJECT_BYTES, expected_digest=None):
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 0 < max_bytes <= DEFAULT_MAX_OBJECT_BYTES:
            raise ValidationError("object byte limit must be between 1 and 5368709120")
        root_fd = open_directory_chain(staging_root)
        uploads_fd = -1
        name = uuid.uuid4().hex + ".upload"
        try:
            uploads_fd = mkdir_chain_at(root_fd, "uploads")
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=uploads_fd)
            size = 0
            hasher = hashlib.sha256()
            try:
                with os.fdopen(fd, "wb") as stream:
                    for chunk in chunks:
                        if not isinstance(chunk, (bytes, bytearray, memoryview)):
                            raise ValidationError("object stream chunks must be bytes")
                        # memoryview length counts elements, not necessarily bytes.
                        chunk = memoryview(chunk).cast("B")
                        size += len(chunk)
                        if size > max_bytes:
                            raise ValidationError(f"object exceeds {max_bytes} byte limit")
                        # Even an in-process iterator must not cause oversized writes.
                        for offset in range(0, len(chunk), IO_CHUNK_BYTES):
                            part = memoryview(chunk)[offset:offset + IO_CHUNK_BYTES]
                            stream.write(part)
                            hasher.update(part)
                    stream.flush()
                    os.fsync(stream.fileno())
                digest = hasher.hexdigest()
                expected = (expected_digest or "").removeprefix("sha256:") or None
                if expected and expected != digest:
                    raise ConflictError("content hash does not match expected digest", details={"expected": expected, "actual": digest})
                return StagedObject(Path(staging_root) / "uploads" / name, digest, size)
            except BaseException:
                os.unlink(name, dir_fd=uploads_fd)
                raise
        finally:
            if uploads_fd >= 0:
                os.close(uploads_fd)
            os.close(root_fd)

    def open(self, digest):
        self.path_for(digest)
        root_fd = open_directory_chain(self.root)
        prefix_fd = -1
        try:
            prefix_fd = os.open(digest[:2], os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=root_fd)
            fd = os.open(digest[2:], os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0), dir_fd=prefix_fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                raise ConflictError("CAS object must be a regular file")
            return os.fdopen(fd, "rb")
        except FileNotFoundError as exc:
            raise NotFoundError("object not found") from exc
        except OSError as exc:
            raise ConflictError("CAS object must be an accessible ordinary file") from exc
        finally:
            if prefix_fd >= 0:
                os.close(prefix_fd)
            os.close(root_fd)

    def existing_identity(self, digest, size):
        """Verify potential deduplication outside the database critical section."""
        try:
            with self.open(digest) as stream:
                self._verify_open_stream(stream, digest, size)
                final = os.fstat(stream.fileno())
                return file_identity(final)
        except NotFoundError:
            return None

    @staticmethod
    def _verify_open_stream(stream, digest, expected_size):
        initial = os.fstat(stream.fileno())
        if not stat.S_ISREG(initial.st_mode) or initial.st_size != expected_size:
            raise ConflictError("CAS collision or corrupt existing object")
        stream.seek(0)
        hasher = hashlib.sha256()
        while chunk := stream.read(IO_CHUNK_BYTES):
            hasher.update(chunk)
        final = os.fstat(stream.fileno())
        if file_identity(initial) != file_identity(final) or hasher.hexdigest() != digest:
            raise ConflictError("CAS collision or corrupt existing object")
        return initial

    def wav_duration(self, digest, size):
        """Read a verified WAV header without buffering the CAS object."""
        with self.open(digest) as stream:
            initial = self._verify_open_stream(stream, digest, size)
            try:
                stream.seek(0)
                with wave.open(stream, "rb") as reader:
                    frames = reader.getnframes()
                    rate = reader.getframerate()
                duration = None if rate <= 0 else frames / rate
            except (EOFError, OSError, ValueError, ZeroDivisionError, wave.Error):
                duration = None
            final = os.fstat(stream.fileno())
            if file_identity(initial) != file_identity(final):
                raise ConflictError("CAS object changed during WAV inspection")
            if duration is None or not math.isfinite(duration) or duration <= 0:
                return None
            return duration

    def media_duration(self, digest, size, media_type):
        """The intrinsic duration of a verified audio/video object, or ``None`` when unreadable.

        WAV is read from its header (as speech settlement does); other containers are
        probed with a forced local demuxer. The container's duration is preferred, then
        the first audio/video stream's, as a client probe of the same file reports it.
        """
        normalized = str(media_type or "").lower().split(";", 1)[0].strip()
        if normalized in {"audio/wav", "audio/x-wav"}:
            return self.wav_duration(digest, size)
        demuxer = MEDIA_DEMUXERS.get(normalized)
        if demuxer is None or not normalized.startswith(("video/", "audio/")):
            return None
        path = self.path_for(digest)
        with self.open(digest) as stream:
            initial = self._verify_open_stream(stream, digest, size)
            try:
                probe = subprocess.run(
                    ["ffprobe", *MEDIA_PROBE_ARGS, "-f", demuxer, "-show_entries",
                     "stream=codec_type,duration:format=duration", "-of", "json", str(path)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    timeout=MEDIA_PROBE_TIMEOUT_SECONDS, check=True,
                )
                info = json.loads(probe.stdout)
            except (OSError, ValueError, subprocess.SubprocessError):
                info = None
            final = os.fstat(stream.fileno())
            if file_identity(initial) != file_identity(final) or file_identity(path.stat()) != file_identity(final):
                raise ConflictError("CAS object changed during media inspection")
        if not isinstance(info, dict):
            return None
        duration = _positive_seconds((info.get("format") or {}).get("duration"))
        if duration is None:
            duration = next((seconds for item in info.get("streams") or [] if isinstance(item, dict)
                             and item.get("codec_type") in {"video", "audio"}
                             and (seconds := _positive_seconds(item.get("duration"))) is not None), None)
        return duration

    def publish(self, staged, *, existing_identity=None):
        """No-replace, same-filesystem publication. Caller owns publication journal."""
        digest = staged.digest
        self.path_for(digest)
        root_fd = open_directory_chain(self.root)
        prefix_fd = -1
        try:
            prefix_fd = mkdir_chain_at(root_fd, digest[:2])
            try:
                os.link(staged.path, digest[2:], dst_dir_fd=prefix_fd, follow_symlinks=False)
                deduplicated = False
                os.fsync(prefix_fd)
                os.fsync(root_fd)
            except FileExistsError:
                value = os.stat(digest[2:], dir_fd=prefix_fd, follow_symlinks=False)
                if not stat.S_ISREG(value.st_mode) or existing_identity != file_identity(value):
                    raise ConflictError("CAS destination changed during publication; retry request")
                deduplicated = True
            value = os.stat(digest[2:], dir_fd=prefix_fd, follow_symlinks=False)
            return {"digest": digest, "size": staged.size, "deduplicated": deduplicated, "identity": file_identity(value)}
        finally:
            if prefix_fd >= 0:
                os.close(prefix_fd)
            os.close(root_fd)

    def put(self, data: bytes, *, expected_digest=None) -> dict:
        staged = self.stage((data,), self.root, expected_digest=expected_digest)
        try:
            identity = self.existing_identity(staged.digest, staged.size)
            return self.publish(staged, existing_identity=identity)
        finally:
            staged.discard()

    def current_identity(self, digest: str):
        """One lstat: the identity of the ordinary file now at ``digest``, else None."""
        try:
            value = os.lstat(self.path_for(digest))
        except OSError:
            return None
        return file_identity(value) if stat.S_ISREG(value.st_mode) else None

    def read(self, digest: str, *, verified=None) -> bytes:
        """Read and hash an object, or skip the hash while its file is unchanged.

        ``verified`` maps digest -> the ``file_identity`` of the file whose bytes
        were hashed.  Objects are immutable and published by a no-replace hard
        link, so a file whose identity (including ``ctime``) is unchanged still
        holds the bytes that were hashed.  A changed identity is hashed again.
        """
        with self.open(digest) as stream:
            initial = file_identity(os.fstat(stream.fileno()))
            data = stream.read()
            final = file_identity(os.fstat(stream.fileno()))
        if verified is not None and initial == final and verified.get(digest) == initial:
            return data
        if _digest_bytes(data) != digest:
            if verified is not None:
                verified.pop(digest, None)
            raise ConflictError("CAS object failed hash verification")
        if verified is not None and initial == final:
            verified[digest] = initial
        return data

    def verify(self, digest: str) -> dict:
        with self.open(digest) as stream:
            size = os.fstat(stream.fileno()).st_size
        self.existing_identity(digest, size)
        return {"digest": digest, "size": size, "verified": True}
