"""The clone media-import route (Plan 80 IP-2).

The clone call itself is mocked: ``fclonefileat`` only exists on macOS, so a
Linux worker proves the route, the refusals and the "no copy fallback" policy
here, and ``tests/test_fsclone.py`` runs the real call on a Mac.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from runtime_protocol import dirfd
from runtime_protocol import fsclone
from runtime_protocol.errors import (
    AuthorizationError,
    CloneUnsupportedError,
    ConflictError,
    RuntimeErrorBase,
    SourceChangedError,
    SourceTooLargeError,
    SourceUnreadableError,
    ValidationError,
)
from runtime_protocol.server import RuntimeHandler
from runtime_protocol.service import RuntimeService
from runtime_protocol.store import RealmStore


@pytest.fixture()
def service(tmp_path: Path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    value = RuntimeService(root)
    try:
        yield value
    finally:
        value.close()


@pytest.fixture(scope="session")
def generated_video(tmp_path_factory) -> Path:
    """A real, decodable mp4 so the ordinary import path runs unchanged."""
    missing = [tool for tool in ("ffmpeg", "ffprobe") if shutil.which(tool) is None]
    assert not missing, f"required media tools are unavailable: {', '.join(missing)}"
    target = tmp_path_factory.mktemp("clone-source") / "clip.mp4"
    subprocess.run(
        ["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=64x48:rate=1",
         "-frames:v", "1", "-pix_fmt", "yuv420p", "-y", str(target)],
        check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return target


def _identity(path: Path) -> dict:
    value = path.stat()
    return {"dev": value.st_dev, "ino": value.st_ino, "size": value.st_size, "mtime_ns": value.st_mtime_ns}


def _project(service: RuntimeService, slug: str = "clones") -> dict:
    return service.create_project({"slug": slug, "name": slug.title()}, idempotency_key=f"project-{slug}")


def _staging_files(service: RuntimeService) -> list[str]:
    uploads = service.store.staging_root / "uploads"
    return sorted(entry.name for entry in uploads.glob("*")) if uploads.exists() else []


def _forbid(name: str):
    def explode(*_args, **_kwargs):
        raise AssertionError(f"the clone route must never call {name}")
    return explode


def _install_clone(monkeypatch: pytest.MonkeyPatch, *, swap: Path | None = None) -> dict:
    """Stand in for the kernel's ``fclonefileat`` with an in-process byte copy.

    The standalone module function and the service's imported name are both
    replaced so the "no copy fallback" assertion can forbid ``copy_file_at``.
    """
    calls: list[str] = []

    def fake_clone(source_fd: int, destination_fd: int, destination_name: str) -> bool:
        os.lseek(source_fd, 0, os.SEEK_SET)
        payload = bytearray()
        while chunk := os.read(source_fd, 1 << 16):
            payload += chunk
        if swap is not None:
            # Simulate a name swapped between the caller's open and the clone.
            swap.unlink()
            swap.write_bytes(b"swapped-after-open")
        fd = os.open(destination_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=destination_fd)
        with os.fdopen(fd, "wb") as stream:
            stream.write(bytes(payload))
        calls.append(destination_name)
        return True

    monkeypatch.setattr("runtime_protocol.service.descriptor_clone_supported", lambda: True)
    monkeypatch.setattr("runtime_protocol.service.clone_descriptor", fake_clone)
    monkeypatch.setattr(dirfd, "copy_file_at", _forbid("copy_file_at"))
    monkeypatch.setattr(fsclone, "clone_or_copy_file", _forbid("clone_or_copy_file"))
    return {"calls": calls}


def _assert_untouched(service: RuntimeService, key: str) -> None:
    connection = service.store.conn
    for table in ("generations", "generation_variants", "objects"):
        count = connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        assert count == 0, f"{table} gained {count} row(s) for refused key {key!r}"
    recorded = connection.execute(
        "SELECT COUNT(*) FROM command_idempotency WHERE command_kind IN ('media.import', 'object.ingest') OR idempotency_key=?",
        (key,),
    ).fetchone()[0]
    assert recorded == 0, f"a refused clone recorded an idempotency row for {key!r}"
    assert _staging_files(service) == [], "a refused clone left a staging file"


def test_cloned_video_is_imported_cataloged_and_placeable(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    clone = _install_clone(monkeypatch)
    source = generated_video
    before = source.stat()
    project = _project(service)

    result = service.import_media_clone(
        project["id"], path=str(source), identity=_identity(source), media_type="video/mp4",
        original_name="clip.mp4", actor_id="product-user", width=64, height=48,
        duration_seconds=1.0, idempotency_key="clone-1",
    )
    imported = result["data"]

    assert clone["calls"], "the clone call was never made"
    assert imported["transfer"] == "cloned"
    assert imported["provider"] == "runtime"
    assert imported["status"] == "completed"
    assert imported["import_operation_id"] == "clone-1"
    assert imported["entry"] == {
        "object_id": imported["asset_id"],
        "media_type": "video/mp4",
        "size": before.st_size,
        "filename": "clip.mp4",
    }
    assert imported["provenance"] == {
        "source": "external_upload",
        "origin": "imported",
        "actor_id": "product-user",
        "import_operation_id": "clone-1",
    }

    # Catalogued and placeable: the returned ids resolve through the read path.
    generation = service.get_generation(imported["generation_id"])
    variants = service.list_variants(imported["generation_id"])["items"]
    assert generation["project_id"] == project["id"]
    assert generation["type"] == "video"
    assert [row["generation_id"] for row in service.list_generations(project["id"])["items"]] == [imported["generation_id"]]
    assert [row["variant_id"] for row in variants] == [imported["variant_id"]]
    assert variants[0]["object_id"] == imported["asset_id"]
    assert variants[0]["metadata"]["is_primary"] is True

    # The staged clone is gone once published; the source is untouched.
    assert _staging_files(service) == []
    after = source.stat()
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)


def test_replay_with_the_same_key_replays_the_same_result(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    _install_clone(monkeypatch)
    project = _project(service)
    kwargs = {
        "path": str(generated_video),
        "identity": _identity(generated_video),
        "media_type": "video/mp4",
        "original_name": "clip.mp4",
        "actor_id": "product-user",
        "idempotency_key": "clone-replay",
    }
    first = service.import_media_clone(project["id"], **kwargs)
    second = service.import_media_clone(project["id"], **kwargs)
    assert second == first
    assert second["data"]["transfer"] == "cloned"
    assert service.store.conn.execute("SELECT COUNT(*) FROM generations").fetchone()[0] == 1
    assert service.store.conn.execute("SELECT COUNT(*) FROM generation_variants").fetchone()[0] == 1
    assert _staging_files(service) == []


def test_clone_unsupported_without_a_clone_call(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    monkeypatch.setattr("runtime_protocol.service.descriptor_clone_supported", lambda: False)
    project = _project(service)
    with pytest.raises(CloneUnsupportedError) as refused:
        service.import_media_clone(
            project["id"], path=str(generated_video), identity=_identity(generated_video),
            media_type="video/mp4", actor_id="owner", idempotency_key="no-clone",
        )
    assert refused.value.as_dict()["code"] == "clone-unsupported"
    _assert_untouched(service, "no-clone")


def test_permission_denied_is_source_unreadable(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    _install_clone(monkeypatch)
    project = _project(service)
    source = generated_video.parent / "denied.mp4"
    shutil.copyfile(generated_video, source)
    identity = _identity(source)
    os.chmod(source, 0o000)
    try:
        with pytest.raises(SourceUnreadableError) as refused:
            service.import_media_clone(
                project["id"], path=str(source), identity=identity, media_type="video/mp4",
                actor_id="owner", idempotency_key="denied",
            )
    finally:
        os.chmod(source, 0o600)
    assert refused.value.as_dict()["code"] == "source-unreadable"
    _assert_untouched(service, "denied")


def test_identity_mismatch_is_source_changed(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    _install_clone(monkeypatch)
    project = _project(service)
    identity = _identity(generated_video)
    identity["mtime_ns"] += 1
    with pytest.raises(SourceChangedError) as refused:
        service.import_media_clone(
            project["id"], path=str(generated_video), identity=identity, media_type="video/mp4",
            actor_id="owner", idempotency_key="mismatch",
        )
    assert refused.value.as_dict()["code"] == "source-changed"
    _assert_untouched(service, "mismatch")


def test_path_swapped_after_open_is_source_changed(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    project = _project(service)
    source = generated_video.parent / "swap.mp4"
    shutil.copyfile(generated_video, source)
    identity = _identity(source)
    _install_clone(monkeypatch, swap=source)
    with pytest.raises(SourceChangedError) as refused:
        service.import_media_clone(
            project["id"], path=str(source), identity=identity, media_type="video/mp4",
            actor_id="owner", idempotency_key="swapped",
        )
    assert refused.value.as_dict()["code"] == "source-changed"
    _assert_untouched(service, "swapped")


def test_over_the_limit_is_too_large(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    _install_clone(monkeypatch)
    project = _project(service)
    monkeypatch.setattr(service, "max_object_bytes", 16)
    with pytest.raises(SourceTooLargeError) as refused:
        service.import_media_clone(
            project["id"], path=str(generated_video), identity=_identity(generated_video),
            media_type="video/mp4", actor_id="owner", idempotency_key="too-large",
        )
    assert refused.value.as_dict()["code"] == "too-large"
    assert refused.value.details["limit_bytes"] == 16
    _assert_untouched(service, "too-large")


@pytest.mark.parametrize("kind", ["symlink", "directory", "fifo"])
def test_non_regular_sources_are_source_unreadable(service: RuntimeService, generated_video: Path, monkeypatch, tmp_path: Path, kind: str) -> None:
    _install_clone(monkeypatch)
    project = _project(service)
    if kind == "symlink":
        target = tmp_path / "link.mp4"
        target.symlink_to(generated_video)
    elif kind == "directory":
        target = tmp_path / "folder.mp4"
        target.mkdir()
    else:
        target = tmp_path / "pipe.mp4"
        os.mkfifo(target)
    with pytest.raises(SourceUnreadableError) as refused:
        service.import_media_clone(
            project["id"], path=str(target), identity={"dev": 1, "ino": 1, "size": 1, "mtime_ns": 1},
            media_type="video/mp4", actor_id="owner", idempotency_key=f"nonregular-{kind}",
        )
    assert refused.value.as_dict()["code"] == "source-unreadable"
    _assert_untouched(service, f"nonregular-{kind}")


def test_relative_path_is_a_validation_error(service: RuntimeService, monkeypatch) -> None:
    _install_clone(monkeypatch)
    project = _project(service)
    with pytest.raises(ValidationError):
        service.import_media_clone(
            project["id"], path="clip.mp4", identity={"dev": 1, "ino": 1, "size": 1, "mtime_ns": 1},
            media_type="video/mp4", actor_id="owner", idempotency_key="relative",
        )
    _assert_untouched(service, "relative")


def test_wrong_expected_digest_is_refused_and_discards_the_clone(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    _install_clone(monkeypatch)
    project = _project(service)
    with pytest.raises(ConflictError, match="expected digest"):
        service.import_media_clone(
            project["id"], path=str(generated_video), identity=_identity(generated_video),
            media_type="video/mp4", actor_id="owner",
            expected_digest="sha256:" + "0" * 64, idempotency_key="digest",
        )
    _assert_untouched(service, "digest")


def test_non_string_expected_digest_is_a_validation_error(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    """RS1.2: a JSON body with a non-string expected_digest must refuse typed, before any read."""
    clone = _install_clone(monkeypatch)
    project = _project(service)
    with pytest.raises(ValidationError) as refused:
        service.import_media_clone(
            project["id"], path=str(generated_video), identity=_identity(generated_video),
            media_type="video/mp4", actor_id="owner", expected_digest=5, idempotency_key="digest-type",
        )
    assert refused.value.as_dict()["code"] == "validation_error"
    assert clone["calls"] == [], "the clone route opened and hashed the source before refusing"
    _assert_untouched(service, "digest-type")


@pytest.mark.parametrize("suffix", ["\x00", "\ud800"])
def test_an_unencodable_path_is_source_unreadable(service: RuntimeService, generated_video: Path, monkeypatch, suffix: str) -> None:
    """RS1.3: an embedded NUL or an unpaired surrogate is caller input, not a 500."""
    _install_clone(monkeypatch)
    project = _project(service)
    with pytest.raises(SourceUnreadableError) as refused:
        service.import_media_clone(
            project["id"], path=str(generated_video) + suffix, identity=_identity(generated_video),
            media_type="video/mp4", actor_id="owner", idempotency_key="bad-path",
        )
    assert refused.value.as_dict()["code"] == "source-unreadable"
    _assert_untouched(service, "bad-path")


def test_durable_record_carries_the_transfer_marker(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    """RS1.4: the recovery read for a lost acknowledgement agrees with the POST."""
    _install_clone(monkeypatch)
    project = _project(service)
    result = service.import_media_clone(
        project["id"], path=str(generated_video), identity=_identity(generated_video),
        media_type="video/mp4", original_name="clip.mp4", actor_id="owner",
        width=64, height=48, duration_seconds=1.0, idempotency_key="durable-transfer",
    )
    assert result["data"]["transfer"] == "cloned"
    recovered = service.get_media_import(project["id"], "durable-transfer")
    assert recovered["transfer"] == "cloned"
    assert recovered == result["data"]


def _transport(service: RuntimeService):
    identities = {
        "owner-token": {"actor": "owner", "scopes": ["projects:read", "projects:write"]},
        "reader-token": {"actor": "reader", "scopes": ["projects:read"]},
    }

    class Credentials:
        @staticmethod
        def require(token, scope):
            identity = identities.get(token)
            if identity is None:
                raise AuthorizationError("bearer credential required")
            if scope not in identity["scopes"]:
                raise AuthorizationError("credential lacks required scope", details={"scope": scope})
            return identity

    def send(method: str, path: str, headers: dict, body: bytes | None = None):
        handler = object.__new__(RuntimeHandler)
        handler.server = SimpleNamespace(runtime=service, credentials=Credentials())
        handler.path = path
        handler.command = method
        handler.headers = dict(headers)
        payload = bytes(body or b"")
        handler.headers.setdefault("Content-Length", str(len(payload)))
        handler.rfile = io.BytesIO(payload)
        response: dict = {}

        def record(status, value=None, **kwargs):
            response["status"] = status
            response["payload"] = kwargs.get("error", value)

        handler._send = record
        try:
            handler._route()
        except RuntimeErrorBase as exc:
            response["status"] = exc.status
            response["payload"] = exc.as_dict()
        return response["status"], dict(response["payload"])

    return send


def test_clone_route_over_http_imports_and_marks_the_result(service: RuntimeService, generated_video: Path, monkeypatch) -> None:
    _install_clone(monkeypatch)
    transport = _transport(service)
    project = _project(service, "http-clones")
    status, payload = transport(
        "POST",
        f"/v1/projects/{project['id']}/media-imports/clones",
        {"Authorization": "Bearer owner-token", "Idempotency-Key": "http-clone", "Content-Type": "application/json"},
        json.dumps({
            "path": str(generated_video),
            "identity": _identity(generated_video),
            "media_type": "video/mp4",
            "original_name": "clip.mp4",
            "width": 64,
            "height": 48,
            "duration_seconds": 1.0,
        }).encode(),
    )
    assert status == 201
    assert payload["data"]["transfer"] == "cloned"
    assert payload["data"]["status"] == "completed"


def test_clone_route_refuses_without_a_clone_call_over_http(service: RuntimeService, monkeypatch) -> None:
    monkeypatch.setattr(fsclone, "descriptor_clone_supported", lambda: False)
    monkeypatch.setattr("runtime_protocol.service.descriptor_clone_supported", lambda: False)
    transport = _transport(service)
    project = _project(service, "http-no-clone")
    status, payload = transport(
        "POST",
        f"/v1/projects/{project['id']}/media-imports/clones",
        {"Authorization": "Bearer owner-token", "Idempotency-Key": "http-no-clone"},
        json.dumps({"path": "/tmp/anything.mp4", "identity": {"dev": 1, "ino": 1, "size": 1, "mtime_ns": 1},
                    "media_type": "video/mp4"}).encode(),
    )
    assert status == 409
    assert payload["code"] == "clone-unsupported"


def test_clone_route_requires_write_scope(service: RuntimeService, monkeypatch) -> None:
    _install_clone(monkeypatch)
    transport = _transport(service)
    project = _project(service, "http-scope")
    status, payload = transport(
        "POST",
        f"/v1/projects/{project['id']}/media-imports/clones",
        {"Authorization": "Bearer reader-token", "Idempotency-Key": "http-scope"},
        json.dumps({"path": "/tmp/x.mp4", "identity": {"dev": 1, "ino": 1, "size": 1, "mtime_ns": 1},
                    "media_type": "video/mp4"}).encode(),
    )
    assert status == 401
    assert payload["code"] == "unauthorized"
