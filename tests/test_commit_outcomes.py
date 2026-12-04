"""Wire-level error outcomes preserve the original error and retry custody."""
from types import SimpleNamespace

import pytest

from runtime_protocol.errors import (
    AuthorizationError, ConflictError, HeadBusyError, ProtocolError, ValidationError,
)
from runtime_protocol.server import RuntimeHandler
from runtime_protocol.timeline_commit_provider import TimelineCommitUnavailable


class CapturingHandler(RuntimeHandler):
    def _send(self, status, payload=None, **kwargs):
        self.reply = status, kwargs.get("error")

    def _request_id(self):
        return "request-1"


def error_reply(exc, path="/v1/projects/p/timelines/t/commit"):
    handler = object.__new__(CapturingHandler)
    handler.server = SimpleNamespace(runtime=SimpleNamespace())
    handler.command, handler.path = "POST", path
    handler._error(exc)
    return handler.reply


def test_error_outcomes_keep_legacy_details_and_security_codes():
    base = {"revision_id": "r0", "publication_id": "p0"}
    current = {"revision_id": "r1", "publication_id": "p1"}
    details = {"status": "conflict", "reason": "value_conflict", "base": base,
               "current": current, "conflicts": []}
    cases = [
        (ConflictError("moved", details=details), "moved", 409),
        (ConflictError("refused", details={"status": "refused", "reason": "idempotency_mismatch"}), "refused", 409),
        (ConflictError("metadata", details={"status": "refused", "reason": "media_metadata_mismatch"}), "refused", 409),
        (ValidationError("invalid"), "refused", 422),
        (HeadBusyError("busy"), "unavailable", 409),
        (TimelineCommitUnavailable(), "unavailable", 503),
        (AuthorizationError("no auth"), "unavailable", 401),
        (RuntimeError("hidden"), "unavailable", 500),
    ]
    for exc, outcome, status in cases:
        got_status, payload = error_reply(exc)
        assert got_status == status
        assert payload["details"]["outcome"] == outcome
        assert payload["request_id"] == "request-1"
        if isinstance(exc, ConflictError) and exc.details:
            for key, value in exc.details.items():
                if key != "outcome":
                    assert payload["details"][key] == value
        if not isinstance(exc, RuntimeError) or hasattr(exc, "code"):
            assert payload["code"] == exc.code


def test_media_import_errors_are_typed_without_affecting_other_routes():
    status, payload = error_reply(ValidationError("bad media"), "/v1/projects/p/media-imports")
    assert status == 422 and payload["details"]["outcome"] == "refused"
    status, payload = error_reply(ProtocolError("bad"), "/v1/projects/p/objects")
    assert status == 400 and "details" not in payload


def test_commit_route_propagates_head_busy_without_changing_request():
    import io
    import json

    body = {"project_id": "p", "timeline_id": "t", "commands": []}
    raw = json.dumps(body).encode()
    seen = []

    def commit(*args, **kwargs):
        seen.append((args, kwargs["idempotency_key"]))
        raise HeadBusyError("head changed during verification")

    handler = object.__new__(CapturingHandler)
    handler.server = SimpleNamespace(runtime=SimpleNamespace(commit_timeline=commit))
    handler.command, handler.path = "POST", "/v1/projects/p/timelines/t/commit"
    handler.headers = {"Content-Length": str(len(raw)), "Idempotency-Key": "same-key"}
    handler.rfile = io.BytesIO(raw)
    handler._identity = lambda scope: {"actor": "writer", "scopes": [scope]}
    with pytest.raises(HeadBusyError) as caught:
        handler._route()
    handler._error(caught.value)
    assert seen[0][0][:3] == ("p", "t", body)
    assert seen[0][1] == "same-key"
    assert handler.reply[0] == 409
    assert handler.reply[1]["details"]["reason"] == "head_busy"
    assert handler.reply[1]["details"]["outcome"] == "unavailable"


def test_import_auth_failure_is_unavailable_without_calling_import():
    handler = object.__new__(CapturingHandler)
    handler.server = SimpleNamespace(runtime=SimpleNamespace())
    handler.command, handler.path = "POST", "/v1/projects/p/media-imports"
    handler._identity = lambda scope: (_ for _ in ()).throw(AuthorizationError("no auth"))
    with pytest.raises(AuthorizationError) as caught:
        handler._route()
    handler._error(caught.value)
    assert handler.reply[0] == 401
    assert handler.reply[1]["details"]["outcome"] == "unavailable"


def test_ambiguous_responses_keep_pre_change_wire_payload():
    from runtime_protocol.errors import RuntimeErrorBase

    base = {"revision_id": "r0", "publication_id": "p0"}
    current = {"revision_id": "r1", "publication_id": "p1"}
    cases = [
        ConflictError("untyped"),
        ConflictError("unchanged", details={"status": "conflict", "base": base, "current": base}),
        ConflictError("contradictory", details={"status": "conflict", "base": base,
                                                "current": current, "outcome": "refused"}),
        ConflictError("odd detail", details=["legacy"]),
    ]
    for status in (403, 408, 429):
        error = RuntimeErrorBase("legacy status")
        error.status = status
        cases.append(error)
    for error in cases:
        previous_payload = {**error.as_dict(), "request_id": "request-1"}
        status, payload = error_reply(error)
        assert status == error.status
        assert payload == previous_payload


def test_admitted_door_errors_have_outcomes_only_for_target_routes(tmp_path, monkeypatch):
    from tests.door_helpers import HOSTED, start_door_world

    monkeypatch.setenv("RUNTIME_MAX_OBJECT_BYTES", "4096")
    world = start_door_world(tmp_path / "ready")
    paths = ("/api/runtime/v1/projects/p/timelines/t/commit",
             "/api/runtime/v1/projects/p/media-imports")
    try:
        for path in paths:
            # Admission privacy remains route-independent, including for targets.
            for kwargs, error in (({"host": "evil.test"}, "invalid_host"),
                                  ({"origin": "https://evil.test"}, "hosted_origin_required")):
                reply = world.call(path, "POST", body=b"{}", **kwargs)
                assert reply.status == 403 and reply.json() == {"error": error}
                assert "access-control-allow-origin" not in reply.headers
            for kwargs, status, code in (
                ({"headers": {"Authorization": "Bearer ignored"}, "body": b"{}"}, 403, "browser_credentials_forbidden"),
                ({"headers": {"Content-Length": "invalid"}}, 400, "invalid_request"),
                ({"body": b"x" * (4097 if path.endswith("media-imports") else 1048577)}, 413, "payload_too_large"),
            ):
                reply = world.call(path, "POST", **kwargs)
                assert reply.status == status
                assert reply.json() == {"error": code, "details": {"outcome": "refused"}}
                assert reply.headers.get("access-control-allow-origin") == HOSTED
        chunked = b"1001\r\n" + b"x" * 4097 + b"\r\n0\r\n\r\n"
        reply = world.call(paths[1], "POST", body=chunked, headers={
            "Transfer-Encoding": "chunked", "Content-Type": "application/octet-stream",
            "Idempotency-Key": "chunked-outcome"})
        assert reply.status == 413
        assert reply.json() == {"error": "payload_too_large", "details": {"outcome": "refused"}}
        control = world.call("/api/runtime/v1/projects", "POST", body=b"{}",
                             headers={"Authorization": "Bearer ignored"})
        assert control.status == 403 and control.json() == {"error": "browser_credentials_forbidden"}
    finally:
        world.stop()
    world = start_door_world(tmp_path / "unready", provision=False)
    try:
        for path in paths:
            reply = world.call(path, "POST", body=b"{}")
            assert reply.status == 503
            assert reply.json() == {"error": "runtime_unavailable", "details": {"outcome": "unavailable"}}
        reply = world.call("/api/runtime/v1/projects", "POST", body=b"{}")
        assert reply.status == 503 and reply.json() == {"error": "runtime_unavailable"}
    finally:
        world.stop()


def test_commit_route_identity_mismatch_refuses_before_service(tmp_path, monkeypatch):
    import json
    from tests.door_helpers import start_door_world

    world = start_door_world(tmp_path)
    calls = []
    monkeypatch.setattr(world.daemon.service, "commit_timeline", lambda *a, **k: calls.append((a, k)))
    try:
        status, body = world.owner("POST", "/v1/projects/p/timelines/t/commit",
                                   {"project_id": "other", "timeline_id": "t"},
                                   headers={"Idempotency-Key": "identity-mismatch"})
        reply = json.loads(body)
        assert status == 409 and reply["code"] == "conflict"
        assert reply["message"] == "commit project/timeline identity does not match the route"
        assert reply["details"] == {"outcome": "refused"}
        assert calls == []
    finally:
        world.stop()
