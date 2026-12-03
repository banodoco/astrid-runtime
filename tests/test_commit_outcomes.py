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
        (ValidationError("invalid"), "refused", 422),
        (HeadBusyError("busy"), "unavailable", 409),
        (TimelineCommitUnavailable(), "unavailable", 503),
        (AuthorizationError("no auth"), "unavailable", 401),
        (ConflictError("unknown"), "unavailable", 409),
        (ConflictError("same", details={**details, "current": base}), "unavailable", 409),
        (ConflictError("contradictory", details={**details, "outcome": "refused"}), "unavailable", 409),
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


def test_non_mapping_details_are_preserved_with_an_explicit_envelope_outcome():
    status, payload = error_reply(ConflictError("odd detail", details=["legacy"]))
    assert status == 409
    assert payload["details"] == ["legacy"]
    assert payload["outcome"] == "unavailable"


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
