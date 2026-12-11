"""Wire-level error outcomes preserve the original error and retry custody."""
from types import SimpleNamespace

import pytest

from runtime_protocol.errors import (
    AuthorizationError, ConflictError, HeadBusyError, ProtocolError, ValidationError,
)
from runtime_protocol.server import RuntimeHandler
from runtime_protocol.timeline_commit_provider import TimelineCommitUnavailable
from test_timeline_commit_acceptance import realm  # noqa: F401 (fixture)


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
    # Only the service marks a conflict as verified movement, after matching it
    # to the request base and the authoritative head (proved end to end by
    # test_second_writer_on_a_moved_head_is_moved_and_retry_is_not_refused).
    verified = ConflictError("moved", details=details)
    verified.verified_move = True
    cases = [
        (verified, "moved", 409),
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
    # The same head pair without service verification keeps its legacy shape.
    unverified = ConflictError("moved", details=details)
    assert error_reply(unverified) == (409, {**unverified.as_dict(), "request_id": "request-1"})
    assert "outcome" not in error_reply(unverified)[1]["details"]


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


_DOOR_OUTCOME_PATHS = (
    "/api/runtime/v1/projects/p/timelines/t/commit",
    "/api/runtime/v1/projects/p/media-imports",
    "/api/runtime/v1/projects/p/timelines/t/composition-revisions/r/restore",
)


def test_door_privacy_and_options_keep_exact_route_independent_payloads(tmp_path):
    from tests.door_helpers import HOSTED, start_door_world

    world = start_door_world(tmp_path)
    try:
        for path in (*_DOOR_OUTCOME_PATHS, "/api/runtime/v1/projects", "/not-a-route"):
            for kwargs, code in (
                ({"host": "evil.test"}, "invalid_host"),
                ({"origin": "https://evil.test"}, "hosted_origin_required"),
                ({"origin": None}, "hosted_origin_required"),
            ):
                for method in ("POST", "OPTIONS"):
                    reply = world.call(path, method, body=b"{}", **kwargs)
                    assert reply.status == 403
                    assert reply.body == ('{"error": "' + code + '"}').encode()
                    assert "access-control-allow-origin" not in reply.headers
        for path in _DOOR_OUTCOME_PATHS:
            reply = world.call(path, "OPTIONS", headers={"Access-Control-Request-Method": "POST"})
            assert reply.status == 204 and reply.body == b""
            assert reply.headers["access-control-allow-origin"] == HOSTED
            reply = world.call(path, "OPTIONS", headers={
                "Access-Control-Request-Method": "POST", "Authorization": "Bearer ignored",
            })
            assert reply.status == 403
            assert reply.json() == {"error": "browser_credentials_forbidden"}
            reply = world.call(path, "OPTIONS", headers={
                "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "cookie",
            })
            assert reply.status == 403
            assert reply.json() == {"error": "header_not_allowed"}
    finally:
        world.stop()


def test_admitted_door_errors_have_outcomes_only_for_matched_operations(tmp_path, monkeypatch):
    from tests.door_helpers import HOSTED, start_door_world

    monkeypatch.setenv("RUNTIME_MAX_OBJECT_BYTES", "4096")
    world = start_door_world(tmp_path)
    try:
        for path in _DOOR_OUTCOME_PATHS:
            for kwargs, status, code in (
                ({"headers": {"Authorization": "Bearer ignored"}, "body": b"{}"}, 403, "browser_credentials_forbidden"),
                ({"headers": {"Cookie": "ignored=true"}, "body": b"{}"}, 403, "browser_credentials_forbidden"),
                ({"headers": {"Content-Length": "invalid"}}, 400, "invalid_request"),
                ({"body": b"x" * (4097 if path.endswith("media-imports") else 1048577)}, 413, "payload_too_large"),
            ):
                reply = world.call(path, "POST", **kwargs)
                assert reply.status == status
                assert reply.json() == {"error": code, "details": {"outcome": "refused"}}
                assert reply.headers["access-control-allow-origin"] == HOSTED
                assert reply.headers["cache-control"] == "no-store"
        # Matching a path suffix is insufficient; the admitted route and method
        # must identify the operation before any outcome is exposed.
        for path, method, status, code in (
            ("/api/runtime/v1/projects", "POST", 403, "browser_credentials_forbidden"),
            ("/api/runtime/v1/projects/p/media-imports/operation", "GET", 403, "browser_credentials_forbidden"),
            (_DOOR_OUTCOME_PATHS[0], "GET", 404, "route_not_allowed"),
            (_DOOR_OUTCOME_PATHS[1] + "/extra", "POST", 404, "route_not_allowed"),
        ):
            reply = world.call(path, method, body=b"{}", headers={"Authorization": "Bearer ignored"})
            assert reply.status == status and reply.json() == {"error": code}
    finally:
        world.stop()


def test_admitted_chunked_import_limit_is_refused_without_import(tmp_path, monkeypatch):
    from tests.door_helpers import HOSTED, start_door_world

    monkeypatch.setenv("RUNTIME_MAX_OBJECT_BYTES", "4096")
    world = start_door_world(tmp_path)
    calls = []
    monkeypatch.setattr(world.daemon.service, "import_media", lambda *a, **k: calls.append((a, k)))
    try:
        chunked = b"1001\r\n" + b"x" * 4097 + b"\r\n0\r\n\r\n"
        reply = world.call(_DOOR_OUTCOME_PATHS[1], "POST", body=chunked, headers={
            "Transfer-Encoding": "chunked", "Content-Type": "application/octet-stream",
            "Idempotency-Key": "chunked-outcome",
        })
        assert reply.status == 413
        assert reply.json() == {"error": "payload_too_large", "details": {"outcome": "refused"}}
        assert reply.headers["access-control-allow-origin"] == HOSTED
        assert calls == []
    finally:
        world.stop()


def test_admitted_door_readiness_is_unavailable_without_changing_other_routes(tmp_path, monkeypatch):
    from tests.door_helpers import start_door_world

    world = start_door_world(tmp_path, provision=False)
    try:
        for path in _DOOR_OUTCOME_PATHS:
            reply = world.call(path, "POST", body=b"{}")
            assert reply.status == 503
            assert reply.json() == {"error": "runtime_unavailable", "details": {"outcome": "unavailable"}}
        reply = world.call("/api/runtime/v1/projects", "POST", body=b"{}")
        assert reply.status == 503 and reply.json() == {"error": "runtime_unavailable"}

        token = world.provision()
        monkeypatch.setattr("runtime_protocol.door._owner_only_json", lambda _: {
            "token": token, "actor_id": "different-product-actor",
        })
        for path in _DOOR_OUTCOME_PATHS:
            reply = world.call(path, "POST", body=b"{}")
            assert reply.status == 503
            assert reply.json() == {"error": "runtime_identity_mismatch", "details": {"outcome": "unavailable"}}
        reply = world.call("/api/runtime/v1/projects", "POST", body=b"{}")
        assert reply.status == 503 and reply.json() == {"error": "runtime_identity_mismatch"}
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


@pytest.mark.parametrize("completion", ["returned", "raised", "forged_marker"])
@pytest.mark.parametrize("semantic_status", ["conflict", "refused", "invalid"])
def test_same_head_dependency_changed_is_unattributed_for_registered_provider(realm, completion, semantic_status):
    import copy

    from runtime_protocol.contract_metadata import SCHEMA_DIGEST
    from runtime_protocol.errors import RuntimeErrorBase
    from runtime_protocol.timeline_commit import CommitRejected
    from runtime_protocol.timeline_commit_port import route_path
    from test_timeline_commit_acceptance import context, counts

    service, commits, project, head, _ = realm
    details = {"status": semantic_status, "reason": "dependency_changed",
               "base": head, "current": head, "conflicts": []}
    failure = {"http_status": 409, "code": "conflict", "message": "same-head guard",
               "details": details}
    seen = []

    class Substitute:
        provider_id = "astrid-v1"
        interface_version = 1
        contract_digest = SCHEMA_DIGEST

        def commit(self, request_context, port):
            seen.append(copy.deepcopy(request_context))
            assert port.head() == head
            if completion == "returned":
                return copy.deepcopy(failure)
            if completion == "forged_marker":
                cause = RuntimeError("not an authenticated authored guard")
                cause.kind = "dependency_changed"
                cause._original_authored_guard = True
                raise CommitRejected(failure) from cause
            raise CommitRejected(failure)

    service.register_timeline_commit_provider(Substitute())
    body = context(service, project, head, "same-head-unknown")["request"]
    before = counts(service)
    for _ in range(2):
        with pytest.raises(RuntimeErrorBase) as caught:
            service.commit_timeline(project, "main", body, idempotency_key="same-head-unknown",
                                    publisher="author", invocation_path=route_path(project, "main"),
                                    authorize=lambda: None)
        assert caught.value.status == 409 and caught.value.code == "conflict"
        assert caught.value.details == details
        status, wire = error_reply(caught.value)
        assert status == 409 and wire["details"] == details
        assert "outcome" not in wire["details"]
        assert commits.head(project, "main") == head
        assert counts(service) == before
    assert len(seen) == 2
    assert all(value["request"] == body and value["idempotency_key"] == "same-head-unknown"
               for value in seen)


@pytest.mark.parametrize("completion", ["returned", "raised"])
@pytest.mark.parametrize("unverified", ["current", "base"])
def test_matched_http_does_not_infer_movement_from_unverified_provider_heads(tmp_path, completion, unverified):
    import copy
    import json

    from runtime_protocol.contract_metadata import SCHEMA_DIGEST
    from runtime_protocol.timeline_commit import CommitRejected
    from test_timeline_commit_acceptance import context, counts
    from tests.door_helpers import start_door_world

    world = start_door_world(tmp_path)
    try:
        service = world.daemon.service
        project = service.create_project({"slug": "unverified", "name": "Unverified"},
                                         idempotency_key="unverified-project")["id"]
        service.create_timeline(project, "main", name="Main", idempotency_key="unverified-timeline")
        seen = []

        class Substitute:
            provider_id = "astrid-v1"
            interface_version = 1
            contract_digest = SCHEMA_DIGEST

            def commit(self, request_context, port):
                seen.append(copy.deepcopy(request_context))
                assert port.head() == head
                if completion == "returned":
                    return copy.deepcopy(failure)
                raise CommitRejected(failure)

        service.register_timeline_commit_provider(Substitute())
        commits = service._timeline_commits()[0]
        head = commits.bootstrap(project, "main", authorize=lambda: None)
        details = {"status": "conflict", "reason": "dependency_changed",
                   "base": dict(head), "current": dict(head), "conflicts": []}
        details[unverified] = {"revision_id": "unverified-revision", "publication_id": "unverified-publication"}
        failure = {"http_status": 409, "code": "conflict", "message": "unverified provider heads",
                   "details": details}
        body = context(service, project, head, "unverified-heads")["request"]
        before = counts(service)
        status, raw = world.owner("POST", f"/v1/projects/{project}/timelines/main/commit", body,
                                  headers={"Idempotency-Key": "unverified-heads"})
        wire = json.loads(raw)
        assert status == 409 and wire["code"] == "conflict"
        assert wire["message"] == failure["message"]
        assert isinstance(wire["request_id"], str) and wire["request_id"]
        assert len(seen) == 1 and seen[0]["request"] == body
        assert seen[0]["idempotency_key"] == "unverified-heads"
        assert counts(service) == before
        assert commits.head(project, "main") == head
        assert wire["details"] == details
        assert "outcome" not in wire["details"]
    finally:
        world.stop()


class _TwoWriterProvider:
    """Accepts on the request's base; answers an honest conflict otherwise."""
    provider_id = "astrid-v1"
    interface_version = 1

    def __init__(self, gate=None):
        from runtime_protocol.contract_metadata import SCHEMA_DIGEST

        self.contract_digest = SCHEMA_DIGEST
        self.calls = []
        self.gate = gate

    def commit(self, context, port):
        from runtime_protocol.timeline_commit_store import digest

        request = context["request"]
        self.calls.append(context["idempotency_key"])
        if self.gate is not None:
            self.gate()
        head = port.head()
        base = {"revision_id": request["base_revision_id"],
                "publication_id": request["base_publication_id"]}
        if head != base:
            return {"http_status": 409, "code": "conflict", "message": "head moved",
                    "details": {"status": "conflict", "reason": "value_conflict",
                                "base": base, "current": head, "conflicts": []}}
        candidate = port.revision_closure(head["revision_id"])
        candidate["parent_revision"]["revision_id"] = "writer-" + context["idempotency_key"]
        record = {"ordinal": 0, "command": request["commands"][0], "writes": [], "reads": [],
                  "selections": [], "bindings": [], "created": [], "derived_writes": [],
                  "dependencies": []}
        return port.accept({
            "expected_head": head, "canonical_document": candidate, "document_digest": digest(candidate),
            "records": {"schema_version": 1, "commands": [record], "undo_of": [], "restored_from": None},
            "id_map": {}, "semantic_events": [], "provider_version": "two-writer",
            "compiler_version": "two-writer",
        })


def _commit(service, project, body, key):
    from runtime_protocol.timeline_commit_port import route_path

    return service.commit_timeline(project, "main", body, idempotency_key=key, publisher="author",
                                   invocation_path=route_path(project, "main"), authorize=lambda: None)


def test_two_writers_with_the_same_key_give_one_effect(realm):
    import threading

    from test_timeline_commit_acceptance import context, counts

    service, commits, project, head, _ = realm
    barrier = threading.Barrier(2)
    entered = []

    def gate():
        # Only one same-key writer may ever reach the provider.
        entered.append(threading.get_ident())

    provider = _TwoWriterProvider(gate)
    service.register_timeline_commit_provider(provider)
    body = context(service, project, head, "shared-key")["request"]
    before = counts(service)
    results, errors = [], []

    def writer():
        barrier.wait()
        try:
            results.append(_commit(service, project, body, "shared-key"))
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=writer) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert errors == [] and len(results) == 2
    assert provider.calls == ["shared-key"] and len(entered) == 1
    assert results[0]["receipt"] == results[1]["receipt"] and results[0]["receipt"] is not None
    moved = commits.head(project, "main")
    assert moved != head
    after = counts(service)
    assert after["timeline_commit_history"] == before["timeline_commit_history"] + 1
    # A third identical retry is a replay with no further effect.
    assert _commit(service, project, body, "shared-key")["receipt"] == results[0]["receipt"]
    assert provider.calls == ["shared-key"]
    assert counts(service) == after
    assert commits.head(project, "main") == moved


def test_second_writer_on_a_moved_head_is_moved_and_retry_is_not_refused(realm):
    from runtime_protocol.errors import RuntimeErrorBase
    from test_timeline_commit_acceptance import context, counts

    service, commits, project, head, _ = realm
    provider = _TwoWriterProvider()
    service.register_timeline_commit_provider(provider)
    first = _commit(service, project, context(service, project, head, "writer-a")["request"], "writer-a")
    moved = commits.head(project, "main")
    assert first["receipt"] is not None and moved != head
    stale = context(service, project, head, "writer-b")["request"]
    before = counts(service)
    with pytest.raises(RuntimeErrorBase) as caught:
        _commit(service, project, stale, "writer-b")
    assert caught.value.status == 409 and caught.value.code == "conflict"
    status, wire = error_reply(caught.value)
    assert status == 409
    assert wire["details"]["outcome"] == "moved"
    assert wire["details"]["base"] == {"revision_id": head["revision_id"],
                                       "publication_id": head["publication_id"]}
    assert wire["details"]["current"] == moved
    assert counts(service) == before and commits.head(project, "main") == moved
    # The movement is genuine, so a rebased request with a fresh key is accepted.
    rebased = context(service, project, moved, "writer-b-rebased")["request"]
    assert _commit(service, project, rebased, "writer-b-rebased")["receipt"] is not None
    assert provider.calls == ["writer-a", "writer-b", "writer-b-rebased"]


def test_conflict_naming_a_stale_current_head_is_not_moved(realm):
    """A conflict whose current is not the authoritative head stays unresolved."""
    from runtime_protocol.errors import RuntimeErrorBase
    from test_timeline_commit_acceptance import context

    service, commits, project, head, _ = realm
    provider = _TwoWriterProvider()
    service.register_timeline_commit_provider(provider)
    _commit(service, project, context(service, project, head, "writer-a")["request"], "writer-a")
    between = commits.head(project, "main")
    _commit(service, project, context(service, project, between, "writer-c")["request"], "writer-c")
    stale = context(service, project, head, "writer-b")["request"]

    original = provider.commit

    def report_intermediate_head(context, port):
        reply = original(context, port)
        reply["details"]["current"] = between
        return reply

    provider.commit = report_intermediate_head
    with pytest.raises(RuntimeErrorBase) as caught:
        _commit(service, project, stale, "writer-b")
    status, wire = error_reply(caught.value)
    assert status == 409 and wire["details"]["current"] == between
    assert "outcome" not in wire["details"]


@pytest.mark.parametrize("completion", ["returned", "raised"])
@pytest.mark.parametrize("claim", ["valid", "fabricated_current", "foreign_base",
                                   "missing_base", "same_head", "lookup_failed"])
def test_pretyped_provider_movement_requires_verified_heads(realm, monkeypatch, completion, claim):
    import copy

    from runtime_protocol.errors import RuntimeErrorBase
    from runtime_protocol.timeline_commit import CommitRejected
    from test_timeline_commit_acceptance import context, counts

    service, commits, project, head, _ = realm
    provider = _TwoWriterProvider()
    service.register_timeline_commit_provider(provider)
    accepted = _commit(service, project, context(service, project, head, "typed-a")["request"], "typed-a")
    assert accepted["receipt"] is not None
    moved = commits.head(project, "main")
    assert moved != head
    stale = context(service, project, head, "typed-b")["request"]
    before = counts(service)
    original = provider.commit
    raw, reads = [], []

    def fail_lookup(*args, **kwargs):
        reads.append((args, kwargs))
        raise OSError("authoritative head lookup failed")

    with monkeypatch.context() as patch:
        def pretyped(request_context, port):
            result = original(request_context, port)
            details = result["details"]
            details["outcome"] = "moved"
            if claim == "fabricated_current":
                details["current"] = {"revision_id": "forged-r", "publication_id": "forged-p"}
            elif claim == "foreign_base":
                details["base"] = {"revision_id": "foreign-r", "publication_id": "foreign-p"}
            elif claim == "missing_base":
                details.pop("base")
            elif claim == "same_head":
                details["current"] = copy.deepcopy(details["base"])
            elif claim == "lookup_failed":
                # realm's inspection store is separate from the service's
                # actual verifier/coordinator store. Inject after port.head().
                patch.setattr(service._timeline_commits()[0], "head", fail_lookup)
            raw.append(copy.deepcopy(details))
            if completion == "raised":
                raise CommitRejected(result)
            return result

        patch.setattr(provider, "commit", pretyped)
        with pytest.raises(RuntimeErrorBase) as caught:
            _commit(service, project, stale, "typed-b")
        assert caught.value.status == 409
        status, wire = error_reply(caught.value)
        assert status == 409 and wire["code"] == "conflict"
        assert set(wire) == {"code", "message", "details", "request_id"}
        assert len(raw) == 1
        if claim == "lookup_failed":
            assert reads, "authoritative lookup fault was not invoked"
        if claim == "valid":
            assert wire["details"] == raw[0]
            assert wire["details"]["outcome"] == "moved"
        else:
            assert "outcome" not in wire["details"]
            assert wire["details"]["provider_details"] == raw[0]

    assert commits.head(project, "main") == moved
    assert counts(service) == before
    assert provider.calls == ["typed-a", "typed-b"]
    # Reconciliation of the previously accepted winner is still authoritative.
    assert _commit(service, project, context(service, project, head, "typed-a")["request"], "typed-a")["receipt"] == accepted["receipt"]
    assert provider.calls == ["typed-a", "typed-b"]


@pytest.mark.parametrize("outcome", ["moved", "refused"])
def test_transport_failure_cannot_claim_terminal_outcome(outcome):
    from runtime_protocol.errors import RuntimeErrorBase

    base = {"revision_id": "r0", "publication_id": "p0"}
    current = {"revision_id": "r1", "publication_id": "p1"}
    details = {"outcome": outcome, "status": "conflict" if outcome == "moved" else "refused",
               "base": base, "current": current}
    error = RuntimeErrorBase("contradictory transport failure", details=details)
    error.status, error.code = 503, "internal_error"
    # Even a verified head cannot turn a transport failure into movement.
    error.verified_move = True
    status, wire = error_reply(error)
    assert status == 503
    assert set(wire) == {"code", "message", "details", "request_id"}
    assert "outcome" not in wire["details"]
    assert wire["details"]["provider_details"] == details
    assert error.details == details


@pytest.mark.parametrize("claim", ["valid", "fabricated_current", "missing_base"])
def test_pretyped_provider_movement_http_reaches_agent_classifier(tmp_path, claim):
    """Real registered provider, authenticated HTTP, generated client, Agent classifier.

    This selector requires the exact paired Agent candidate, not the stock
    Runtime test pin (which predates the Agent outcome classifier).
    """
    import copy

    from astrid.sdk.timeline.sync import _uncertain_wire_failure
    from astrid_runtime_client import ApiError, WorkspaceClient
    from test_timeline_commit_acceptance import context, counts
    from tests.door_helpers import start_door_world

    world = start_door_world(tmp_path)
    try:
        service = world.daemon.service
        project = service.create_project({"slug": "typed-boundary", "name": "Typed boundary"},
                                         idempotency_key="typed-project")["id"]
        service.create_timeline(project, "main", name="Main", idempotency_key="typed-timeline")
        provider = _TwoWriterProvider()
        service.register_timeline_commit_provider(provider)
        commits = service._timeline_commits()[0]
        base = commits.bootstrap(project, "main", authorize=lambda: None)
        first = _commit(service, project, context(service, project, base, "peer")["request"], "peer")
        assert first["receipt"] is not None
        current = commits.head(project, "main")
        assert current != base
        body = context(service, project, base, "boundary")["request"]
        before = counts(service)
        original = provider.commit
        observed = []

        def pretyped(request_context, port):
            result = original(request_context, port)
            details = result["details"]
            details["outcome"] = "moved"
            if claim == "fabricated_current":
                details["current"] = {"revision_id": "forged", "publication_id": "pub-forged"}
            elif claim == "missing_base":
                details.pop("base")
            observed.append(copy.deepcopy(details))
            return result

        provider.commit = pretyped
        client = WorkspaceClient(world.daemon.endpoint, token=world.daemon.token)
        for _ in range(2):
            with pytest.raises(ApiError) as caught:
                client.commit_timeline(project, "main", body, idempotency_key="boundary")
            error = caught.value
            assert error.status == 409 and error.code == "conflict" and error.request_id
            if claim == "valid":
                assert error.details == observed[-1]
                assert _uncertain_wire_failure(error, body) is None
            else:
                assert "outcome" not in error.details
                assert error.details["provider_details"] == observed[-1]
                assert _uncertain_wire_failure(error, body) == "unknown"
            assert counts(service) == before and commits.head(project, "main") == current
        assert provider.calls == ["peer", "boundary", "boundary"]
    finally:
        world.stop()
