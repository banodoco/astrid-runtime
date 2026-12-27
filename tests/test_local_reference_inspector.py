"""Local-only inspector admission on a real neutral daemon, without Agent or a browser."""
import json
from http.client import HTTPConnection

import pytest

from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.door import PRODUCT_SCOPES, classify
from runtime_protocol.local_reference_inspector import LocalReferenceBinding
from runtime_protocol.store import RealmStore

ORIGIN = "http://127.0.0.1:51390"
TARGET = {"shot_occurrence": "occ", "input_id": "still", "component": "image", "expected_revision": "r1"}
RESET = {**TARGET, "reset": True, "request_id": "gesture-1"}


class RefusingPort:
    """An inert scoped service. No worker, acceptance, identity substitute or store access."""

    def __init__(self, daemon, project):
        self.project_id = project
        self.timeline_id = "t"
        self.endpoint = daemon.endpoint
        self.realm_id = daemon.service.realm["id"]
        self.calls = []
        self.after = lambda: None

    def matches_session(self, *, endpoint, actor, realm_id):
        return endpoint == self.endpoint and actor == "editor" and realm_id == self.realm_id

    def _refuse(self, method, body):
        self.calls.append((method, body))
        self.after()
        return {"ok": False, "data": None, "receipt": None, "idempotency_key": None,
                "error": {"code": "unavailable", "message": "Test service declined the gesture"}}

    def preview(self, body):
        return self._refuse("preview", body)

    def edit(self, body):
        return self._refuse("edit", body)


@pytest.fixture
def local(tmp_path):
    root = tmp_path / "realm"
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / "support") as daemon:
        project = daemon.service.create_project({"slug": "one", "name": "First"}, idempotency_key="project")["id"]
        daemon.service.create_timeline(project, "t", idempotency_key="timeline")
        path = f"/v1/projects/{project}/timelines/t/reference-edits"
        port = RefusingPort(daemon, project)
        actors = {name: daemon.credentials.provision(name, scopes)[0] for name, scopes in (
            ("editor", list(PRODUCT_SCOPES)), ("other", list(PRODUCT_SCOPES)),
            ("reader", ["projects:read", "objects:read"]))}

        def request(url, body=TARGET, *, method="POST", origin=ORIGIN, actor="editor", key=None, extra=()):
            conn = HTTPConnection("127.0.0.1", daemon.httpd.server_port, timeout=15)
            try:
                raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                conn.putrequest(method, url, skip_accept_encoding=True)
                if actor is not None:
                    conn.putheader("Authorization", "Bearer " + actors[actor])
                if origin is not None:
                    conn.putheader("Origin", origin)
                if key is not None:
                    conn.putheader("Idempotency-Key", key)
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(len(raw)))
                for name, value in extra:
                    conn.putheader(name, value)
                conn.endheaders(raw)
                result = conn.getresponse()
                assert result.getheader("Cache-Control") == "no-store"
                return result.status, json.loads(result.read())
            finally:
                conn.close()

        yield daemon, port, path, request


def test_unregistered_by_default_no_generic_route_and_no_hosted_admission(local):
    daemon, port, path, request = local
    for target in (path, path + "/preview"):
        assert request(target)[0] == 404
        for service in ("runtime", "astrid"):
            assert classify(f"/api/{service}{target}", "POST") is None
    daemon.httpd.local_reference_binding = LocalReferenceBinding(ORIGIN, port)
    for url in (path + "/", path + "/execute", path + "/preview?actor=other", path + "/preview/",
                path.replace("/t/", "/another/"), path.replace(port.project_id, "foreign")):
        assert request(url)[0] == 404
    assert request(path, method="GET")[0] == 404
    daemon.httpd.local_reference_binding = None
    assert request(path + "/preview")[0] == 404
    assert not port.calls


def test_bound_origin_identity_and_write_capability_are_mandatory(local):
    daemon, port, path, request = local
    for bad in ("https://astrid.haus", "http://127.0.0.1:0", ORIGIN + "/", "http://127.0.0.1:67000"):
        with pytest.raises(ValueError):
            LocalReferenceBinding(bad, port)
    daemon.httpd.local_reference_binding = LocalReferenceBinding(ORIGIN, port)
    for origin in (None, "http://localhost:51390", "https://example.org"):
        assert request(path + "/preview", origin=origin)[0] == 403
    for header in (("Host", "other"), ("Cookie", "sample=true"), ("Origin", ORIGIN),
                   ("Authorization", "untrusted")):
        assert request(path + "/preview", extra=[header])[0] == 403
    for actor in (None, "reader", "other"):
        assert request(path, RESET, key="gesture-1", actor=actor)[0] in (401, 403)
    port.realm_id = "stale"
    assert request(path + "/preview")[0] == 401
    assert not port.calls


def test_strict_body_and_key_precede_any_service_dispatch(local):
    daemon, port, path, request = local
    daemon.httpd.local_reference_binding = LocalReferenceBinding(ORIGIN, port)
    preview = path + "/preview"
    for body in (b'{"value":NaN}', b'{"value":1,"value":2}', b'[]', b'not-json'):
        assert request(preview, body)[0] == 400
    assert request(preview, b" " * 16385)[0] == 413
    assert request(preview, extra=[("Content-Encoding", "gzip")])[0] == 400
    assert request(preview, extra=[("Content-Type", "text/plain")])[0] == 400
    assert request(preview, key="extra")[0] == 400
    assert request(path, RESET)[0] == 400
    assert request(path, RESET, key="other")[0] == 400
    assert request(path, RESET, key="gesture-1", extra=[("Idempotency-Key", "gesture-1")])[0] == 400
    assert not port.calls


def test_two_typed_calls_propagate_refusal_and_recheck_authorization(local):
    daemon, port, path, request = local
    daemon.httpd.local_reference_binding = LocalReferenceBinding(ORIGIN, port)
    for status, reply in (request(path + "/preview"), request(path, RESET, key="gesture-1")):
        assert status == 200 and not reply["ok"] and reply["receipt"] is None
    assert port.calls == [("preview", TARGET), ("edit", RESET)]
    port.after = lambda: daemon.credentials.disable_actor("editor")
    assert request(path, RESET, key="gesture-1")[0] == 401
    assert request(path + "/preview")[0] == 401
    assert len(port.calls) == 3


def test_service_error_is_redacted_and_never_automatically_replayed(local):
    daemon, port, path, request = local
    daemon.httpd.local_reference_binding = LocalReferenceBinding(ORIGIN, port)

    def unavailable():
        raise RuntimeError("private diagnostic")

    port.after = unavailable
    status, reply = request(path, RESET, key="gesture-1")
    assert status == 503 and reply["code"] == "not_ready"
    assert "private diagnostic" not in json.dumps(reply)
    assert port.calls == [("edit", RESET)]
