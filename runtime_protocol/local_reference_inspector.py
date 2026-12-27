"""Draft local-only reference transport. No daemon, hosted Door or relay registration.

The host owns one already authenticated SDK port per bound App scope. A request
cannot select a credential, project, operation, provider pin or implementation.
The port reaches this same Runtime over the existing authenticated SDK, including
the ordinary commit path. Never hold the SQLite writer across the SDK call.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Protocol

from .errors import AuthorizationError, ForbiddenError, ProtocolError, RuntimeErrorBase


class ScopedInspector(Protocol):
    project_id: str
    timeline_id: str

    def matches_session(self, *, endpoint: str, actor: str, realm_id: str) -> bool: ...
    def preview(self, body: dict) -> dict: ...
    def edit(self, body: dict) -> dict: ...


class InspectorUnavailable(RuntimeErrorBase):
    status = 503
    code = "not_ready"

    def __init__(self):
        super().__init__("Reference inspector unavailable. Reconcile any pending edit with the same key.")


@dataclass(frozen=True)
class LocalReferenceBinding:
    # Construct only on the trusted side. There is deliberately no dynamic registration route.
    origin: str
    port: ScopedInspector = field(repr=False)
    mount_id: str | None = None
    _busy: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _path: str = field(init=False)

    def __post_init__(self):
        match = re.fullmatch(r"http://(?:127\.0\.0\.1|localhost):([1-9]\d{0,4})", self.origin, re.ASCII)
        if not match or int(match[1]) > 65535:
            raise ValueError("An exact loopback App origin is required")
        if self.mount_id is not None and not re.fullmatch(r"[a-f0-9]{32}", self.mount_id):
            raise ValueError("Invalid local editor generation")
        p, t = self.port.project_id, self.port.timeline_id
        for identifier in (p, t):
            if not isinstance(identifier, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", identifier):
                raise ValueError("A canonical project and timeline binding is required")
        object.__setattr__(self, "_path", f"/v1/projects/{p}/timelines/{t}/reference-edits")

    def accepts(self, method, path):
        return method == "POST" and path in (self._path, self._path + "/preview")

    def serve(self, handler):
        handler.close_connection = True
        values = handler._header_values
        host = f"127.0.0.1:{handler.server.server_port}"
        if (handler.server.server_address[0] != "127.0.0.1" or handler.client_address[0] != "127.0.0.1"
                or values("Host") != [host] or values("Origin") != [self.origin]
                or len(values("Authorization")) != 1 or values("Cookie")):
            raise ForbiddenError("The bound local application and one authenticated request are required")
        # Reject a delayed request from a previous mount, even on a reused same-origin URL.
        if values("X-Astrid-Reference-Mount") != ([] if self.mount_id is None else [self.mount_id]):
            raise ForbiddenError("The selected reference editor is no longer active")
        if (values("Content-Type") != ["application/json"] or values("Transfer-Encoding")
                or values("Trailer") or values("Content-Encoding")):
            raise ProtocolError("An unencoded JSON request is required")
        handler._content_length(16384)
        edit = handler.path == self._path
        from .door import LEGACY_PRODUCT_SCOPES, NON_PRODUCT_ACTORS, PRODUCT_SCOPES

        identity = handler._identity("projects:write" if edit else "projects:read")
        actor = identity["actor"]
        if (actor in NON_PRODUCT_ACTORS
                or tuple(sorted(identity.get("scopes", []))) not in (PRODUCT_SCOPES, LEGACY_PRODUCT_SCOPES)):
            raise ForbiddenError("A product session is required")

        # Never grant authority through the SDK port to a different or expired principal.
        def authorize():
            handler._authorize_timeline_read(actor)
            if edit:
                handler._authorize_timeline_commit(actor)
            if handler._identity("objects:read").get("actor") != actor:
                raise AuthorizationError("Reference media identity changed")
            if (getattr(handler.server, "local_reference_binding", None) is not self
                    or not self.port.matches_session(endpoint="http://" + host, actor=actor,
                                                     realm_id=handler.runtime.realm["id"])):
                raise AuthorizationError("The current reference session is unavailable")

        body = handler._strict_json_body("reference input")
        if edit:
            if handler._commit_idempotency_key() != body.get("request_id"):
                raise ProtocolError("The request id must equal the Idempotency-Key")
        elif values("Idempotency-Key"):
            raise ProtocolError("Reference preview accepts no idempotency key")
        authorize()
        if not self._busy.acquire(blocking=False):
            raise InspectorUnavailable()
        try:
            # One bounded gesture. The SDK owns its outbox and the existing Runtime owns receipt replay.
            try:
                result = self.port.edit(body) if edit else self.port.preview(body)
            except Exception:
                raise InspectorUnavailable() from None
            authorize()
            return handler._send(200, result)
        finally:
            self._busy.release()
