"""One editor selected by the trusted local product host after authenticated launch.

The caller, never an HTTP request, supplies its existing verified SDK client and
authorized project and timeline. Exit the context on change, revocation or stop.
Neither discovery nor the browser origin constitutes an editor grant.
"""
from __future__ import annotations

from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass, field
from typing import Callable
from threading import Event, Lock
from uuid import uuid4

from .door import NON_PRODUCT_ACTORS
from .errors import AuthorizationError
from .local_reference_inspector import LocalReferenceBinding


def _deny():
    raise AuthorizationError("The selected reference session is unavailable")


@contextmanager
def mount_local_reference_editor(daemon, *, client, origin, project_id, timeline_id,
                                 revoke_signal=None):
    """Attach to the existing direct listener only. Do not start a client or a listener."""
    listener, service = daemon.httpd, daemon.service
    if (daemon.authoring_profile != "astrid" or listener is None or service is None
            or listener.server_address[0] != "127.0.0.1"):
        _deny()
    provider = getattr(service, "_timeline_commit_provider", None)
    endpoint = f"http://127.0.0.1:{listener.server_port}"
    if provider is None or daemon.endpoint != endpoint:
        _deny()

    # Fixed import after the explicit Astrid profile. Neutral startup never imports Agent.
    from astrid.sdk.reference_inspector import ReferenceInspectorPort

    # TimelineSession.open derives its normal actor/realm/project/timeline outbox.
    sdk = ReferenceInspectorPort(client, project_id, timeline_id)
    verified = sdk.verified_session(endpoint=endpoint)
    if not verified or verified[0]["actor_id"] in NON_PRODUCT_ACTORS | {"admin", "worker"}:
        _deny()
    expected, _ = verified
    bound = dict(endpoint=endpoint, actor=expected["actor_id"], realm_id=expected["realm_id"])
    retired = Event()
    in_flight = Lock()

    def verify():
        # This is an admission check, never hold SQLite during the SDK call to this Runtime.
        with service.store._mutex:
            if (retired.is_set() or (revoke_signal is not None and revoke_signal.is_set())
                    or daemon.httpd is not listener or daemon.service is not service
                    or daemon.authoring_profile != "astrid" or service._timeline_commit_provider is not provider
                    or daemon.endpoint != endpoint or sdk.verified_session(endpoint=endpoint) != verified):
                _deny()
            service._assert_app_state_authority(expected["actor_id"], expected, listener)
            if revoke_signal is not None:
                selected = service.current_project(expected["actor_id"])
                if (selected["scope"] != "workspace" or selected["actor_id"] != expected["actor_id"]
                        or selected["project"]["project_id"] != project_id):
                    _deny()
            timeline = service.get_project_timeline(project_id, timeline_id)
            if (timeline.get("project_id") != project_id or timeline.get("timeline_id") != timeline_id
                    or timeline.get("archived") is not False):
                _deny()

    class PinnedPort:
        project_id = sdk.project_id
        timeline_id = sdk.timeline_id

        def matches_session(self, **seen):
            if seen != bound or getattr(listener, "local_reference_binding", None) is not binding:
                return False
            verify()
            return True

        def _invoke(self, operation, body):
            with in_flight:
                if not self.matches_session(**bound):
                    _deny()
                return operation(body)

        def preview(self, body):
            return self._invoke(sdk.preview, body)

        def edit(self, body):
            return self._invoke(sdk.edit, body)

    # The generation is public freshness metadata, never authentication.
    binding = LocalReferenceBinding(origin, PinnedPort(), mount_id=uuid4().hex)
    with service.store._mutex:
        verify()
        if getattr(listener, "local_reference_binding", None) is not None:
            _deny()
        listener.local_reference_binding = binding
    try:
        yield {"expectedIdentity": {"actorId": expected["actor_id"], "realmId": expected["realm_id"],
                                    "runtimeInstanceId": expected["runtime_instance_id"]},
               "localReferenceScope": {"origin": origin, "projectId": project_id, "timelineId": timeline_id,
                                       "mountId": binding.mount_id}}
    finally:
        # Fence first, then drain an already submitted gesture. Only the original key
        # can determine the outcome of an in-flight edit. Never release a successor.
        retired.set()
        with in_flight, service.store._mutex:
            if getattr(listener, "local_reference_binding", None) is binding:
                listener.local_reference_binding = None


@dataclass(frozen=True, slots=True)
class ApprovedLocalEditor:
    """One already-authorized host view. This is never deserialized from the UI.

    Only the admitted in-process product host can supply present(). It receives
    public mount metadata, must retire before selection changes, and closes its
    view on context exit. This object cannot authorize a project by itself.
    """

    origin: str
    actor_id: str
    realm_id: str
    project_id: str
    timeline_id: str
    present: Callable[[dict], AbstractContextManager] = field(repr=False)
    _retired: Event = field(default_factory=Event, init=False, repr=False, compare=False)

    def retire(self):
        """The host must retire before changing selection or closing the view."""
        self._retired.set()

    @property
    def retired(self):
        return self._retired.is_set()


@contextmanager
def _launch_local_reference_editor(daemon, editor, credential, protocol):
    """Private, post-bootstrap handoff. No new credentials, listener or discovery."""
    with ExitStack() as stack:
        try:
            if editor.retired or not callable(editor.present):
                _deny()
            # Routing state can veto an explicit selection. It cannot confer one.
            with daemon.service.store._mutex:
                stack.enter_context(daemon.service.store.watch_workspace_selection(editor.actor_id, editor._retired))
                selected = daemon.service.current_project(editor.actor_id)
                if (selected["scope"] != "workspace" or selected["actor_id"] != editor.actor_id
                        or selected["project"]["project_id"] != editor.project_id
                        or selected["project"]["realm_id"] != editor.realm_id):
                    _deny()
            from astrid.sdk.client import AstridClient

            client = stack.enter_context(AstridClient.open(
                endpoint=daemon.endpoint, credential=credential, actor_id=editor.actor_id, realm_id=editor.realm_id,
                client_name="selected-local-editor", client_version="v1", protocol_version=protocol,
            ))
            metadata = stack.enter_context(mount_local_reference_editor(
                daemon, client=client, origin=editor.origin, project_id=editor.project_id, timeline_id=editor.timeline_id,
                revoke_signal=editor._retired,
            ))
            if editor.retired:
                _deny()
            stack.enter_context(editor.present(metadata))
            if editor.retired:
                _deny()
        except Exception:
            editor.retire()
            raise AuthorizationError("Selected local editor is unavailable") from None
        try:
            yield
        finally:
            editor.retire()
