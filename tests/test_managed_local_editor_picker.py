"""A managed local view may explicitly approve one row of this live SDK session."""
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from astrid_runtime.bootstrap import BootstrapError, BootstrapResult
from astrid_runtime.paths import RuntimePaths
from astrid_runtime.runtime_boundary import ForegroundRuntimeBoundary
from runtime_protocol.errors import AuthorizationError
from runtime_protocol.local_reference_host import (
    LocalEditorChoice, ManagedLocalEditorPicker, _issue_local_selection,
)


def client():
    row = {"project_id": "p", "archived": False}
    project = {"scope": "workspace", "actor_id": "actor", "project": {**row, "realm_id": "realm"}}
    return SimpleNamespace(
        session_identity=Mock(return_value={"session_id": "live", "actor_id": "actor", "realm_id": "realm"}),
        projects=SimpleNamespace(current=Mock(return_value=SimpleNamespace(ok=True, data=project))),
        timelines=SimpleNamespace(list=Mock(side_effect=[
            SimpleNamespace(ok=True, data=[[{**row, "timeline_id": "a"}], "next"]),
            SimpleNamespace(ok=True, data=[[{**row, "timeline_id": "b"}], None]),
        ])),
    )


def issue(sdk, picker):
    return _issue_local_selection(sdk, picker, "actor", "realm", "p")


def test_offers_exact_live_sdk_rows_only():
    seen = []

    def approve(rows):
        seen.extend(rows)
        return rows[1]

    picker = ManagedLocalEditorPicker(approve, Mock())
    sdk = client()
    result = issue(sdk, picker)
    assert result is seen[1] and [row.timeline_id for row in seen] == ["a", "b"]
    assert result.actor_id == "actor" and result.realm_id == "realm" and result.project_id == "p"
    assert result.origin == "http://127.0.0.1:5180"
    assert sdk.projects.current.call_count == 2
    assert sdk.timelines.list.call_args.kwargs == {"cursor": "next"}
    assert issue(client(), ManagedLocalEditorPicker(lambda _: None, Mock())) is None


@pytest.mark.parametrize("choose", [
    lambda rows: "a", lambda rows: {"timeline_id": "a"}, lambda rows: replace(rows[0]),
    lambda rows: LocalEditorChoice("actor", "realm", "p", "a"),
])
def test_selectors_copies_and_prior_objects_cannot_authorize(choose):
    with pytest.raises(AuthorizationError):
        issue(client(), ManagedLocalEditorPicker(choose, Mock()))


@pytest.mark.parametrize("mutation", ["actor", "realm", "project", "scope", "archived", "revoked",
                                      "session", "cancelled"])
def test_authority_change_while_waiting_for_approval_is_refused(mutation):
    sdk = client()

    def choose(rows):
        current = sdk.projects.current.return_value
        if mutation == "actor":
            current.data["actor_id"] = "wrong"
        elif mutation == "realm":
            current.data["project"]["realm_id"] = "wrong"
        elif mutation == "project":
            current.data["project"]["project_id"] = "wrong"
        elif mutation == "scope":
            current.data["scope"] = "user"
        elif mutation == "archived":
            current.data["project"]["archived"] = True
        elif mutation == "revoked":
            current.ok = False
        elif mutation == "session":
            sdk.session_identity.return_value = {**sdk.session_identity.return_value, "session_id": "new"}
        else:
            picker.retire()
        return rows[0]

    picker = ManagedLocalEditorPicker(choose, Mock())
    with pytest.raises(AuthorizationError):
        issue(sdk, picker)
    picker.present.assert_not_called()


@pytest.mark.parametrize("case", ["empty", "wrong", "archived", "duplicate", "repeated-cursor"])
def test_empty_or_invalid_catalog_never_prompts(case):
    sdk = client()
    row = {"timeline_id": "a", "project_id": "p", "archived": False}
    rows = {"empty": [], "wrong": [{**row, "project_id": "wrong"}], "archived": [{**row, "archived": True}],
            "duplicate": [row, row], "repeated-cursor": [row]}[case]
    cursor = "x" if case == "repeated-cursor" else None
    sdk.timelines.list.side_effect = [SimpleNamespace(ok=True, data=[rows, cursor]),
                                     SimpleNamespace(ok=True, data=[[], cursor])]
    picker = ManagedLocalEditorPicker(Mock(), Mock())
    if case == "empty":
        assert issue(sdk, picker) is None
    else:
        with pytest.raises(AuthorizationError):
            issue(sdk, picker)
    picker.approve.assert_not_called()


@pytest.mark.parametrize("managed,door,instance", [("source", None, "boot"), ("pinokio", "https://example.test", "boot"),
                                                   ("pinokio", None, "old")])
def test_hosted_unmanaged_and_stale_instances_never_get_a_picker(tmp_path, managed, door, instance):
    paths = RuntimePaths.sandbox(tmp_path)
    boot = BootstrapResult("started", "realm", "Workspace", "http://127.0.0.1:60520", "actor", "astrid",
                           credential_file=paths.credentials_dir / "astrid.json", runtime_instance_id="boot",
                           door_origin=door)
    boundary = ForegroundRuntimeBoundary()
    boundary.daemon = SimpleNamespace(
        thread=SimpleNamespace(is_alive=lambda: True), door=None,
        service=SimpleNamespace(_verified=True, realm={"id": "realm"}), support_root=paths.runtime_support,
        endpoint=boot.endpoint, instance_id="boot", authoring_profile="astrid", startup_identity_instance_id=instance,
        startup_identity={"managed_by": managed, "release": 0},
    )
    picker = ManagedLocalEditorPicker(Mock(), Mock())
    with pytest.raises(BootstrapError, match="managed local-only"):
        boundary.selected_local_editor(paths, boot, picker)
    picker.approve.assert_not_called()
