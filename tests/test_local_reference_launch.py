"""One trusted in-process selection. No Agent checkout needed for these refusals."""
from contextlib import closing, contextmanager
from dataclasses import replace
from threading import Event
from types import SimpleNamespace

import pytest

from astrid_runtime import cli
from astrid_runtime.bootstrap import BootstrapError, BootstrapResult
from astrid_runtime.paths import RuntimePaths
from astrid_runtime.runtime_boundary import ForegroundRuntimeBoundary
from runtime_protocol import store
from runtime_protocol.local_reference_host import ApprovedLocalEditor


def test_workspace_change_fences_even_with_equal_timestamps(tmp_path, monkeypatch):
    with closing(store.RealmStore.initialize(tmp_path / "realm")) as realm:
        first = realm.create_project("one", "First")["id"]
        second = realm.create_project("two", "Second")["id"]
        stamp = store.now()
        monkeypatch.setattr(store, "now", lambda: stamp)
        before = realm.select_project("editor", first, idempotency_key="first")
        retired = Event()
        with realm.watch_workspace_selection("editor", retired):
            realm.select_project("editor", first, idempotency_key="first")
            realm.select_project("other", second)
            realm.select_project("editor", second, scope="user")
            assert not retired.is_set()
            realm.select_project("editor", second)
            realm.select_project("editor", first)
            assert realm.current_project("editor") == before
            assert retired.is_set()
        cleared = Event()
        with realm.watch_workspace_selection("editor", cleared):
            realm.clear_project_selection("editor")
            assert cleared.is_set()
        assert not realm._selection_watches


def test_install_admission_cannot_be_substituted_by_a_selection(tmp_path, monkeypatch):
    data = tmp_path / "data"
    manifest = tmp_path / "source.json"
    args = ["run", "--data-root", str(data), "--source-manifest", str(manifest), "--json"]
    selection = ApprovedLocalEditor("http://127.0.0.1:51390", "editor", "r", "p", "t", lambda _: None)
    monkeypatch.setattr(cli, "_run_foreground", lambda *a, **k: pytest.fail("unadmitted launch"))
    monkeypatch.setattr(cli, "_managed_source", lambda *_: None)
    assert cli.main(args, selected_editor=selection) == 1
    monkeypatch.setattr(cli, "_managed_source", lambda *_: tmp_path)
    assert cli.main(args, selected_editor=selection) == 1
    context = {"profile": str(manifest), "data_root": str(data)}
    assert cli.main(args, managed_launch={**context, "timeline": "t"}, selected_editor=selection) == 1
    with pytest.raises(SystemExit):
        cli.parser().parse_args([*args, "--selected-editor", "t"])


def test_wrong_owner_receipts_refused_before_sdk_or_view(tmp_path):
    paths = RuntimePaths.sandbox(tmp_path)
    boundary = ForegroundRuntimeBoundary()
    boot = BootstrapResult("started", "r", "Workspace", "http://127.0.0.1:60520", "actor", "astrid",
                           credential_file=paths.credentials_dir / "astrid.json", runtime_instance_id="boot")
    boundary.daemon = SimpleNamespace(
        thread=SimpleNamespace(is_alive=lambda: True), door=None, service=SimpleNamespace(_verified=True, realm={"id": "r"}),
        support_root=paths.runtime_support, endpoint=boot.endpoint, instance_id="boot", authoring_profile="astrid",
    )
    editor = ApprovedLocalEditor("http://127.0.0.1:51390", "actor", "r", "p", "t", lambda _: pytest.fail("grant"))
    for changed in ({"realm_id": "wrong"}, {"status": "reconnected"}, {"actor_id": "worker"},
                    {"runtime_instance_id": "old"}, {"source_profile": "neutral"},
                    {"credential_file": paths.credentials_dir / "worker.json"}, {"endpoint": "http://127.0.0.1:1"}):
        with pytest.raises(BootstrapError):
            boundary.selected_local_editor(paths, replace(boot, **changed), editor)


def test_selected_view_closed_before_foreground_owner_stops(tmp_path, monkeypatch):
    events = []
    handlers = []
    editor = ApprovedLocalEditor("http://127.0.0.1:51390", "actor", "r", "p", "t", lambda _: None)
    paths = RuntimePaths.sandbox(tmp_path)
    boot = BootstrapResult("started", "r", "Workspace", "http://127.0.0.1:60520", "actor", "astrid")

    @contextmanager
    def present(given_paths, result, selection):
        assert given_paths is paths and result is boot and selection is editor
        events.append("mount")
        try:
            yield
        finally:
            events.append("unmount")

    def ready(*a, **kw):
        events.append("ready")
        handlers[0]()

    def register(handler):
        handlers.append(handler)
        return lambda: None

    boundary = SimpleNamespace(check_running=lambda: events.append("checked"),
                               selected_local_editor=present, stop=lambda: events.append("stop"))
    monkeypatch.setattr(cli, "ForegroundRuntimeBoundary", lambda: boundary)
    monkeypatch.setattr(cli, "bootstrap", lambda *_: boot)
    monkeypatch.setattr(cli, "_emit_ready", ready)
    monkeypatch.setattr(cli.platform, "install_stop_handlers", register)
    monkeypatch.setattr(cli.platform, "log_dir", lambda *_: tmp_path / "logs")
    assert cli._run_foreground(paths, cli.BootstrapConfig(), json_mode=True, selected_editor=editor) == 0
    assert events == ["checked", "mount", "ready", "unmount", "stop"]
