"""Adversarial checks for the installed neutral runtime boundary."""

import inspect
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from astrid_runtime import cli
from astrid_runtime.bootstrap import SourceProfile
from astrid_runtime.runtime_boundary import LocalRuntimeBoundary
from runtime_protocol.backup import verify_backup


def test_cli_accepts_only_canonical_spellings():
    parse = cli.parser().parse_args
    parse(["backup", "--destination", "backup"])
    parse(["prepare-reboot", "--attempt-id", "a", "--lease-id", "l", "--fence", "1", "--runtime-epoch", "1"])
    parse(["recovery", "--expected-realm-id", "realm", "--expected-version", "1", "--non-interactive"])
    for argv in (
        ["backup", "--out", "backup"],
        ["prepare"],
        ["recover"],
        ["recovery", "--realm-id", "realm", "--expected-version", "1", "--non-interactive"],
        ["migrate", "--source", "source", "--archive", "archive", "--destination", "destination"],
        ["rehearse", "--source", "source", "--archive", "archive", "--destination", "destination"],
        ["migrate", "--source-root", "source", "--archive-root", "archive", "--destination-root", "destination"],
    ):
        with pytest.raises(SystemExit):
            parse(argv)


def test_backup_verifier_has_no_live_legacy_switch():
    assert "allow_legacy" not in inspect.signature(verify_backup).parameters


def test_http_surface_has_no_removed_route_aliases():
    source = Path(__file__).parents[1].joinpath("runtime_protocol", "server.py").read_text()
    for removed in (
        'path in (["health"]',
        'path in (["v1", "workers"]',
        'path in (["v1", "recovery", "reboot"], ["v1", "runtime", "reboot"]',
        'path in (["v1", "recovery", "resume"], ["v1", "runtime", "resume"]',
    ):
        assert removed not in source
    assert "self.runtime.claim(task_id" not in source
    assert "self.runtime.heartbeat(task_id" not in source


def test_connect_uses_installed_client_without_mutating_import_path(monkeypatch):
    class FakeClient:
        def __init__(self, endpoint, credential):
            self.endpoint = endpoint
            self.credential = credential

    monkeypatch.setitem(sys.modules, "astrid_runtime_client", type("M", (), {"WorkspaceClient": FakeClient}))
    boundary = LocalRuntimeBoundary()
    boundary.configure_source(
        SourceProfile(
            profile="astrid",
            runtime_checkout="/checkout-that-must-not-be-consulted",
            source_checkout="/source-provenance-only",
            runtime_command=(),
            runtime_environment="",
            protocol_version="workspace.v1",
            schema_version="workspace-schema-v1",
            capability_digest="digest",
        )
    )
    before = list(sys.path)
    connection = boundary.connect(endpoint="http://127.0.0.1:1", credential="token")
    assert list(sys.path) == before
    assert connection._client.endpoint == "http://127.0.0.1:1"


@pytest.mark.parametrize("host", ["darwin", "linux"])
def test_start_does_not_inject_checkout_into_child(monkeypatch, tmp_path, host, request):
    from astrid_runtime import custody_broker as custody
    from astrid_runtime import runtime_boundary as module
    captured = {}

    class FakeProcess:
        pid = 123
        returncode = None

        def poll(self):
            return self.returncode

    def fake_popen(argv, **kwargs):
        process = FakeProcess()
        captured.update(argv=argv, kwargs=kwargs, process=process)
        return process

    def fake_spawn_tree(argv, *, detached, **kwargs):
        assert detached
        captured["runtime_argv"] = list(argv)
        return fake_popen(argv, **kwargs)

    class FakeBroker:
        # Darwin's broker normally waits for the real wrapper child to seal
        # itself, and the fake Popen starts none.
        def __init__(self, **_kwargs):
            pass

        def child_environment(self, argv, *, start_new_session):
            captured["runtime_argv"] = list(argv)
            return {"ASTRID_RUNTIME_CUSTODY_ROLE": "runtime_owner"}

        def bind_original_child(self, process, *, reap_guard):
            assert process is captured["process"]
            assert process._runtime_boundary_sole_reaper
            assert reap_guard is process._runtime_native_reap_guard
            assert process._runtime_retained_process.child is process
            self.child = process

        def wait_until_sealed(self):
            assert self.child is captured["process"]

        def bind_ready_token(self, *, expected_pid, expected_identity):
            assert expected_pid == self.child.pid
            assert expected_identity == fake_identity(expected_pid)

    boundary = LocalRuntimeBoundary()
    monkeypatch.setattr(module, "sys", SimpleNamespace(
        platform=host, exc_info=sys.exc_info, executable=sys.executable,
    ))
    monkeypatch.setattr(custody, "sys", SimpleNamespace(platform=host))
    monkeypatch.setattr(module.platform, "log_dir", lambda: tmp_path / "logs")
    monkeypatch.setattr(module.platform, "spawn_tree", fake_spawn_tree)
    monkeypatch.setattr("astrid_runtime.runtime_boundary.RoleBoundCustodyBroker", FakeBroker)
    fake_identity = lambda pid: {"pid": pid, "uid": module.platform.current_user(), "birth_id": "birth"}
    monkeypatch.setattr("astrid_runtime.runtime_boundary.default_process_identity", fake_identity)
    # The native path now retains the spawned child before readiness, then
    # verifies that same authority before publishing custody. The fake child
    # has no kernel pidfd; supply only the provider observation and retained
    # handle, leaving actual boundary admission and custody publication intact.
    monkeypatch.setattr(custody, "default_process_identity", fake_identity)
    monkeypatch.setattr(custody.process_binding, "supported", lambda: True)
    monkeypatch.setattr(custody.linux_process_binding, "token", lambda pid: {"words": [pid]})
    if host == "linux":
        class FakeAuthority:
            closed = False
            identity = None

            def verify(self, expected):
                assert not self.closed
                assert self.identity is not None
                assert expected == self.identity
                return {"words": [expected["pid"]]}

            def close(self):
                self.closed = True

        native = FakeAuthority()
        request.addfinalizer(native.close)

        def retain_child(child, *, reap_guard):
            assert child is captured["process"]
            assert reap_guard is child._runtime_native_reap_guard
            assert child._runtime_boundary_sole_reaper
            native.identity = fake_identity(child.pid)
            return native

        monkeypatch.setattr(module.process_binding, "retain_child", retain_child)
        publish = custody.NativeProcessCustody.publish

        def publish_with_retained_child(record):
            assert record._authority is native
            assert not native.closed
            return publish(record)

        monkeypatch.setattr(custody.NativeProcessCustody, "publish", publish_with_retained_child)
    monkeypatch.setattr("astrid_runtime.runtime_boundary.publish_active_capability", lambda *_a, **_k: None)
    monkeypatch.setattr("astrid_runtime.runtime_boundary.subprocess.Popen", fake_popen)
    monkeypatch.setattr(boundary, "_wait_endpoint", lambda _support, _process: "http://127.0.0.1:1")
    monkeypatch.setattr(boundary, "_read_discovery", lambda _support: {"process_birth_id": "birth"})
    source_checkout = tmp_path / "product-source"
    source_checkout.mkdir()
    profile = SourceProfile(
        profile="astrid",
        runtime_checkout=str(tmp_path / "runtime-checkout-that-must-not-be-used"),
        source_checkout=str(source_checkout),
        runtime_command=(),
        runtime_environment="",
        protocol_version="workspace.v1",
        schema_version="workspace-schema-v1",
        capability_digest="digest",
    )
    owner_lock = tmp_path / "support" / "owner.lock"
    boundary.start(realm_id="realm", realm_root=tmp_path / "realm", owner_lock=owner_lock, source_profile=profile)
    kwargs = captured["kwargs"]
    assert "cwd" not in kwargs
    # Darwin's wrapper passes env explicitly; native launches inherit it.
    # Neither path may derive imports from either checkout.
    environment = kwargs.get("env", os.environ)
    assert environment.get("PYTHONPATH") == os.environ.get("PYTHONPATH")
    assert not any(str(source_checkout) in str(value) for value in environment.values())
    assert "PYTHONPATH" not in kwargs
    argv = captured["runtime_argv"]
    assert argv[:6] == [sys.executable, "-X", "utf8", "-m", "runtime_protocol", "start"]
    for option, path in (
        ("--runtime-checkout", profile.runtime_checkout),
        ("--agent-checkout", profile.source_checkout),
    ):
        option_index = argv.index(option)
        assert argv[option_index + 1] == path
        assert [index for index, value in enumerate(argv) if value == path] == [option_index + 1]
    assert "--service-source-checkout" not in argv
    if host == "linux":
        # Linux launches the daemon directly (spawn_tree) and publishes native
        # custody for the probed identity; Darwin publishes via the broker.
        assert boundary._process._runtime_native_custody.identity == {
            "pid": 123, "uid": module.platform.current_user(), "birth_id": "birth"}
    else:
        assert not hasattr(boundary._process, "_runtime_native_custody")


def test_wait_endpoint_does_not_adopt_incumbent_discovery(monkeypatch, tmp_path):
    class Process:
        pid = 123

        def poll(self):
            return None

    boundary = LocalRuntimeBoundary()
    observations = iter(
        [
            {"pid": 99, "endpoint": "http://127.0.0.1:43123"},
            {"pid": 123, "endpoint": "http://127.0.0.1:43124"},
        ]
    )
    monkeypatch.setattr(boundary, "_read_discovery", lambda _support: next(observations))
    monkeypatch.setattr(boundary, "_http_health", lambda _endpoint: True)

    assert boundary._wait_endpoint(tmp_path, Process()) == "http://127.0.0.1:43124"
