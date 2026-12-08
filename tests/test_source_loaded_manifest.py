"""A source owner is compatible while the files it loaded are unchanged (friction #25)."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

from astrid_runtime.bootstrap import (
    BootstrapError, SourceProfile, _validated_matching_owner_identity,
)
from astrid_runtime.identity import identity_refusal_message
from astrid_runtime.paths import RuntimePaths
from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.startup_identity import capture_startup_identity

SOURCE_FILES = {
    "runtime": {
        "runtime_protocol/wire.py": "VALUE = 1\n",
        "astrid_runtime/boot.py": "VALUE = 1\n",
        "README.md": "docs\n",
    },
    "agent": {
        "astrid/core/timeline/loaded.py": "VALUE = 1\n",
        "astrid/sdk/timeline/prepared_scene.py": "VALUE = 1\n",
        "astrid/sdk/timeline/lazy.py": "VALUE = 1\n",
        "README.md": "docs\n",
    },
}


def _git(path: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True)


def _checkout(root: Path, files: dict[str, str]) -> Path:
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "user.name", "Test")
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "initial")
    return root


def _load(root: Path, relative: str, name: str):
    spec = importlib.util.spec_from_file_location(name, root / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class World:
    def __init__(self, tmp_path, monkeypatch):
        monkeypatch.delenv("ASTRID_INSTALL_RELEASE", raising=False)
        monkeypatch.delenv("ASTRID_INSTALL_MANAGED_BY", raising=False)
        self.runtime = _checkout(tmp_path / "runtime", SOURCE_FILES["runtime"])
        self.agent = _checkout(tmp_path / "agent", SOURCE_FILES["agent"])
        self.paths = RuntimePaths.sandbox(tmp_path / "support")
        self.source = SourceProfile(profile="astrid", runtime_checkout=str(self.runtime),
                                    source_checkout=str(self.agent), capability_digest="caps-v1")
        self._names = []
        for root, relative in ((self.runtime, "runtime_protocol/wire.py"),
                               (self.runtime, "astrid_runtime/boot.py"),
                               (self.agent, "astrid/core/timeline/loaded.py")):
            self.load(root, relative)
        daemon = RuntimeDaemon.__new__(RuntimeDaemon)
        daemon.instance_id = "owner-1"
        daemon._identity_runtime_checkout = self.runtime
        daemon._identity_agent_checkout = self.agent
        daemon._startup_identity = None
        daemon._startup_identity_instance_id = None
        daemon._loaded_manifest = None
        daemon._bind_startup_identity()
        self.daemon = daemon

    def load(self, root: Path, relative: str):
        name = f"_manifest_fixture_{len(self._names)}"
        self._names.append(name)
        return _load(root, relative, name)

    def health(self, **overrides):
        health = {"runtime_instance_id": "owner-1", "identity": self.daemon.startup_identity,
                  "loaded_manifest": self.daemon.loaded_manifest}
        health.update(overrides)
        return health

    def check(self, health=None):
        requested = capture_startup_identity(runtime_checkout=self.runtime, agent_checkout=self.agent)
        return _validated_matching_owner_identity(
            self.health() if health is None else health, instance_id="owner-1",
            requested_identity=requested, source=self.source, paths=self.paths)

    def edit(self, root: Path, relative: str, text="VALUE = 2\n"):
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(text)

    def close(self):
        if self.daemon._loaded_manifest is not None:
            self.daemon._loaded_manifest.uninstall()
        for key in [k for k in sys.modules if k.startswith("fxlazy_")]:
            sys.modules.pop(key)
        for entry in [e for e in sys.path if e == str(self.agent)]:
            sys.path.remove(entry)
        for name in self._names:
            sys.modules.pop(name, None)


@pytest.fixture
def world(tmp_path, monkeypatch):
    value = World(tmp_path, monkeypatch)
    yield value
    value.close()


def test_unedited_trees_match(world):
    assert world.check()["managed_by"] == "source"


@pytest.mark.parametrize("which,relative", [
    ("agent", "astrid/sdk/timeline/prepared_scene.py"),
    ("agent", "README.md"),
    ("runtime", "README.md"),
    ("agent", "scratch-untracked.txt"),
    ("runtime", "docs/untracked-note.md"),
])
def test_client_only_edit_keeps_identity_matched(world, which, relative):
    world.edit(getattr(world, which), relative, "changed\n")
    assert world.check()["managed_by"] == "source"


def test_runtime_protocol_edit_refuses(world):
    world.edit(world.runtime, "runtime_protocol/wire.py")
    with pytest.raises(BootstrapError) as caught:
        world.check()
    assert caught.value.details["code"] == "identity_mismatch"


def test_edit_to_owner_loaded_agent_module_refuses(world):
    world.edit(world.agent, "astrid/core/timeline/loaded.py")
    with pytest.raises(BootstrapError):
        world.check()


def test_lazily_imported_module_joins_manifest_and_is_guarded(world):
    assert "agent:astrid/sdk/timeline/lazy.py" not in world.daemon.loaded_manifest
    world.edit(world.agent, "astrid/sdk/timeline/lazy.py", "VALUE = 1\n# unchanged semantics\n")
    world.check()  # not loaded yet: edit is harmless
    world.load(world.agent, "astrid/sdk/timeline/lazy.py")  # owner lazily imports it
    assert "agent:astrid/sdk/timeline/lazy.py" in world.daemon.loaded_manifest
    world.check()
    world.edit(world.agent, "astrid/sdk/timeline/lazy.py", "VALUE = 3\n")
    with pytest.raises(BootstrapError):
        world.check()


def test_loaded_file_deleted_refuses(world):
    (world.runtime / "runtime_protocol/wire.py").unlink()
    with pytest.raises(BootstrapError) as caught:
        world.check()
    assert "runtime:runtime_protocol/wire.py" in str(caught.value)


@pytest.mark.parametrize("manifest", [None, {}, {"runtime:../x.py": "0" * 64}, {"other:x.py": "0" * 64},
                                      {"runtime:a.py": "nothex"}, ["runtime:a.py"]])
def test_missing_or_malformed_manifest_fails_closed(world, manifest):
    health = world.health()
    if manifest is None:
        del health["loaded_manifest"]
    else:
        health["loaded_manifest"] = manifest
    with pytest.raises(BootstrapError) as caught:
        world.check(health)
    assert caught.value.details == {"code": "identity_mismatch"}


def test_refusal_names_the_changed_file(world):
    world.edit(world.agent, "astrid/core/timeline/loaded.py")
    with pytest.raises(BootstrapError) as caught:
        world.check()
    assert "agent:astrid/core/timeline/loaded.py" in str(caught.value)
    assert caught.value.details["changed_files"] == ["agent:astrid/core/timeline/loaded.py"]
    assert str(caught.value) == identity_refusal_message(
        world.paths.app_support, changed_files=["agent:astrid/core/timeline/loaded.py"])


def test_installed_profiles_still_compare_exactly(world):
    installed = {"release": 3, "managed_by": None}
    health = world.health(identity=installed)
    with pytest.raises(BootstrapError):
        world.check(health)  # caller is a source profile, owner is installed


def test_owner_publishes_manifest_only_for_source_identity(tmp_path, monkeypatch):
    monkeypatch.setenv("ASTRID_INSTALL_RELEASE", "5")
    daemon = RuntimeDaemon.__new__(RuntimeDaemon)
    daemon.instance_id = "installed-owner"
    daemon._identity_runtime_checkout = None
    daemon._identity_agent_checkout = None
    daemon._startup_identity = None
    daemon._startup_identity_instance_id = None
    daemon._loaded_manifest = None
    daemon._bind_startup_identity()
    assert daemon.loaded_manifest is None


def test_module_imported_after_start_is_hashed_at_import_not_at_probe(world):
    import hashlib
    import importlib
    (world.agent / "fxlazy_render.py").write_text("VALUE = 1\n")
    sys.path.insert(0, str(world.agent))
    importlib.invalidate_caches()
    importlib.import_module("fxlazy_render")  # lazily imported after the owner started
    (world.agent / "fxlazy_render.py").write_text("VALUE = 2  # edited after import\n")
    # The probe happens only now, after the edit: the manifest must hold the loaded bytes.
    assert world.daemon.loaded_manifest["agent:fxlazy_render.py"] == hashlib.sha256(b"VALUE = 1\n").hexdigest()
    with pytest.raises(BootstrapError) as caught:
        world.check()
    assert "agent:fxlazy_render.py" in str(caught.value)


def test_unguarded_modules_never_enter_the_manifest(world):
    import importlib
    sys.modules.pop("colorsys", None)
    importlib.import_module("colorsys")  # stdlib, imported after start
    assert "colorsys" in sys.modules
    manifest = world.daemon.loaded_manifest
    assert manifest and all(key.startswith(("runtime:", "agent:")) for key in manifest)
    assert not any("colorsys" in key for key in manifest)
    assert not any(key.startswith("agent:") and "site-packages" in key for key in manifest)
