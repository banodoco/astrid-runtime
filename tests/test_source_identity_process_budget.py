from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from runtime_protocol import source_identity
from tests.test_source_startup_identity import _git, _repo
from tests.lanes import requires_posix_private_modes


@requires_posix_private_modes
def test_process_budget_preserves_independent_observations_and_edits(tmp_path, monkeypatch):
    runtime, agent = _repo(tmp_path / "runtime"), _repo(tmp_path / "agent")
    for root in (runtime, agent):
        for i in range(150):
            (root / f"tracked-{i}").write_text(f"tracked {i}")
            (root / f"untracked-{i}").write_text(f"untracked {i}")
        (root / "line\nbreak").write_bytes(b"unusual")
        for i in range(12):
            (root / f"link-{i}").symlink_to(f"target-{i}")
        _git(root, "add", "tracked-*")
        _git(root, "commit", "-qm", "many files")

    calls = []
    observations = []
    original_run = subprocess.run
    original_capture = source_identity._capture_repo

    def counted_run(argv, **kwargs):
        calls.append(argv)
        return original_run(argv, **kwargs)

    def observed(root):
        observations.append(root)
        return original_capture(root)

    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "run", counted_run)
        patch.setattr(source_identity, "_capture_repo", observed)
        first = source_identity.capture_source_identity(runtime, agent)
    assert observations == [runtime, agent, runtime, agent]
    assert len(calls) <= 36
    assert all(call[0] == "git" for call in calls)

    for path, content in ((runtime / "tracked-149", "edited tracked"),
                          (agent / "untracked-149", "edited untracked"),
                          (runtime / "line\nbreak", "edited unusual")):
        path.write_text(content)
        changed = source_identity.capture_source_identity(runtime, agent)
        assert changed["dirty_hash"] != first["dirty_hash"]
        first = changed
    link = agent / "link-11"
    link.unlink()
    link.symlink_to("different target")
    assert source_identity.capture_source_identity(runtime, agent)["dirty_hash"] != first["dirty_hash"]


def _counted_git(monkeypatch, calls: list) -> None:
    """Record every ``subprocess.run`` so a Git process can be counted."""
    original = subprocess.run

    def counted_run(argv, **kwargs):
        calls.append(argv)
        return original(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", counted_run)


def test_unchanged_checkout_is_served_without_a_git_process(tmp_path: Path, monkeypatch) -> None:
    runtime, agent = _repo(tmp_path / "runtime"), _repo(tmp_path / "agent")
    for root in (runtime, agent):
        for index in range(120):
            (root / f"file-{index:03}").write_text(f"{root.name} {index}")
        _git(root, "add", "file-*")
        _git(root, "commit", "-qm", "many files")

    calls: list = []
    _counted_git(monkeypatch, calls)
    first = source_identity.capture_source_identity(runtime, agent)
    assert calls and all(call[0] == "git" for call in calls)
    # The identity is remembered on the checkout it describes, not in the caller.
    assert (runtime / ".git" / "astrid-source-identity.json").is_file()

    calls.clear()
    second = source_identity.capture_source_identity(runtime, agent)
    assert calls == []
    assert second == first

    (runtime / "file-000").write_text("edited\n")
    calls.clear()
    changed = source_identity.capture_source_identity(runtime, agent)
    assert any(call[0] == "git" for call in calls)
    assert changed["dirty"] is True
    assert changed["dirty_hash"] != first["dirty_hash"]


def test_untracked_files_and_new_commits_invalidate_the_cache(tmp_path: Path, monkeypatch) -> None:
    runtime, agent = _repo(tmp_path / "runtime"), _repo(tmp_path / "agent")
    calls: list = []
    _counted_git(monkeypatch, calls)
    first = source_identity.capture_source_identity(runtime, agent)

    calls.clear()
    assert source_identity.capture_source_identity(runtime, agent) == first
    assert calls == []

    (agent / "stray.txt").write_text("untracked\n")
    calls.clear()
    added = source_identity.capture_source_identity(runtime, agent)
    assert any(call[0] == "git" for call in calls)
    assert added["dirty"] is True and added["dirty_hash"] != first["dirty_hash"]

    (agent / "stray.txt").unlink()
    assert source_identity.capture_source_identity(runtime, agent) == first

    (agent / "next.txt").write_text("committed\n")
    _git(agent, "add", "next.txt")
    _git(agent, "commit", "-qm", "second")
    committed = source_identity.capture_source_identity(runtime, agent)
    assert committed["agent_head"] != first["agent_head"]
    assert committed["dirty_hash"] != first["dirty_hash"]


def test_a_fresh_process_serves_the_cache_without_a_git_process(tmp_path: Path) -> None:
    runtime, agent = _repo(tmp_path / "runtime"), _repo(tmp_path / "agent")
    (runtime / "tracked.txt").write_text("edited\n")
    first = source_identity.capture_source_identity(runtime, agent)

    # A connect is its own process: reuse must survive it, or the first caller of
    # every command keeps paying for the same observation.
    driver = tmp_path / "driver.py"
    report = tmp_path / "calls.json"
    driver.write_text(
        "import json, subprocess, sys\n"
        "calls = []\n"
        "real = subprocess.run\n"
        "def counted(argv, **kwargs):\n"
        "    calls.append(argv[0] if isinstance(argv, (list, tuple)) and argv else str(argv))\n"
        "    return real(argv, **kwargs)\n"
        "subprocess.run = counted\n"
        "from runtime_protocol.source_identity import capture_source_identity\n"
        "identity = capture_source_identity(sys.argv[1], sys.argv[2])\n"
        "with open(sys.argv[3], 'w', encoding='utf-8') as handle:\n"
        "    json.dump({'calls': calls, 'identity': identity}, handle)\n",
        encoding="utf-8",
    )
    checkout = Path(source_identity.__file__).resolve().parents[1]
    completed = subprocess.run(
        [sys.executable, str(driver), str(runtime), str(agent), str(report)],
        cwd=checkout, capture_output=True, text=True, timeout=300,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["calls"] == []
    assert payload["identity"] == first


def test_edit_after_raw_batch_is_detected(tmp_path: Path, monkeypatch):
    runtime, agent = _repo(tmp_path / "runtime"), _repo(tmp_path / "agent")
    for i in range(150):
        (runtime / f"file-{i:03}").write_text(str(i))
    original = source_identity._blob_ids
    changed = False

    def race(root, paths):
        nonlocal changed
        hashes = original(root, paths)
        if root == runtime and b"file-149" in paths and not changed:
            changed = True
            (runtime / "file-149").write_text("edited during capture")
        return hashes

    monkeypatch.setattr(source_identity, "_blob_ids", race)
    with pytest.raises(source_identity.SourceIdentityError, match="changed during identity capture"):
        source_identity.capture_source_identity(runtime, agent)
    assert changed


def test_large_parallel_hash_batches_preserve_order_and_fail_closed(tmp_path, monkeypatch):
    runtime = _repo(tmp_path / "runtime")
    paths = [f"file-{i:04}".encode() for i in range(1025)]
    expected = []
    for i, path in enumerate(paths):
        content = str(i).encode()
        (runtime / path.decode()).write_bytes(content)
        expected.append(hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest().encode())
    assert source_identity._blob_ids(runtime, paths) == expected

    original = source_identity._git

    def incomplete(root, *args, **kwargs):
        output = original(root, *args, **kwargs)
        if args[0] == "hash-object":
            return b""
        return output

    monkeypatch.setattr(source_identity, "_git", incomplete)
    with pytest.raises(source_identity.SourceIdentityError, match="incomplete raw blob hashes"):
        source_identity._blob_ids(runtime, paths)
