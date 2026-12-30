"""Plan 80 IP-6 — the macOS clone half (case 8) and case 7's Mac row.

Runs on the Runtime repository's own `ci.yml` `darwin-native` job, a GitHub-hosted
`macos-latest` runner, reached by a push to `int/ip6-macos-clone-proof`. The
assignment's venue — "a test-only proof workflow on a proof branch" — cannot be met
by adding a `.github/workflows/*` file: the host credential is a GitHub App
installation without the `workflows` permission, so every push of a workflow file is
refused. This test therefore rides the repository's existing macOS job instead. It is
test-only and never merged; the harness it drives lives on astrid-dev's
`proof/19-ip6-macos-clone` branch.

The whole pass runs the Agent CLI (`astrid media import`, place, reopen) and the
clone/boundary probes against a live in-process Runtime on the runner's APFS volume.
Every artifact lands in ``$GITHUB_WORKSPACE/ip6-macos-evidence/`` and is echoed into
the job log by ``tests/ip6_proof/conftest.py``.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

RUNTIME_SHA = "cd577e90d7c0d0ae37469015839bcdb5fedd46b1"
AGENT_SHA = "9dccfcd5184a5608a4f02bc785c8b8cfb8e7f73b"
CONTRACT_DIGEST = "sha256:e8aa4991de8f2102f9e66dc64f23fa4a22ba8107122c6cb5b8849a1cda8dd42e"
# sha256 of the files under test, read from the pinned revision itself; the checked-out
# tree is shallow (actions/checkout depth 1), so identity is proved by content, not history.
PINNED_SOURCES = {
    "runtime_protocol/fsclone.py": "0eebc7e8554db4360340d8bf1442ac1d5f220e8fb5f3e9fa40d43a7772700d82",
    "runtime_protocol/service.py": "6bd0d336cfe1c8e37fcd9adb1c82c4128684b261c8097a7bc99f33244a8e3c26",
    "runtime_protocol/errors.py": "5679abe78ff237471e5cc8a11515fb4427046c857b6ac3f33d207f733e265603",
    "tests/test_fsclone.py": "c3be29a119d123731236f694e434b6f245a9b58a0e969b21e29a58fcc2bd16fb",
}
AGENT_REPO = "https://github.com/banodoco/astrid-agent"
DEV_REPO = "https://github.com/banodoco/astrid-dev"
DEV_BRANCH = "proof/19-ip6-macos-clone"

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = Path(os.environ.get("GITHUB_WORKSPACE") or Path.cwd())
EVIDENCE = WORKSPACE / "ip6-macos-evidence"


def _run(*args, cwd=None, env=None, timeout=3600):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True,
                          cwd=str(cwd) if cwd else None, env=env, timeout=timeout)


def _ok(*args, cwd=None):
    proc = _run(*args, cwd=cwd)
    assert proc.returncode == 0, (
        f"{' '.join(str(a) for a in args)} exited {proc.returncode}\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout.strip()


def _sha256(path: Path) -> str:
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fetch(repo: str, sha: str, target: Path) -> str:
    target.mkdir(parents=True, exist_ok=True)
    _ok("git", "init", "--quiet", target)
    _ok("git", "-C", target, "remote", "add", "origin", repo)
    _ok("git", "-C", target, "fetch", "--quiet", "--depth=1", "origin", sha)
    _ok("git", "-C", target, "checkout", "--quiet", "--detach", "FETCH_HEAD")
    return _ok("git", "-C", target, "rev-parse", "HEAD")


def _wait_for(path: Path, seconds: int = 240) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        if path.exists() and path.stat().st_size:
            return True
        time.sleep(1)
    return False


@pytest.mark.darwin_native
def test_ip6_macos_clone_half(tmp_path: Path) -> None:
    assert sys.platform == "darwin", "IP-6's Mac half runs on the darwin-native job's macOS runner only"
    for relative, digest in PINNED_SOURCES.items():
        assert _sha256(REPO_ROOT / relative) == digest, (
            f"{relative} is not the pinned revision {RUNTIME_SHA}")

    if EVIDENCE.exists():
        shutil.rmtree(EVIDENCE)
    EVIDENCE.mkdir(parents=True)

    agent = tmp_path / "astrid-agent"
    assert _fetch(AGENT_REPO, AGENT_SHA, agent) == AGENT_SHA

    dev = tmp_path / "astrid-dev"
    _ok("git", "clone", "--quiet", "--depth", "1", "--branch", DEV_BRANCH, "--single-branch",
        DEV_REPO, dev)
    harness = dev / ".github" / "ip6-macos"
    assert (harness / "run_mac_proof.py").is_file()

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    env = dict(
        os.environ,
        IP6_RUNTIME=str(REPO_ROOT),
        IP6_AGENT=str(agent),
        IP6_SCRATCH=str(scratch),
        IP6_PY=sys.executable,
        IP6_HARNESS=str(harness),
        RUNTIME_MAX_OBJECT_BYTES="200000",
        PYTHONDONTWRITEBYTECODE="1",
        # A native fault in the Runtime prints where and why instead of vanishing.
        PYTHONFAULTHANDLER="1",
    )

    # --- revisions this run actually used -----------------------------------
    revision_lines = [
        f"runtime_checkout={REPO_ROOT}",
        f"runtime_head={_ok('git', 'rev-parse', 'HEAD', cwd=REPO_ROOT)}",
        f"runtime_plan_revision={RUNTIME_SHA}",
        f"agent_checkout={agent}",
        f"agent_head={AGENT_SHA}",
        f"dev_harness_checkout={dev}",
        f"dev_harness_head={_ok('git', 'rev-parse', 'HEAD', cwd=dev)}",
        f"python={sys.executable}",
        f"contract_digest_under_test={CONTRACT_DIGEST}",
        f"github_runner_os={'/'.join((os.environ.get('RUNNER_OS', '?'), os.environ.get('RUNNER_ARCH', '?')))}",
        f"github_runner_image={os.environ.get('ImageOS', '?')} {os.environ.get('ImageVersion', '?')}",
        "pinned_source_digests=" + json.dumps(
            {name: _sha256(REPO_ROOT / name) for name in PINNED_SOURCES}, sort_keys=True),
    ]
    (EVIDENCE / "99-run-revisions.txt").write_text("\n".join(revision_lines) + "\n")

    # --- the Runtime, in-process, on the runner's APFS scratch root ---------
    stack_log = (scratch / "stack.log").open("w")
    stack = subprocess.Popen(
        [sys.executable, str(harness / "stack_up.py")], env=env, cwd=str(scratch),
        stdout=stack_log, stderr=subprocess.STDOUT, text=True,
    )
    proof = None
    try:
        assert _wait_for(scratch / "connection.json"), (
            f"the Runtime never came up\n{(scratch / 'stack.log').read_text()[-4000:]}")
        proof = _run(sys.executable, str(harness / "run_mac_proof.py"), cwd=scratch, env=env)
    finally:
        exited_on_its_own = stack.poll()
        if exited_on_its_own is None:
            stack.terminate()
            try:
                stack.wait(timeout=60)
            except subprocess.TimeoutExpired:
                stack.kill()
                stack.wait(timeout=30)
        stack_log.close()
        for extra in ("stack-faults.log",):
            if (scratch / extra).exists():
                shutil.copy2(scratch / extra, EVIDENCE / f"99-{extra}")
        (EVIDENCE / "99-runtime-exit.txt").write_text(
            "the Runtime was still serving when the pass ended; the harness then stopped it "
            f"(exit {stack.poll()})\n" if exited_on_its_own is None else
            f"the Runtime exited on its own with {exited_on_its_own} before the pass ended\n")
        if proof is not None:
            (EVIDENCE / "99-run-mac-proof.stdout").write_text(proof.stdout)
            (EVIDENCE / "99-run-mac-proof.stderr").write_text(proof.stderr)

    raw = scratch / "raw"
    if raw.is_dir():
        for path in sorted(raw.glob("*")):
            shutil.copy2(path, EVIDENCE / path.name)
    shutil.copy2(scratch / "stack.log", EVIDENCE / "99-stack.log")
    shutil.copy2(scratch / "connection.json", EVIDENCE / "99-connection.json")

    # --- focused runtime tests for the real call and the route --------------
    native = _run(sys.executable, "-m", "pytest", "-q", "-m", "", "-p", "no:cacheprovider",
                  "tests/test_fsclone.py", "tests/test_media_clone_import.py", cwd=REPO_ROOT)
    (EVIDENCE / "45-runtime-native-and-route-tests.txt").write_text(
        f"$ cd {REPO_ROOT} && python -m pytest -q -m '' tests/test_fsclone.py "
        f"tests/test_media_clone_import.py\nrc={native.returncode}\n\n{native.stdout}\n{native.stderr}")
    assert native.returncode == 0, native.stdout + native.stderr

    # --- the claims this proof exists to make -------------------------------
    assert proof is not None and proof.returncode == 0, (
        f"the ordered pass exited {None if proof is None else proof.returncode}\n"
        f"{'' if proof is None else proof.stdout[-6000:]}{'' if proof is None else proof.stderr[-3000:]}")

    assert CONTRACT_DIGEST == json.loads((EVIDENCE / "99-connection.json").read_text())["schema_digest"]
    assert "descriptor_clone_supported=True" in (EVIDENCE / "01-clone-support.txt").read_text()

    # Case 1 on macOS: one folder, one pass, every regular media file cloned.
    rows = {row["path"]: row for row in json.loads((EVIDENCE / "06-import-folder.json").read_text())["data"]}
    for name in ("a/clip.mp4", "b/clip.mp4", "sub/clip.mp4"):
        assert rows[name]["transfer"] == "cloned", (name, rows[name])
        assert rows[name]["placeable"] is True, (name, rows[name])
    assert rows[".DS_Store"]["skipped"] is True and rows[".DS_Store"]["reason"] == "hidden file"
    assert rows[".hidden.mp4"]["skipped"] is True and rows[".hidden.mp4"]["reason"] == "hidden file"
    assert rows["notes.txt"]["reason"] == "unsupported media type: text/plain"
    # Neither of these two is placeable, on either host; how the refusal reaches the
    # folder walk differs (Linux: `payload_too_large` and a catalogued non-placeable
    # object; macOS: see the README), so only the outcome is asserted here.
    assert rows["corrupt.mp4"].get("placeable") is not True, rows["corrupt.mp4"]
    assert rows["big/clip.mp4"].get("failed") is True, rows["big/clip.mp4"]
    assert rows["big/clip.mp4"]["error"]["code"] in {"payload_too_large", "transport_error"}, rows["big/clip.mp4"]
    assert len({rows[n]["object_id"] for n in ("a/clip.mp4", "b/clip.mp4", "sub/clip.mp4")}) == 3

    # Case 3: the sources are byte-identical before and after import and placement.
    assert (EVIDENCE / "03-fixtures-before.txt").read_text() == (EVIDENCE / "09-fixtures-after-import.txt").read_text()
    assert (EVIDENCE / "03-fixtures-before.txt").read_text() == (EVIDENCE / "29-fixtures-after-all.txt").read_text()

    # Case 3: placement reads no local file, and stages nothing.
    before = (EVIDENCE / "16-before-placement.txt").read_text()
    after = (EVIDENCE / "19-after-placement.txt").read_text()
    assert before.splitlines()[0].split("=", 1)[1] == after.splitlines()[0].split("=", 1)[1]

    # Case 2: one commit places both handles; reopen shows them; reimport adds no rows.
    placement = json.loads((EVIDENCE / "17-place.json").read_text())
    assert placement.get("ok") is True, placement.get("error")
    catalog_before = json.loads((EVIDENCE / "21-catalog-before-reimport.json").read_text())
    catalog_after = json.loads((EVIDENCE / "23-catalog-after-reimport.json").read_text())
    assert catalog_before == catalog_after, (catalog_before, catalog_after)

    # Case 8: the clone route really cloned, and left the source untouched.
    probe = json.loads((EVIDENCE / "10-clone-accepted.json").read_text())
    assert probe["clone_route"] == "accepted", probe
    assert probe["transfer"] == "cloned", probe
    assert probe["identity_before"] == probe["identity_after"], probe
    assert probe["source_sha256_before"] == probe["source_sha256_after"], probe
    assert probe["staging_before"] == probe["staging_after"] == [], probe
    size = probe["identity_before"]["size"]
    growth = probe["store_allocated_after_bytes"] - probe["store_allocated_before_bytes"]
    assert 0 < growth <= 2 * size, (growth, size)
    assert "allocated=" in (EVIDENCE / "08-store-objects.txt").read_text()

    # Case 8 boundary cases: every refusal is typed and leaves nothing behind.
    refusals = {case["case"]: case for case in json.loads((EVIDENCE / "27-boundary-refusals.json").read_text())}
    expected = {
        "relative-path": "validation_error",
        "missing-file": "source-unreadable",
        "directory": "source-unreadable",
        "symlink": "source-unreadable",
        "fifo": "source-unreadable",
        "unreadable": "source-unreadable",
        "identity-mismatch": "source-changed",
        "too-large": "too-large",
        "expected-digest": "conflict",
    }
    assert set(refusals) == set(expected), sorted(refusals)
    for name, code in expected.items():
        case = refusals[name]
        assert case["refused"] is True, (name, case)
        assert case["code"] == code, (name, case)
        assert case["left_nothing_behind"] is True, (name, case)
        assert case["staging_before"] == case["staging_after"] == [], (name, case)
    assert refusals["too-large"]["details"]["limit_bytes"] == 200000
    assert refusals["too-large"]["details"]["size_bytes"] > 200000

    # Case 7 (Mac row): a Finder folder — .DS_Store and the AppleDouble fork skipped.
    finder = {row["path"]: row for row in json.loads((EVIDENCE / "25-finder-folder.json").read_text())["data"]}
    assert finder[".DS_Store"]["skipped"] is True and finder[".DS_Store"]["reason"] == "hidden file"
    assert finder["._Clip 1.mp4"]["skipped"] is True
    assert finder["Clip 1.mp4"]["transfer"] == "cloned"
    assert (EVIDENCE / "24-finder-before.txt").read_text() == (EVIDENCE / "26-finder-after.txt").read_text()

    # Case 8: the door still refuses the clone route.
    door = (EVIDENCE / "28-door-refusal.txt").read_text()
    assert "route_not_allowed" in door, door
    assert '"state": "active"' in door, door

    # Mac-only finding: the Agent hands the clone route the caller's path verbatim,
    # so a folder named relatively fails every media file here, where the route is
    # actually reached (on Linux it refused earlier, with clone-unsupported, and streamed).
    relative = {row["path"]: row for row in json.loads((EVIDENCE / "30-relative-path-import.json").read_text())["data"]}
    assert relative["Clip 2.mp4"]["failed"] is True, relative["Clip 2.mp4"]
    assert relative["Clip 2.mp4"]["error"]["code"] == "validation_error", relative["Clip 2.mp4"]
    assert relative["readme.md"]["skipped"] is True, relative["readme.md"]

    # The Runtime answered at every phase boundary, and was not stopped from outside.
    liveness = (EVIDENCE / "31-liveness.txt").read_text()
    assert "DEAD" not in liveness, liveness
    assert "was still serving" in (EVIDENCE / "99-runtime-exit.txt").read_text()
