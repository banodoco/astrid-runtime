"""Plan 38: keep native identity and source-closure primitives in one home."""

from pathlib import Path
import json
import re
import shutil

import pytest


REPO = Path(__file__).resolve().parents[1]
SOURCE_DIRS = ("runtime_protocol", "astrid_runtime")
HOME = frozenset(
    f"runtime_protocol/{name}.py"
    for name in (
        "platform", "process_binding", "linux_process_binding",
        "darwin_process_binding", "posix_handoff", "windows_handoff",
        "verified_host_launch",
    )
)
PRIMITIVES = (
    "LOCAL_PEERTOKEN", "LOCAL_PEERPID", "SO_PEERCRED", "SO_PEERPIDFD",
    "getpeereid", "audit_token_to_pid", "proc_signal_with_audittoken",
    "task_name_for_pid", "pidfd_open(", "pidfd_send_signal(",
    "kernel/random/boot_id", "proc-start-ticks:", "ps-lstart:",
    "windows-creation:",
)
# Distinctive closure paths, not generic Python package/import names.
# The component-map sentinel belongs only in the packaged JSON, not Python.
CLOSURE_PATHS = (
    "astrid/core/execution/generic_host.py", "astrid/core", "astrid/sdk",
    "astrid/omp_agent.py", "astrid/__init__.py", "astrid/version.py",
    "astrid/__main__.py", "astrid/runtime_cli.py",
)
CLOSURE_SENTINEL = "astrid_entrypoint"
PROC_STAT = "/proc/<pid>/stat"
DARWIN_PENDING = (
    "Darwin primitives wait for runtime_protocol/darwin_process_binding.py "
    "(needs macOS to prove; Release 17)"
)
PENDING = {
    ("astrid_runtime/custody_broker.py", "LOCAL_PEERTOKEN"): DARWIN_PENDING,
    ("astrid_runtime/custody_broker.py", "audit_token_to_pid"): DARWIN_PENDING,
    ("astrid_runtime/custody_broker.py", "proc_signal_with_audittoken"): DARWIN_PENDING,
    ("astrid_runtime/custody_broker.py", "task_name_for_pid"): DARWIN_PENDING,
}


def _reads_proc_stat(source: str) -> bool:
    # Detect both an inline path and a split Path("/proc") / pid / "stat"
    # construction, conservatively at file level. Plain text is intentional.
    return bool(
        re.search(r"/proc/[^\r\n]*?/stat\b", source)
        or (
            re.search(r"""['"]/proc(?:/[^'"\r\n]*)?['"]""", source)
            and re.search(r"""['"]stat['"]""", source)
        )
    )


def scan(root: Path) -> set[tuple[str, str]]:
    """Return every matching source file/token pair, including permitted ones."""
    found = set()
    for directory in SOURCE_DIRS:
        package = root / directory
        assert package.is_dir(), f"missing source directory: {directory}"
        for path in sorted(package.rglob("*.py")):
            relative = path.relative_to(root).as_posix()
            source = path.read_text(encoding="utf-8")
            for token in (*PRIMITIVES, *CLOSURE_PATHS, CLOSURE_SENTINEL):
                if token in source:
                    found.add((relative, token))
            if _reads_proc_stat(source):
                found.add((relative, PROC_STAT))
    return found


def _outside_home(found: set[tuple[str, str]]) -> set[tuple[str, str]]:
    return {
        (path, token)
        for path, token in found
        if token == CLOSURE_SENTINEL
        or (token in CLOSURE_PATHS and path != "runtime_protocol/verified_host_launch.py")
        or path not in HOME
    }


def _describe(pairs: set[tuple[str, str]]) -> str:
    return "\n".join(f"{path}: {token}" for path, token in sorted(pairs))


def _assert_pending_current(found: set[tuple[str, str]]) -> None:
    stale = set(PENDING) - _outside_home(found)
    assert not stale, "stale Plan 38 exceptions (remove them):\n" + _describe(stale)


def _assert_one_implementation(found: set[tuple[str, str]]) -> None:
    unexpected = _outside_home(found) - set(PENDING)
    assert not unexpected, "primitives outside their home:\n" + _describe(unexpected)
    _assert_pending_current(found)


def test_no_primitive_outside_its_home():
    _assert_one_implementation(scan(REPO))


def test_pending_exceptions_are_not_stale():
    _assert_pending_current(scan(REPO))


@pytest.fixture
def source_copy(tmp_path):
    for directory in SOURCE_DIRS:
        shutil.copytree(REPO / directory, tmp_path / directory)
    return tmp_path


@pytest.mark.parametrize(
    ("line", "token"),
    [
        ("LOCAL_PEERTOKEN = 6", "LOCAL_PEERTOKEN"),
        ('path = f"/proc/{pid}/stat"', PROC_STAT),
        ('path = Path("/proc") / str(pid) / "stat"', PROC_STAT),
        ('component = "astrid/omp_agent.py"', "astrid/omp_agent.py"),
    ],
)
def test_planted_copy_is_caught(source_copy, line, token):
    path = source_copy / "astrid_runtime/cli.py"
    with path.open("a", encoding="utf-8") as stream:
        stream.write("\n" + line + "\n")
    found = scan(source_copy)
    assert ("astrid_runtime/cli.py", token) in found
    with pytest.raises(AssertionError, match="primitives outside their home") as failure:
        _assert_one_implementation(found)
    assert f"astrid_runtime/cli.py: {token}" in str(failure.value)


def test_removed_primitive_makes_exception_stale(source_copy):
    # Remove every occurrence of one real, deferred token from the copied file.
    relative, token = ("astrid_runtime/custody_broker.py", "LOCAL_PEERTOKEN")
    path = source_copy / relative
    assert (relative, token) in scan(source_copy)
    source = path.read_text(encoding="utf-8")
    path.write_text(source.replace(token, "REMOVED_PRIMITIVE"), encoding="utf-8")
    found = scan(source_copy)
    assert (relative, token) not in found
    with pytest.raises(AssertionError, match="stale Plan 38 exceptions") as failure:
        _assert_pending_current(found)
    assert f"{relative}: {token}" in str(failure.value)
    with pytest.raises(AssertionError, match="stale Plan 38 exceptions"):
        _assert_one_implementation(found)


def test_closure_definition_has_one_home():
    path = REPO / "runtime_protocol/schemas/host-source-closure-v1.json"
    definition = json.loads(path.read_text(encoding="utf-8"))
    assert definition["components"][CLOSURE_SENTINEL] == "astrid/__init__.py"
    found = {pair for pair in scan(REPO) if pair[1] == CLOSURE_SENTINEL}
    assert not found, "closure definition copied into Python:\n" + _describe(found)
