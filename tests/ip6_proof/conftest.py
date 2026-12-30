"""Echo the IP-6 macOS proof artifacts into the job log.

The ``darwin-native`` job runs ``python -m pytest -q -m darwin_native``, which hides
the stdout of a passing test. This session-level hook writes every file the proof
leaves in ``$GITHUB_WORKSPACE/ip6-macos-evidence/`` to the terminal reporter, so the
raw record is the job log itself. It is inert when that directory does not exist, so
an ordinary run of the suite prints nothing extra.
"""
from __future__ import annotations

import os
from pathlib import Path


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    workspace = os.environ.get("GITHUB_WORKSPACE")
    root = Path(workspace) / "ip6-macos-evidence" if workspace else None
    if root is None or not root.is_dir():
        return
    files = sorted(path for path in root.rglob("*") if path.is_file())
    terminalreporter.write_sep("=", f"IP-6 macOS clone proof evidence ({len(files)} files)")
    for path in files:
        name = path.relative_to(root).as_posix()
        terminalreporter.write_line(f"===== BEGIN raw/{name} =====")
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            terminalreporter.write_line(line)
        terminalreporter.write_line(f"===== END raw/{name} =====")
