"""Scratch copies of the realm database that never outlive their use."""
from __future__ import annotations

import os
import shutil
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

# A copy this old cannot belong to a running inspection; its owner was killed
# (SIGTERM/SIGKILL skip ``finally``) and nothing else will ever remove it.
STALE_AFTER_SECONDS = 3600.0


def sweep_stale_temp_copies(prefix: str, *, max_age_seconds: float = STALE_AFTER_SECONDS) -> int:
    """Remove abandoned ``<prefix>*`` directories under the temp dir."""
    removed = 0
    base = Path(tempfile.gettempdir())
    cutoff = time.time() - max_age_seconds
    try:
        entries = list(base.glob(prefix + "*"))
    except OSError:
        return 0
    for entry in entries:
        try:
            info = entry.lstat()
            if entry.is_symlink() or not entry.is_dir() or info.st_uid != os.geteuid() or info.st_mtime > cutoff:
                continue
            shutil.rmtree(entry)
            removed += 1
        except OSError:
            continue
    return removed


@contextmanager
def temporary_realm_copy(prefix: str):
    """Yield a private directory for a realm copy; always remove it on exit.

    Abandoned directories with the same prefix left by killed processes are
    swept first.
    """
    sweep_stale_temp_copies(prefix)
    with tempfile.TemporaryDirectory(prefix=prefix) as temporary:
        yield temporary
