"""Named wall-time stages of one Runtime startup or one detached realm inspection.

Measurement only. With ``ASTRID_RUNTIME_STARTUP_DIAGNOSTICS=1`` the collector
reads the monotonic clock at stage boundaries and writes one bounded JSON
receipt to stderr; it never gates, orders or refuses anything, and without the
variable every call is a no-op. The receipt is independent of logging
configuration because both installed entrypoints route stderr to their existing
log sinks.

Stages nest. ``timings_ms`` is inclusive (a parent contains its children) and
``exclusive_timings_ms`` partitions ``wall_ms`` once, attributing every interval
to the innermost active stage; time outside every stage is ``unattributed``.
The daemon writes ``runtime.startup.timing`` after publishing readiness and the
CLI writes ``runtime.doctor.timing`` after one inspection.
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar


_ENV = "ASTRID_RUNTIME_STARTUP_DIAGNOSTICS"
_MAX_MS = 24 * 60 * 60 * 1000
_MAX_LINE_BYTES = 8192
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_RECEIPTS = {
    # kind: (stderr line prefix, event name)
    "startup": ("runtime.startup.timing", "startup_timing"),
    "doctor": ("runtime.doctor.timing", "doctor_timing"),
}
_current = ContextVar("runtime_startup_timing", default=None)


def current_timing():
    """The collector capturing on this thread, or the shared no-op.

    A thread started inside a capture inherits its context. Only the
    capturing thread records: a deferred verification or request thread that
    inspects the realm concurrently must not interleave its stages with the
    startup's.
    """
    timing = _current.get()
    if timing is None or timing.thread != threading.get_ident():
        return _DISABLED
    return timing



class _NoTiming:
    def begin(self, name):
        pass

    def end(self, name):
        pass

    def count(self, name, value):
        pass

    @contextmanager
    def stage(self, name):
        yield


_DISABLED = _NoTiming()


def _milliseconds(nanoseconds):
    return min(_MAX_MS, max(0, int(round(nanoseconds / 1_000_000))))


def _partition(exclusive_ns, wall_ns):
    """Whole milliseconds whose sum is exactly the rounded wall time."""
    wall_ms = _milliseconds(wall_ns)
    exact = {name: value / 1_000_000 for name, value in exclusive_ns.items() if value > 0}
    result = {name: int(value) for name, value in exact.items()}
    remainder = wall_ms - sum(result.values())
    for name in sorted(result, key=lambda key: exact[key] - result[key], reverse=True):
        if remainder <= 0:
            break
        result[name] += 1
        remainder -= 1
    if remainder > 0:
        result["unattributed"] = result.get("unattributed", 0) + remainder
    return result


class StageTiming:
    """One process's stage spans, rooted at the first stage boundary."""

    def __init__(self, kind):
        self._prefix, self._event = _RECEIPTS[kind]
        self.thread = threading.get_ident()
        self._origin_ns = self._boundary_ns = time.monotonic_ns()
        # Open stages as (name, start) pairs, innermost last.
        self._open = []
        # name -> [first start, last end, summed open nanoseconds]
        self._spans = {}
        self._exclusive_ns = {}
        self._counts = {}
        self.outcome = "unknown"

    def begin(self, name):
        """Open ``name`` inside every open stage; it stays open, and inclusive, until ``end`` names it.

        A stage begun while its predecessor is still open nests inside it, so
        sequential stages each need their own ``end``.
        """
        if _NAME_RE.fullmatch(name) is None:
            return
        now = time.monotonic_ns()
        self._attribute(now)
        self._open.append((name, now))
        if name not in self._spans:
            self._spans[name] = [now, now, 0]

    def end(self, name):
        """Close ``name`` together with any stage opened inside it that is still open."""
        if all(opened[0] != name for opened in self._open):
            return
        self._close(name, time.monotonic_ns())

    def _close(self, name, now):
        self._attribute(now)
        while self._open:
            closing, started = self._open.pop()
            span = self._spans[closing]
            span[1] = now
            span[2] += now - started
            if closing == name:
                break

    def _attribute(self, now):
        name = self._open[-1][0] if self._open else "unattributed"
        self._exclusive_ns[name] = self._exclusive_ns.get(name, 0) + now - self._boundary_ns
        self._boundary_ns = now

    @contextmanager
    def stage(self, name):
        self.begin(name)
        try:
            yield
        finally:
            self.end(name)

    def count(self, name, value):
        """Record a bounded integer fact (rows, bytes) beside the timings."""
        if _NAME_RE.fullmatch(name) is not None and type(value) is int and 0 <= value <= 2**63 - 1:
            self._counts[name] = value

    def emit(self):
        now = time.monotonic_ns()
        self._attribute(now)
        while self._open:
            self._close(self._open[-1][0], now)
        wall_ns = max(0, now - self._origin_ns)
        payload = {
            "event": self._event,
            "outcome": self.outcome,
            "wall_ms": _milliseconds(wall_ns),
            "timings_ms": {name: _milliseconds(span[2]) for name, span in sorted(self._spans.items())},
            "exclusive_timings_ms": _partition(self._exclusive_ns, wall_ns),
            "counts": dict(sorted(self._counts.items())),
            "stage_spans_ms": {
                name: {"start_ms": _milliseconds(span[0] - self._origin_ns),
                      "end_ms": _milliseconds(span[1] - self._origin_ns),
                      "duration_ms": _milliseconds(span[2])}
                for name, span in sorted(self._spans.items())
            },
        }

        def line():
            return json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"))

        encoded = line()
        if len(encoded) + len(self._prefix) + 1 > _MAX_LINE_BYTES:
            del payload["stage_spans_ms"]
            encoded = line()
        try:
            sys.stderr.write(f"{self._prefix} {encoded}\n")
            sys.stderr.flush()
        except Exception:
            # A diagnostics failure must preserve the startup result.
            pass


@contextmanager
def capture(kind):
    """Collect one receipt while the body runs; a raised exception is recorded as ``failed``."""
    if os.environ.get(_ENV) != "1":
        yield _DISABLED
        return
    timing = StageTiming(kind)
    token = _current.set(timing)
    try:
        yield timing
    except BaseException:
        timing.outcome = "failed"
        raise
    finally:
        _current.reset(token)
        timing.emit()
