"""A shared copy-birth inverse source is admitted for its placement/move command.

`_inverse_stage_shared_source` recovers the retained input of a shared copy
boundary. Its op gate admitted only `occurrence.swap-media`, so a shared
placement or move fell back to the ordinary turnover checks, which refuse the
multi-owner materialization the Runtime's own forward validation authenticated.
"""
from __future__ import annotations

import pytest

import test_timeline_shared_inverse_authority as authority

from runtime_protocol.timeline_commit_auth import (
    _inverse_stage_boundaries,
    _inverse_stage_ranges,
)

# Ops whose single command records the same one-copy-boundary shared placement
# or move as `occurrence.swap-media`.
SHARED_SOURCE_OPS = ("occurrence.place-shared", "placement.move", "clip.move")


def _packet(source_op, native_items):
    """The accepted shared copy boundary, re-labelled with its forward op."""
    step, records, history, before, after = authority._packet(native_items)
    history["publication"]["records"]["commands"][0]["command"]["op"] = source_op
    return step, records, history, before, after


@pytest.mark.parametrize("native_items", [False, True])
@pytest.mark.parametrize("source_op", SHARED_SOURCE_OPS)
def test_shared_copy_birth_admits_its_placement_command(source_op, native_items):
    step, records, history, before, after = _packet(source_op, native_items)
    assert _inverse_stage_ranges(step, records, history)
    assert len(_inverse_stage_boundaries(before, after, step, records, after, before, history)) == 4


@pytest.mark.parametrize("native_items", [False, True])
def test_media_swap_shared_copy_birth_is_unchanged(native_items):
    step, records, history, before, after = _packet("occurrence.swap-media", native_items)
    assert _inverse_stage_ranges(step, records, history)
    assert len(_inverse_stage_boundaries(before, after, step, records, after, before, history)) == 4
