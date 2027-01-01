"""The private execution proof row is retained only when the accepted records
cannot replay the batch on their own.

``TimelineCommitStore._replays_from_accepted_records`` asks the old ABI; a
same-head atomic batch replays unchanged, so it stops writing a history row
proportional to the whole document.  These checks pin that contract to the
write path.
"""
from __future__ import annotations

import json

import pytest
import test_timeline_commit_authentication as auth
from test_timeline_commit_sequential_verifier import _capture

from runtime_protocol.timeline_commit_auth import sequential_proof_required

service = auth.service


def _retaining_provider(service, observed):
    def execute(context, port):
        prepared = auth.candidate(context, port)
        source = port.revision_closure(prepared["expected_head"]["revision_id"])
        observed["required"] = sequential_proof_required(prepared, source, {})
        port.capture_sequential_execution(_capture(context, port, prepared))
        return port.accept(prepared)

    service.test_provider.action = execute


def _metadata(service, publication_id):
    return json.loads(service.store.conn.execute(
        "SELECT metadata_json FROM timeline_commit_history WHERE publication_id=?",
        (publication_id,)).fetchone()[0])


def test_same_head_batch_writes_no_private_execution_row(service, monkeypatch):
    from runtime_protocol import timeline_commit_store

    observed = {}
    decided = timeline_commit_store._replays_from_accepted_records
    monkeypatch.setattr(timeline_commit_store, "_replays_from_accepted_records",
                        lambda *args, **kw: observed.setdefault("replays", decided(*args, **kw)))
    _retaining_provider(service, observed)
    submitted = auth.body(service)
    result = auth.commit(service, submitted)
    assert result["data"]["status"] == "accepted"
    assert observed["required"] is False, "the fixture must exercise a batch the predicate does not require"
    assert observed["replays"] is True, "a same-head batch replays from its accepted records alone"
    assert "_sequential_execution" not in _metadata(service, result["receipt"]["receipt_id"])
    assert auth.commit(service, submitted) == result


def test_a_required_proof_is_still_retained(service, monkeypatch):
    from runtime_protocol import timeline_commit_store

    monkeypatch.setattr(timeline_commit_store, "_replays_from_accepted_records", lambda *_, **__: False)
    _retaining_provider(service, {})
    submitted = auth.body(service)
    result = auth.commit(service, submitted)
    assert result["data"]["status"] == "accepted"
    execution = _metadata(service, result["receipt"]["receipt_id"])["_sequential_execution"]
    assert execution["capture"]["context"]["request"] == submitted
