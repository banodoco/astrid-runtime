"""Shot metadata may turn over the shot alone, leaving its internal timeline fixed."""
from __future__ import annotations

import copy

import pytest
import test_timeline_commit_integration as real_tests

film = real_tests.film
agent = real_tests.agent
editing = real_tests.editing
pytestmark = pytest.mark.integration


def _source(editing):
    original = editing.document()
    shot = original["shot_revisions"][0]
    change = {"op": "set", "ref": "shot-revision:" + shot["revision_id"],
              "path": ["metadata", "example"], "before": {"state": "absent"},
              "value": {"saved": True}}
    body = editing.body([{"schema_version": 1, "op": "doc.patch", "version": "1", "select": None,
                          "args": {"changes": [change]}}])
    body["steps"][0]["patch"] = [change]
    first = editing.commit(body, "metadata-source")
    assert first["data"]["status"] == "accepted"
    bindings = [binding for record in editing.history()[-1]["records"]["commands"]
                for binding in record["bindings"] if binding["key"] == "commit.materialization"]
    assert len(bindings) == 1
    edge = bindings[0]
    assert edge["physical_ref"].startswith("shot-revision:") and edge["successor"] != edge["physical_ref"]
    assert edge["edge_before"] == edge["edge_after"] and edge["edge_before"].startswith("internal-revision:")
    assert editing.document()["internal_timeline_revisions"] == original["internal_timeline_revisions"]
    return original, first


def test_shot_metadata_inverse_preserves_retained_timeline_and_retries_once(editing):
    original, first = _source(editing)
    undo = editing.body([real_tests.inverse(first["receipt"]["receipt_id"])])
    before = real_tests.rows(editing.service)
    preview = editing.commit({**copy.deepcopy(undo), "dry_run": True}, "metadata-preview")
    assert preview["data"]["status"] == "preview"
    assert real_tests.rows(editing.service) == before
    result = editing.commit(undo, "metadata-undo")
    assert result["data"]["status"] == "accepted"
    restored = editing.document()
    assert restored["shot_revisions"] == original["shot_revisions"]
    assert restored["internal_timeline_revisions"] == original["internal_timeline_revisions"]
    assert restored["parent_revision"]["payload"] == original["parent_revision"]["payload"]
    after = real_tests.rows(editing.service)
    assert editing.commit(copy.deepcopy(undo), "metadata-undo") == result
    assert real_tests.rows(editing.service) == after
    editing.assert_readback(first)
    editing.assert_readback(result)


@pytest.mark.parametrize("damage", ["sibling", "edge", "image", "digest"])
def test_shot_metadata_inverse_refuses_modified_source_without_writes(editing, monkeypatch, damage):
    from runtime_protocol import timeline_commit_auth as auth
    from runtime_protocol.errors import RuntimeErrorBase

    _, first = _source(editing)
    target = first["receipt"]["receipt_id"]
    undo = editing.body([real_tests.inverse(target)])
    before = real_tests.rows(editing.service)
    previous = editing.history()
    validate = auth.validate
    reached = []

    def damaged(request, prepared, source, base=None, continuations=None, history=None, sequential=None):
        if request["commands"][0]["op"] == "timeline.inverse" and target in (history or {}):
            history = copy.deepcopy(history)
            bindings = history[target]["records"]["commands"][0]["bindings"]
            edge = next(binding for binding in bindings if binding["key"] == "commit.materialization")
            if damage == "sibling":
                bindings.append({**edge, "physical_ref": edge["edge_before"], "successor": edge["edge_after"]})
            elif damage == "edge":
                edge["edge_before"] = "internal-revision:other"
            else:
                source = copy.deepcopy(source)
                retained = auth.images(source)[edge["edge_before"]]
                if damage == "image":
                    retained["payload"]["opaque-alteration"] = {"untrusted": True}
                else:
                    retained["content_digest"] = "sha256:" + "0" * 64
            reached.append(True)
        return validate(request, prepared, source, base, continuations, history, sequential)

    monkeypatch.setattr(auth, "validate", damaged)
    with pytest.raises(RuntimeErrorBase) as failure:
        editing.commit(undo, "metadata-damaged")
    assert reached == [True]
    assert failure.value.details["reason"] == "invalid_records"
    assert real_tests.rows(editing.service) == before
    assert editing.history() == previous
