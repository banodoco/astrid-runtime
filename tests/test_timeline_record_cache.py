"""A record is checked in full once, and only the exact same bytes may rely on that.

An edit that carries a step by step proof holds its record three times. The
Runtime ran the full Recorder check on those bytes four times per edit, and
twice more at every start. A record that has passed is now remembered.

These tests count full checks. They never look at time.
"""
from __future__ import annotations

import copy
import json
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from functools import cache
from importlib.resources import files

import pytest
import test_timeline_commit_authentication as auth
import test_timeline_commit_sequential_verifier as sequential
from test_timeline_commit_port import commit, rows, service  # noqa: F401 (shared fixture)
from test_timeline_commit_subtree_memo import _candidate, _four_targets, _outcome, _plain_validate

from runtime_protocol import timeline_commit_validation as validation
from runtime_protocol.errors import ProtocolError, RuntimeErrorBase, ValidationError
from runtime_protocol.service import RuntimeService
from runtime_protocol.util import canonical_json


@pytest.fixture
def checks(monkeypatch):
    """Count the full schema checks of records and prepared commits, starting with an empty memo."""
    getattr(validation, "_record_memo", {}).clear()
    counts, make = Counter(), validation._validator

    @cache
    def counted(definition):
        compiled = make(definition)

        class Counting:
            def validate(self, value):
                counts[definition] += 1
                return compiled.validate(value)

        return Counting() if definition in ("Recorder", "PreparedCommit") else compiled

    monkeypatch.setattr(validation, "_validator", counted)
    return counts


def check(value, definition="Recorder"):
    validation.validate_commit_value(value, definition)


def record():
    return _four_targets()["records"]


def free_json(value):
    """A place in a record where the schema allows any JSON."""
    return value["commands"][0]["reads"][0]["state"]["value"]


# The saving itself


def test_neither_an_edit_nor_a_start_checks_a_record_again(service, checks):  # noqa: F811
    sequential._provider_with_capture(service)
    assert commit(service, auth.body(service))["data"]["status"] == "accepted"
    # The commit is still checked by the test's provider, before it is stored and
    # when it is read back. Its record used to get 4 more full checks of its own.
    assert checks == {"PreparedCommit": 3}

    root = service.store.root
    service.close()
    checks.clear()
    validation._record_memo.clear()  # a start is a new process
    RuntimeService(root).close()
    assert checks == {"PreparedCommit": 1}  # and 2 more here


# Only the exact same bytes may rely on an earlier pass


def test_every_one_byte_change_gets_its_own_check_and_verdict(checks):
    text = canonical_json(record())
    check(json.loads(text))
    check(json.loads(text))
    assert checks["Recorder"] == 1

    seen, verdicts = {text}, Counter()
    for index, character in enumerate(text):
        try:
            changed = json.loads(text[:index] + chr(ord(character) ^ 1) + text[index + 1:])
        except ValueError:
            continue
        if canonical_json(changed) in seen:
            continue
        seen.add(canonical_json(changed))
        before = checks["Recorder"]
        got = _outcome(_candidate, changed, "Recorder")
        assert got == _outcome(_plain_validate, changed, "Recorder")
        assert checks["Recorder"] == before + 1
        verdicts[got[0]] += 1
    assert verdicts["accepted"] > 100 and verdicts[ValidationError] > 100


@pytest.mark.parametrize("alike", [(1, 1.0, True), (0, 0.0, False), (0.0, -0.0), ("1", 1)])
def test_values_that_only_look_equal_are_checked_separately(checks, alike):
    value = record()
    for number, item in enumerate(alike, 1):
        free_json(value)["opaque"] = item
        check(value)
        check(copy.deepcopy(value))
        assert checks["Recorder"] == number


def test_a_look_alike_of_a_passed_value_is_refused(checks):
    value = record()
    check(value)
    value["commands"][0]["ordinal"] = False  # equal to the 0 that has just passed
    for _ in range(2):
        with pytest.raises(ValidationError, match="False is not of type 'integer'"):
            check(value)
    assert checks["Recorder"] == 3


def test_a_refused_record_is_never_remembered(checks):
    value = record()
    value["commands"][0]["ordinal"] = -1
    for _ in range(3):
        with pytest.raises(ValidationError, match="invalid Recorder"):
            check(value)
    assert checks["Recorder"] == 3
    assert not validation._record_memo


def test_a_refused_commit_does_not_count_for_its_records(checks):
    value = _four_targets()
    value["provider_version"] = ""
    with pytest.raises(ValidationError, match="invalid PreparedCommit"):
        check(value, "PreparedCommit")
    assert not validation._record_memo
    check(value["records"])
    assert checks["Recorder"] == 1


def test_a_record_changed_while_it_is_checked_does_not_pass(checks, monkeypatch):
    value = record()
    value["commands"][0]["ordinal"] = -1
    encode = validation.canonical_json

    def repair_then_encode(captured):
        value["commands"][0]["ordinal"] = 0  # another thread repairs the caller's copy
        return encode(captured)

    monkeypatch.setattr(validation, "canonical_json", repair_then_encode)
    with pytest.raises(ValidationError, match="invalid Recorder"):
        check(value)
    assert not validation._record_memo


@pytest.mark.parametrize("other", ["validator", "contract"])
def test_a_pass_counts_only_for_the_same_validator_and_contract(checks, monkeypatch, other):
    check(record())
    if other == "validator":
        validation._validator.cache_clear()
    else:
        monkeypatch.setattr(validation, "SCHEMA_DIGEST", "sha256:" + "a" * 64)
    check(record())
    check(record())
    assert checks["Recorder"] == 2


def test_a_record_that_has_no_exact_bytes_is_checked_every_time(checks):
    value = _four_targets()
    free_json(value["records"])["opaque"] = "\ud800"  # valid for the schema, not for UTF-8
    check(value, "PreparedCommit")
    check(value["records"])
    check(value["records"])
    assert checks["Recorder"] == 2


# Running out of stack is a refusal too


def nested(value, levels):
    for _ in range(levels):
        value = {"next": value}
    return value


def with_free_frames(free, call):
    """Run ``call`` with about ``free`` stack frames left before the recursion limit."""
    frame, used = sys._getframe(), 0
    while frame is not None:
        frame, used = frame.f_back, used + 1

    def dive(levels):
        return dive(levels - 1) if levels else call()

    return dive(sys.getrecursionlimit() - used - free)


def test_a_remembered_record_does_not_answer_near_the_recursion_limit(checks):
    value = record()
    # The deepest record the memo takes. Its full check needs about 200 frames.
    free_json(value)["deep"] = nested("x", validation._RECORD_DEPTH_LIMIT - 6)
    check(value)
    assert len(validation._record_memo) == 1

    def verdict(free, run=_candidate):
        return with_free_frames(free, lambda: _outcome(run, value, "Recorder"))

    assert verdict(700)[0] == "accepted" and checks["Recorder"] == 1  # room enough, remembered
    assert verdict(400)[0] == "accepted" and checks["Recorder"] == 2  # too close, checked again
    refused = verdict(120)
    assert refused[:2] == (ValidationError, "cannot validate Recorder against the installed contract")
    assert refused == verdict(120, _plain_validate)


def test_a_record_too_deep_for_the_reserved_stack_is_never_remembered(checks):
    value = _four_targets()
    free_json(value["records"])["deep"] = nested("x", 100)
    check(value, "PreparedCommit")
    check(value["records"])
    assert checks["Recorder"] == 1 and not validation._record_memo
    # 560 free frames pass the headroom test and are still too few for this one.
    verdicts = [with_free_frames(560, lambda run=run: _outcome(run, value["records"], "Recorder"))
                for run in (_candidate, _plain_validate)]
    assert verdicts[0] == verdicts[1] and verdicts[0][0] is ValidationError


def test_the_deepest_remembered_record_fits_the_reserved_stack_with_room_to_spare():
    value = record()
    free_json(value)["deep"] = nested("x", validation._RECORD_DEPTH_LIMIT - 6)
    assert validation._nests_within(value, validation._RECORD_DEPTH_LIMIT)
    assert not validation._nests_within(value, validation._RECORD_DEPTH_LIMIT - 1)
    assert with_free_frames(300, lambda: _outcome(_plain_validate, value, "Recorder"))[0] == "accepted"


# A commit counts for its records only while the schema says they are a Recorder


def test_the_installed_schema_types_prepared_records_as_exactly_a_recorder():
    assert validation._prepared_records_are_a_recorder(), (
        "PreparedCommit.records is no longer exactly a Recorder. Records now get their own full "
        "check again, which is safe but slow. Review _prepared_records_are_a_recorder."
    )


def loosen(prepared, how):
    if how == "own definition of the same name":
        prepared.update({"$id": "https://astrid.haus/other.json", "$defs": {"Recorder": {"type": "object"}}})
        for name in prepared["properties"]:
            prepared["properties"][name] = {} if name != "records" else {"$ref": "#/$defs/Recorder"}
    else:
        prepared["properties"]["records"] = {
            "any object": {"type": "object"},
            "anything": True,
            "a Recorder or any object": {"anyOf": [{"$ref": "#/$defs/Recorder"}, {"type": "object"}]},
            "another definition": {"$ref": "#/$defs/JSON"},
        }[how]


@pytest.mark.parametrize("how", ["any object", "anything", "a Recorder or any object",
                                 "another definition", "own definition of the same name"])
def test_a_looser_schema_for_prepared_records_counts_for_nothing(tmp_path, monkeypatch, how):
    name = "schemas/timeline-commit-bundle.json"
    bundle = json.loads(files("runtime_protocol").joinpath(name).read_text(encoding="utf-8"))
    loosen(bundle["resources"][bundle["root"]]["$defs"]["PreparedCommit"], how)
    (tmp_path / "schemas").mkdir()
    (tmp_path / name).write_text(json.dumps(bundle), encoding="utf-8")
    monkeypatch.setattr(validation, "files", lambda _package: tmp_path)
    for cached in ("_schema_resources", "_validator"):
        monkeypatch.setattr(validation, cached, cache(getattr(validation, cached).__wrapped__))

    value = _four_targets()
    value["records"]["commands"][0]["ordinal"] = "not a number"
    check(value, "PreparedCommit")  # this schema lets the bad record through
    with pytest.raises(ValidationError, match="invalid Recorder"):
        check(value["records"])


# What the memo holds


def test_an_edit_with_hundreds_of_commands_keeps_its_own_record(checks):
    validation._document_memo.clear()
    value = _four_targets()
    document = value["canonical_document"]
    check(value, "PreparedCommit")
    for _side in ("original", "landing"):
        check(copy.deepcopy(value["records"]))
        for command in range(300):
            document["parent_revision"]["revision_id"] = f"after command {command}"
            check(document, "CanonicalDocument")
    assert len(validation._document_memo) == validation._DOCUMENT_MEMO_LIMIT  # these did overflow
    assert not checks["Recorder"]


def test_the_memo_is_bounded_and_keeps_fingerprints_only(checks):
    documents, value = list(validation._document_memo), record()
    for number in range(validation._RECORD_MEMO_LIMIT + 5):
        value["label"] = f"edit {number}"
        check(value)
    assert len(validation._record_memo) == validation._RECORD_MEMO_LIMIT
    assert all(contract == validation.SCHEMA_DIGEST and type(fingerprint) is bytes and len(fingerprint) == 32
               for contract, fingerprint in validation._record_memo)
    assert list(validation._document_memo) == documents


# Damage under an open Runtime


def change_one_byte(value):
    value["commands"][0]["command"]["args"]["changes"][0]["value"]["org.example.timeline"]["note"] = "openinh"


def look_alike(value):
    value["commands"][0]["ordinal"] = False


def lose_a_field(value):
    del value["commands"][0]["writes"]


DAMAGE = [change_one_byte, look_alike, lose_a_field]


@pytest.mark.parametrize("damage", DAMAGE)
@pytest.mark.parametrize("part", ["original", "landing", "prepared", "whole proof"])
def test_history_damaged_under_an_open_runtime_is_refused_everywhere(service, part, damage):  # noqa: F811
    project = service.test_project
    sequential._provider_with_capture(service)
    first = commit(service, auth.body(service))["receipt"]["receipt_id"]
    following = auth.body(service)
    following["commands"][0]["args"]["changes"][0].update(
        before={"state": "present", "value": {"org.example.timeline": {"note": "opening"}}},
        value={"org.example.timeline": {"note": "second"}})
    following["steps"][0]["patch"] = copy.deepcopy(following["commands"][0]["args"]["changes"])

    def history():
        return service.list_timeline_commits(project, "main", authorize=lambda: None)

    def head():
        return service.get_timeline_verified_head(project, "main", authorize=lambda: None)

    def next_save():
        return commit(service, following, key="next")

    with closing(sqlite3.connect(service.store.db_path, isolation_level=None)) as other:
        def stored(text=None):
            if text is not None:
                from tests.history_forgery import forge_history_row
                forge_history_row(other, "UPDATE timeline_commit_history SET metadata_json=? WHERE publication_id=?",
                                  (text, first))
            return other.execute("SELECT metadata_json FROM timeline_commit_history WHERE publication_id=?",
                                 (first,)).fetchone()[0]

        healthy, page, verified = stored(), history(), head()  # this record has now passed
        metadata = json.loads(healthy)
        proof = metadata["_sequential_execution"]
        copies = {"original": proof["capture"]["original"], "landing": proof["capture"]["landing"],
                  "prepared": proof["prepared"]}
        for name, holder in copies.items():
            if part in (name, "whole proof"):
                damage(holder["records"])
        if part in ("prepared", "whole proof"):
            proof["capture"]["prepared_digest"] = validation.digest(proof["prepared"])
        stored(canonical_json(metadata))

        before = rows(service)
        for attempt in (history, head, next_save):
            with pytest.raises(ProtocolError, match="accepted commit record is corrupt"):
                attempt()
        assert rows(service) == before

        stored(healthy)
    assert history() == page and head() == verified
    assert next_save()["data"]["status"] == "accepted"


@pytest.mark.parametrize("damage", DAMAGE)
@pytest.mark.parametrize("sides", [("original",), ("landing",), ("original", "landing")])
def test_an_edit_whose_record_passed_before_is_refused_once_damaged(service, sides, damage):  # noqa: F811
    preview = auth.body(service)
    submitted = copy.deepcopy(preview)
    preview["dry_run"] = True

    def provide(mutate):
        def execute(context, port):
            prepared = auth.candidate(context, port)
            capture = sequential._capture(context, port, prepared)
            mutate(capture)
            port.capture_sequential_execution(capture)
            return port.preview(prepared) if context["request"].get("dry_run") else port.accept(prepared)

        service.test_provider.action = execute

    provide(lambda capture: None)
    assert commit(service, preview)["data"]["status"] == "preview"  # the healthy record has passed
    before = rows(service)
    provide(lambda capture: [damage(capture[side]["records"]) for side in sides])
    with pytest.raises(RuntimeErrorBase) as refused:
        commit(service, submitted)
    assert refused.value.status < 500
    assert rows(service) == before
    provide(lambda capture: None)
    assert commit(service, submitted)["data"]["status"] == "accepted"
