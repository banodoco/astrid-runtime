"""Persistent history prefix semantics and real append work counts."""

import pytest
from test_timeline_commit_cost import Film, film
from runtime_protocol import timeline_commit_store as store_module


@pytest.mark.parametrize("count", [0, 1, 31, 32, 33, 63, 64, 65, 300, 1024, 1025])
def test_event_prefix_snapshots_index_and_slice_like_list(count):
    sequence = store_module._EventPrefix()
    expected = []
    snapshots = []
    for number in range(count):
        if number in (0, 31, 32, 63, 64, 299, 1023):
            snapshots.append((sequence, expected[:]))
        value = {"id": number, "event_hash": str(number)}
        sequence = sequence.append(value)
        expected.append(value)
    assert len(sequence) == len(expected)
    assert list(sequence) == expected
    for bounds in (slice(None), slice(1, -1), slice(None, None, -1),
                   slice(-70, -2, 3), slice(50, 5), slice(-1, None, -2)):
        assert list(sequence[bounds]) == expected[bounds]
    if expected:
        assert sequence[-1] == expected[-1]
        assert sequence[0] == expected[0]
    with pytest.raises(IndexError):
        _ = sequence[count]
    for saved, old in snapshots:
        assert list(saved) == old


@pytest.mark.parametrize("length", [3, 30, 300])
def test_event_append_does_not_copy_the_old_prefix(film, monkeypatch, length):
    subject = Film(film.fixture.duplicate_root, film.fixture)
    try:
        subject.grow(length)
        subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)
        counts = []
        node = store_module._event_vector_node

        def counted(items):
            counts.append(len(items))
            return node(items)

        monkeypatch.setattr(store_module, "_event_vector_node", counted)
        subject.edit()
        subject.service.list_timeline_commits_isolated(
            subject.project, subject.timeline, limit=2, authorize=lambda: None)
        print("EVENT_VECTOR_NODE_REFERENCES", length, sum(counts), counts)
        # For this 3–300-entry corpus, each append copies at most one 32-slot
        # leaf and one 32-slot branch, not the complete prior event prefix.
        assert counts and sum(counts) <= 64
    finally:
        subject.service.close()


def test_event_prefix_captures_immutable_event_values():
    value = {"id": 1, "event_hash": "original"}
    prefix = store_module._EventPrefix().append(value)
    value["event_hash"] = "mutated"
    assert prefix[0]["event_hash"] == "original"
    with pytest.raises(TypeError):
        prefix[0]["event_hash"] = "mutated"


def test_event_prefix_at_large_radix_boundaries():
    sequence = store_module._EventPrefix()
    saved = {}
    for number in range(33000):
        if number in (31, 32, 33, 1023, 1024, 1025, 32767, 32768, 32769):
            saved[number] = sequence
        sequence = sequence.append({"id": number})
    for size, snapshot in saved.items():
        assert len(snapshot) == size
        assert snapshot[-1]["id"] == size - 1
        assert [row["id"] for row in snapshot[-1:-8:-2]] == list(range(size - 1, size - 8, -2))
        with pytest.raises(IndexError):
            _ = snapshot[size]
    assert sequence[-1]["id"] == 32999
