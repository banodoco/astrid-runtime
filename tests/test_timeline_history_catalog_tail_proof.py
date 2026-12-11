"""Exercise cached history across real HTTP catalog tails and another append."""

import pytest
from test_timeline_catalog_history_integration import film, _start_door, open_client, cycle

pytestmark = pytest.mark.integration


def test_renamed_archived_recovered_tail_keeps_history_and_allows_append(
    film, astrid_importable, tmp_path, monkeypatch,
):
    from astrid.sdk.timeline.sync import TimelineSession

    monkeypatch.setenv("ASTRID_RUNTIME_DATA_ROOT", str(tmp_path / "client-data"))
    fixture = film.fixture
    world = _start_door(film, tmp_path)
    try:
        with open_client(world) as client:
            session = TimelineSession.open(fixture.project_id, fixture.timeline_id, client=client,
                                           outbox_path=tmp_path / "tail-outbox.json")
            session.move("parent/clip:music-bed", 1, idempotency_key="tail-first")
            history = client.timelines.history(fixture.project_id, fixture.timeline_id, limit=100)
            assert history.ok, history.as_dict()
            renamed = client.timelines.rename(fixture.project_id, fixture.timeline_id,
                                               "Proof renamed", idempotency_key="tail-rename")
            assert renamed.ok, renamed.as_dict()
            after_rename = client.timelines.history(fixture.project_id, fixture.timeline_id, limit=100)
            assert after_rename.ok, after_rename.as_dict()
            assert after_rename.data == history.data
            cycle(client, fixture)
            after_recover = client.timelines.history(fixture.project_id, fixture.timeline_id, limit=100)
            assert after_recover.ok, after_recover.as_dict()
            assert after_recover.data == history.data
            session.move("parent/clip:music-bed", 0, idempotency_key="tail-after-recover")
            appended = client.timelines.history(fixture.project_id, fixture.timeline_id, limit=100)
            assert appended.ok, appended.as_dict()
            assert appended.data["items"][:-1] == history.data["items"]
            assert appended.data["head"] != history.data["head"]
    finally:
        world.stop()
