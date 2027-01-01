"""CC-23: paging immutable parent history is one bounded, payload-free index read.

The six-second editor poll reaches
``RuntimeService.list_project_parent_composition_revisions`` with ``limit=1``.
These controls pin the cost and the exact page semantics of that read:

* a SQLite authorizer denies every read of ``payload_json`` and
  ``commit_manifest_json`` while a full cursor walk still succeeds, so no page
  can materialize revision bytes;
* the captured statement still resolves to the additive covering index with no
  temporary B-tree for the ordering;
* every page equals the previous in-process keyset implementation byte for
  byte, including the tie case of equal ``created_at`` timestamps;
* the optional index layer is separately versioned, installs only on exact
  U33, keeps the pinned U33 fingerprint, and fails closed when altered.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing

import pytest

from runtime_protocol.backup import create_backup, restore_backup, verify_backup
from runtime_protocol.errors import InvalidRequestError, NotFoundError, RealmAdmissionError, ValidationError
from runtime_protocol.history_guards import history_guard_manifest, prepare_history_guard_rollback
from runtime_protocol.service import RuntimeService, _page_cursor, _page_rows
from runtime_protocol.store import RealmStore
from runtime_protocol.timeline_catalog import (
    REVISION_PAGE_INDEX_FINGERPRINT,
    REVISION_PAGE_INDEX_NAME,
    REVISION_PAGE_INDEX_SQL,
    RevisionPageIndexManifestError,
    install_revision_page_index,
    remove_revision_page_index,
    revision_page_index_manifest,
)
from runtime_protocol.upgrade import inspect_canonical_schema, inspect_realm_schema, upgrade_realm
from runtime_protocol.util import canonical_json
from runtime_protocol.v33_manifest import canonical_manifest
from test_runtime_upgrade import _canonical_fixture, _legacy_realm

# The pinned v33 fingerprint of the merged schema: U33 with the owner relation, with the verified
# additive index layer ignored, so installing or removing that layer never moves this value.
U33_FINGERPRINT = "44b8048f8eb4e71707aa64bafc4f01d28636737bfa672369b1f35dfb69081a7d"
REVISION_COUNT = 32
PAYLOAD_PADDING_BYTES = 64 * 1024
# Every revision shares one timestamp: the secondary id key must carry the page.
STAMP = "2026-01-01T00:00:00Z"
PROJECT_ID = "realm-page-project"
TIMELINE_ID = "main"
PROJECTION = "SELECT id, project_id, timeline_id, content_digest, created_at FROM parent_composition_revisions"


def _payload(index):
    return {"name": f"Revision {index}", "occurrences": [], "config": {"padding": "p" * PAYLOAD_PADDING_BYTES}}


def _rows():
    rows = []
    for index in range(REVISION_COUNT):
        payload = _payload(index)
        manifest = {"documents": [], "note": "m" * 512}
        rows.append((
            f"rev-{index:02d}", PROJECT_ID, TIMELINE_ID, canonical_json(payload),
            "sha256:" + hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest(),
            canonical_json(manifest), STAMP,
        ))
    return rows


def seed_history(connection):
    """Write the synthetic history with a caller-owned connection."""
    realm_id = connection.execute("SELECT id FROM realm").fetchone()[0]
    connection.execute(
        "INSERT INTO projects(id, realm_id, slug, name, metadata_json, version, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
        (PROJECT_ID, realm_id, "realm-page-project", "Realm page project", "{}", STAMP, STAMP),
    )
    connection.execute(
        "INSERT INTO timelines(id, project_id, version, name, created_at) VALUES (?, ?, 1, ?, ?)",
        (TIMELINE_ID, PROJECT_ID, "Main timeline", STAMP),
    )
    rows = _rows()
    connection.executemany(
        "INSERT INTO parent_composition_revisions(id, project_id, timeline_id, payload_json, content_digest, "
        "commit_manifest_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    connection.execute(
        "INSERT INTO parent_composition_heads(timeline_id, project_id, revision_id, publication_id, updated_at) "
        "VALUES (?, ?, ?, NULL, ?)",
        (TIMELINE_ID, PROJECT_ID, rows[-1][0], STAMP),
    )
    return rows


def expected_order():
    return [f"rev-{index:02d}" for index in reversed(range(REVISION_COUNT))]


def python_page(rows, cursor, limit):
    """The pre-change in-process page, kept as the exact oracle."""
    return _page_rows(
        rows,
        scope=f"parent-composition-history:{PROJECT_ID}:{TIMELINE_ID}",
        cursor=cursor,
        limit=limit,
        key_fn=lambda row: (row["created_at"], row["id"]),
        resource_fn=lambda row: {
            "revision_id": row["id"],
            "project_id": row["project_id"],
            "timeline_id": row["timeline_id"],
            "content_digest": row["content_digest"],
            "created_at": row["created_at"],
            "is_current_head": row["id"] == f"rev-{REVISION_COUNT - 1:02d}",
        },
        skip_after=lambda key, after: key >= after,
    )


@pytest.fixture
def realm(tmp_path):
    root = tmp_path / "realm"
    store = RealmStore.initialize(root)
    try:
        with store._transaction():
            seed_history(store.conn)
    finally:
        store.close()
    return root


@pytest.fixture
def service(realm):
    runtime = RuntimeService(realm, admission_timeout=120)
    try:
        yield runtime
    finally:
        runtime.close()


@pytest.fixture
def raw_rows(realm):
    connection = sqlite3.connect(f"file:{realm / 'realm.sqlite3'}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        return connection.execute(
            "SELECT * FROM parent_composition_revisions WHERE project_id=? AND timeline_id=? "
            "ORDER BY created_at DESC, id DESC",
            (PROJECT_ID, TIMELINE_ID),
        ).fetchall()
    finally:
        connection.close()


def walk(service, limit):
    pages, cursor = [], None
    while True:
        page = service.list_project_parent_composition_revisions(PROJECT_ID, TIMELINE_ID, cursor=cursor, limit=limit)
        pages.append(page)
        cursor = page["next_cursor"]
        if cursor is None:
            return pages


def test_page_costs_one_index_probe_and_never_reads_revision_bytes(service, raw_rows):
    """Paging succeeds under a payload/manifest read denial, and the page is tiny."""
    fixture_bytes = sum(len(row["payload_json"]) + len(row["commit_manifest_json"]) for row in raw_rows)
    assert fixture_bytes > 1024 * 1024

    denials, statements = [], []
    connection = service.store.conn

    def authorize(action, table, column, database, trigger):
        if action == sqlite3.SQLITE_READ and table == "parent_composition_revisions" and column in (
            "payload_json", "commit_manifest_json",
        ):
            denials.append((table, column))
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    connection.set_authorizer(authorize)
    connection.set_trace_callback(statements.append)
    try:
        pages = walk(service, 5)
        # The authorizer is armed, not merely unused: the old shape is refused.
        with pytest.raises(sqlite3.DatabaseError):
            connection.execute(
                "SELECT * FROM parent_composition_revisions WHERE project_id=? AND timeline_id=? "
                "ORDER BY created_at DESC, id DESC LIMIT 1",
                (PROJECT_ID, TIMELINE_ID),
            ).fetchall()
    finally:
        connection.set_trace_callback(None)
        connection.set_authorizer(None)

    assert denials and denials[0] == ("parent_composition_revisions", "payload_json")
    # 32 revisions at five rows per page is exactly seven bounded pages.
    assert [len(page["items"]) for page in pages] == [5, 5, 5, 5, 5, 5, 2]
    assert all(page["next_cursor"] for page in pages[:-1]) and pages[-1]["next_cursor"] is None
    seen = [item["revision_id"] for page in pages for item in page["items"]]
    assert seen == expected_order() and len(set(seen)) == REVISION_COUNT
    for page in pages:
        for item in page["items"]:
            assert set(item) == {"revision_id", "project_id", "timeline_id", "content_digest", "created_at", "is_current_head"}
        assert len(canonical_json(page).encode("utf-8")) < 4096
    assert [item["revision_id"] for item in pages[0]["items"] if item["is_current_head"]] == [seen[0]]

    # The read is the projected keyset statement, and it uses the covering
    # index for both the range and the ordering: no scan and no temp B-tree.
    # The trace callback hands back the statement with its literals, so the plan
    # below is exactly what the poll executes.
    reads = [sql for sql in statements if sql.startswith(PROJECTION)]
    assert len(reads) == len(pages)
    assert all("payload_json" not in sql and "commit_manifest_json" not in sql for sql in reads)
    assert "'rev-27'" in reads[1] and "LIMIT 6" in reads[1]
    plan = connection.execute("EXPLAIN QUERY PLAN " + reads[1]).fetchall()
    detail = " | ".join(str(row[3]) for row in plan)
    assert f"USING COVERING INDEX {REVISION_PAGE_INDEX_NAME}" in detail
    # The cursor bounds the index range itself; it is not a filter over skipped rows.
    assert "(created_at,id)<(?,?)" in detail
    assert "TEMP B-TREE" not in detail.upper() and "SCAN" not in detail.upper()
    head_plan = connection.execute("EXPLAIN QUERY PLAN " + reads[0]).fetchall()
    assert f"USING COVERING INDEX {REVISION_PAGE_INDEX_NAME}" in " | ".join(str(row[3]) for row in head_plan)


@pytest.mark.parametrize("limit", [1, 3, 5, 32, 33, 50, "3", 200])
def test_pages_equal_the_previous_in_process_keyset_limit_by_limit(service, raw_rows, limit):
    """Every page is byte-identical to the previous keyset implementation."""
    pages = walk(service, limit)
    cursor = None
    index = 0
    while True:
        expected = python_page(raw_rows, cursor, limit)
        actual = pages[index]
        assert json.dumps(actual, separators=(",", ":")) == json.dumps(expected, separators=(",", ":"))
        cursor = expected["next_cursor"]
        index += 1
        if cursor is None:
            break
    assert index == len(pages)
    seen = [item["revision_id"] for page in pages for item in page["items"]]
    assert seen == expected_order() and len(set(seen)) == REVISION_COUNT


@pytest.mark.parametrize("limit", [1, 2, 3, 4, 7])
def test_timestamp_ties_crossing_page_boundaries_neither_skip_nor_repeat(service, limit):
    """Ties of three straddle every page size, and a newer revision never disturbs an open walk."""
    connection = service.store.conn
    with service.store._transaction():
        connection.executemany(
            "INSERT INTO parent_composition_revisions(id, project_id, timeline_id, payload_json, content_digest, "
            "commit_manifest_json, created_at) VALUES (?, ?, ?, '{}', 'sha256:tie', NULL, ?)",
            # Descending ids per rising timestamp: id order alone would be wrong.
            [(f"tie-{9 - index}", PROJECT_ID, TIMELINE_ID, f"2026-02-0{index // 3 + 1}T00:00:00Z") for index in range(9)])
    query = ("SELECT * FROM parent_composition_revisions WHERE project_id=? AND timeline_id=? "
             "ORDER BY created_at DESC, id DESC")
    rows = connection.execute(query, (PROJECT_ID, TIMELINE_ID)).fetchall()
    expected = ["tie-3", "tie-2", "tie-1", "tie-6", "tie-5", "tie-4", "tie-9", "tie-8", "tie-7", *expected_order()]
    assert [row["id"] for row in rows] == expected

    seen, cursor = [], None
    while True:
        page = service.list_project_parent_composition_revisions(PROJECT_ID, TIMELINE_ID, cursor=cursor, limit=limit)
        assert page == python_page(rows, cursor, limit)
        seen += [item["revision_id"] for item in page["items"]]
        if cursor is None:
            with service.store._transaction():
                connection.execute(
                    "INSERT INTO parent_composition_revisions(id, project_id, timeline_id, payload_json, content_digest, "
                    "commit_manifest_json, created_at) VALUES ('newer', ?, ?, '{}', 'sha256:new', NULL, '2026-03-01T00:00:00Z')",
                    (PROJECT_ID, TIMELINE_ID))
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert seen == expected


def test_malformed_and_foreign_cursors_are_refused_without_a_page(service):
    scope = f"parent-composition-history:{PROJECT_ID}:{TIMELINE_ID}"
    with pytest.raises(InvalidRequestError, match="cursor does not belong to this collection"):
        service.list_project_parent_composition_revisions(PROJECT_ID, TIMELINE_ID, cursor=_page_cursor("other:scope", ("x", "y")))
    with pytest.raises(InvalidRequestError, match="cursor does not belong to this collection"):
        service.list_project_parent_composition_revisions(
            PROJECT_ID, TIMELINE_ID, cursor=_page_cursor(f"parent-composition-history:{PROJECT_ID}:other", ("x", "y"))
        )
    for malformed in ("!", "not-base64!", _page_cursor(scope, ("only-one",)), _page_cursor(scope, (1, 2)),
                      _page_cursor(scope, ("a", "b", "c")), _page_cursor(scope, ("\ud800", "x")),
                      _page_cursor(scope, ("x", "\udfff"))):
        with pytest.raises(InvalidRequestError):
            service.list_project_parent_composition_revisions(PROJECT_ID, TIMELINE_ID, cursor=malformed)
    for bad_limit in (0, -1, 201, True, "many"):
        with pytest.raises(InvalidRequestError):
            service.list_project_parent_composition_revisions(PROJECT_ID, TIMELINE_ID, limit=bad_limit)
    # An empty cursor is the head page, and an unknown timeline is still 404.
    assert service.list_project_parent_composition_revisions(PROJECT_ID, TIMELINE_ID, cursor="", limit=1) == \
        service.list_project_parent_composition_revisions(PROJECT_ID, TIMELINE_ID, limit=1)
    with pytest.raises(NotFoundError, match="timeline not found"):
        service.list_project_parent_composition_revisions(PROJECT_ID, "missing", limit=1)


def test_index_layer_is_separately_versioned_and_keeps_the_u33_fingerprint(tmp_path):
    root = tmp_path / "realm"
    store = RealmStore.initialize(root)
    try:
        connection = store.conn
        before = canonical_manifest(connection)
        assert before["fingerprint"] == U33_FINGERPRINT
        layer = revision_page_index_manifest(connection)
        assert layer == {"version": 1, "state": "installed", "fingerprint": REVISION_PAGE_INDEX_FINGERPRINT}
        assert connection.execute(
            "SELECT sql FROM main.sqlite_master WHERE type='index' AND name=?", (REVISION_PAGE_INDEX_NAME,)
        ).fetchone()[0] == REVISION_PAGE_INDEX_SQL[REVISION_PAGE_INDEX_NAME]
        # Idempotent install and removal, each only on exact U33.
        with pytest.raises(ValidationError, match="caller-owned transaction"):
            install_revision_page_index(connection)
        with store._transaction():
            assert install_revision_page_index(connection) is False
            assert canonical_manifest(connection) == before
            assert remove_revision_page_index(connection) is True
            assert not remove_revision_page_index(connection)
            assert revision_page_index_manifest(connection) == {"version": 0, "state": "absent", "fingerprint": None}
            assert canonical_manifest(connection) == before
            assert install_revision_page_index(connection) is True
            assert install_revision_page_index(connection) is False
        assert canonical_manifest(connection) == before
        assert history_guard_manifest(connection)["version"] == 1
    finally:
        store.close()
    reopened = RealmStore(root, admission_timeout=120)
    try:
        assert reopened.admission_report["checks"]["revision_page_index"]["version"] == 1
        assert canonical_manifest(reopened.conn)["fingerprint"] == U33_FINGERPRINT
        rows = reopened.conn.execute(
            "SELECT id FROM parent_composition_revisions ORDER BY id").fetchall()
        assert [row[0] for row in rows] == []
    finally:
        reopened.close()


def _install_layer_by_hand(root):
    """Add the exact U33 layer to a layout whose own admission never would."""
    with sqlite3.connect(root / "realm.sqlite3") as connection:
        connection.execute(
            f"CREATE INDEX {REVISION_PAGE_INDEX_NAME} ON parent_composition_revisions"
            "(project_id, timeline_id, created_at DESC, id DESC, content_digest)"
        )


@pytest.mark.parametrize("version", [24, 31])
def test_historical_canonical_family_refuses_the_u33_index_layer(tmp_path, version):
    """The layer is U33-only: no earlier family carries or ignores it."""
    root = tmp_path / f"realm-{version}"
    realm_id = _canonical_fixture(root, version)
    assert inspect_canonical_schema(root, expected_realm_id=realm_id)["version"] == version

    _install_layer_by_hand(root)
    with pytest.raises(ValidationError, match=f"unsupported canonical v{version} manifest"):
        inspect_canonical_schema(root)


def test_immediate_v32_predecessor_refuses_the_u33_index_layer():
    """TL32 is the closest predecessor and still keeps the layer out."""
    from test_v33_manifest import database

    connection = database("TL32")
    try:
        assert canonical_manifest(connection)["kind"] == "TL32"
        assert revision_page_index_manifest(connection) == {"version": 0, "state": "absent", "fingerprint": None}
        connection.execute(
            f"CREATE INDEX {REVISION_PAGE_INDEX_NAME} ON parent_composition_revisions"
            "(project_id, timeline_id, created_at DESC, id DESC, content_digest)"
        )
        with pytest.raises(ValidationError, match="unsupported canonical v32 manifest"):
            canonical_manifest(connection)
    finally:
        connection.close()


def test_legacy_v23_layout_refuses_the_u33_index_layer(tmp_path):
    """A pre-canonical realm is refused for the extra layer, and never upgraded."""
    root = tmp_path / "realm"
    realm_id = _legacy_realm(root)
    assert inspect_realm_schema(root, expected_realm_id=realm_id)["version"] == 23

    _install_layer_by_hand(root)
    with pytest.raises(ValidationError, match="unsupported legacy v23 manifest"):
        inspect_realm_schema(root)
    with pytest.raises(ValidationError, match="unsupported legacy v23 manifest"):
        upgrade_realm(root, timeout_seconds=30, confirmation=f"UPGRADE {realm_id}",
                      retain_backup=True, archive_root=tmp_path / "backups")


def test_altered_or_unknown_index_definitions_fail_closed(tmp_path):
    root = tmp_path / "realm"
    store = RealmStore.initialize(root)
    try:
        connection = store.conn
        before = canonical_manifest(connection)
        with store._transaction():
            connection.execute(f"DROP INDEX main.{REVISION_PAGE_INDEX_NAME}")
            connection.execute(
                f"CREATE INDEX {REVISION_PAGE_INDEX_NAME} ON parent_composition_revisions(project_id, timeline_id)"
            )
        assert connection.execute(
            "SELECT sql FROM main.sqlite_master WHERE type='index' AND name=?", (REVISION_PAGE_INDEX_NAME,)
        ).fetchone()[0] != REVISION_PAGE_INDEX_SQL[REVISION_PAGE_INDEX_NAME]
        with pytest.raises(RevisionPageIndexManifestError, match="altered or unexpected object"):
            revision_page_index_manifest(connection)
        with pytest.raises(ValidationError):
            canonical_manifest(connection)
        # Neither admission nor rollback repairs an altered layer.
        with store._transaction():
            with pytest.raises(RevisionPageIndexManifestError):
                install_revision_page_index(connection)
            with pytest.raises(RevisionPageIndexManifestError):
                remove_revision_page_index(connection)
    finally:
        store.close()
    database = root / "realm.sqlite3"
    before_bytes = database.read_bytes()
    with pytest.raises(RealmAdmissionError, match="revision_page_index"):
        RealmStore(root, admission_timeout=120)
    assert database.read_bytes() == before_bytes

    # An unknown extra index is not an additive layer and is refused too.
    store = RealmStore.initialize(tmp_path / "other")
    try:
        with store._transaction():
            store.conn.execute("CREATE INDEX unexpected_page_index ON parent_composition_revisions(project_id)")
        with pytest.raises(ValidationError, match="unsupported canonical v33 manifest"):
            canonical_manifest(store.conn)
    finally:
        store.close()


def test_existing_realm_without_the_layer_admits_it_once_without_data_change(tmp_path):
    root = tmp_path / "realm"
    store = RealmStore.initialize(root)
    try:
        with store._transaction():
            seed_history(store.conn)
            assert remove_revision_page_index(store.conn)
        rows = [tuple(row) for row in store.conn.execute(
            "SELECT * FROM parent_composition_revisions ORDER BY id")]
        history = [tuple(row) for row in store.conn.execute(
            "SELECT * FROM timeline_commit_history ORDER BY publication_id")]
    finally:
        store.close()
    assert inspect_canonical_schema(root)["fingerprint"] == U33_FINGERPRINT

    for _ in range(2):
        with closing(RealmStore(root, admission_timeout=120)) as reopened:
            assert reopened.admission_report["checks"]["revision_page_index"]["version"] == 1
            assert revision_page_index_manifest(reopened.conn)["version"] == 1
            assert canonical_manifest(reopened.conn)["fingerprint"] == U33_FINGERPRINT
            assert [tuple(row) for row in reopened.conn.execute(
                "SELECT * FROM parent_composition_revisions ORDER BY id")] == rows
            assert [tuple(row) for row in reopened.conn.execute(
                "SELECT * FROM timeline_commit_history ORDER BY publication_id")] == history
    with closing(RuntimeService(root, admission_timeout=120)) as runtime:
        assert [item["revision_id"] for item in runtime.list_project_parent_composition_revisions(
            PROJECT_ID, TIMELINE_ID, limit=2)["items"]] == expected_order()[:2]


def test_backup_and_rollback_images_drop_only_the_additive_layer(tmp_path):
    root = tmp_path / "realm"
    store = RealmStore.initialize(root, realm_id="realm-page-backup")
    try:
        with store._transaction():
            seed_history(store.conn)
        manifest = canonical_manifest(store.conn)
        rows = [tuple(row) for row in store.conn.execute(
            "SELECT * FROM parent_composition_revisions ORDER BY id")]
        backup = tmp_path / "backup"
        key = b"revision-page-index-backup-proof-key" * 2
        create_backup(store, backup, key=key)
        assert verify_backup(backup, key=key)["manifest"]["schema"]["version"] == 33
        # The live realm keeps both additive layers and its rows.
        assert revision_page_index_manifest(store.conn)["version"] == 1
        assert history_guard_manifest(store.conn)["version"] == 1
        assert [tuple(row) for row in store.conn.execute(
            "SELECT * FROM parent_composition_revisions ORDER BY id")] == rows
        # Immutable: an ordinary open may leave WAL sidecars that the restore rightly refuses.
        with closing(sqlite3.connect(f"file:{backup / 'realm.sqlite3'}?immutable=1", uri=True)) as copy:
            assert revision_page_index_manifest(copy)["version"] == 0
            assert history_guard_manifest(copy)["version"] == 0
            assert canonical_manifest(copy) == manifest
            assert [tuple(row) for row in copy.execute(
                "SELECT * FROM parent_composition_revisions ORDER BY id")] == rows
    finally:
        store.close()

    restored = tmp_path / "restored"
    restore_backup(backup, restored, key=key)
    with closing(sqlite3.connect(restored / "realm.sqlite3")) as copy:
        assert revision_page_index_manifest(copy)["version"] == 0
        assert canonical_manifest(copy)["fingerprint"] == manifest["fingerprint"]
    with closing(RealmStore(restored, admission_timeout=120)) as reopened:
        assert revision_page_index_manifest(reopened.conn)["version"] == 1
        assert [tuple(row) for row in reopened.conn.execute(
            "SELECT * FROM parent_composition_revisions ORDER BY id")] == rows

    # Explicit stopped-realm rollback removes the additive index with the guards,
    # is idempotent, and never rewrites accepted history.
    rolled_back = tmp_path / "rolled-back"
    RealmStore.initialize(rolled_back, realm_id="realm-page-rollback").close()
    with closing(sqlite3.connect(rolled_back / "realm.sqlite3")) as connection, connection:
        seed_history(connection)
    identity = inspect_canonical_schema(rolled_back)
    confirmation = f"REMOVE HISTORY GUARDS {identity['realm_id']}"
    result = prepare_history_guard_rollback(rolled_back, confirmation=confirmation)
    assert result["changed"] is True and result["revision_page_index_layer"] == 0
    assert prepare_history_guard_rollback(rolled_back, confirmation=confirmation)["changed"] is False
    with closing(sqlite3.connect(rolled_back / "realm.sqlite3")) as copy:
        assert revision_page_index_manifest(copy)["version"] == 0
        assert history_guard_manifest(copy)["version"] == 0
        assert canonical_manifest(copy)["fingerprint"] == U33_FINGERPRINT
        assert [tuple(row) for row in copy.execute(
            "SELECT * FROM parent_composition_revisions ORDER BY id")] == rows
    with closing(RealmStore(rolled_back, admission_timeout=120)) as reopened:
        assert revision_page_index_manifest(reopened.conn)["version"] == 1
        assert [row[0] for row in reopened.conn.execute(
            "SELECT id FROM parent_composition_revisions ORDER BY id")] == sorted(row[0] for row in rows)


def test_missing_layer_requires_owning_admission(tmp_path):
    """A missing additive index layer is installed by owning admission, not by a reader."""
    root = tmp_path / "realm"
    store = RealmStore.initialize(root)
    try:
        with store._transaction():
            seed_history(store.conn)
            assert remove_revision_page_index(store.conn)
    finally:
        store.close()
    with pytest.raises(RealmAdmissionError, match="owning admission"):
        RealmStore(root, acquire_owner=False)
    with closing(RuntimeService(root, admission_timeout=120)) as runtime:
        assert revision_page_index_manifest(runtime.store.conn)["version"] == 1
        assert runtime.store.admission_report["checks"]["revision_page_index"]["version"] == 1
        page = runtime.list_project_parent_composition_revisions(PROJECT_ID, TIMELINE_ID, limit=1)
        assert [item["revision_id"] for item in page["items"]] == ["rev-31"]
