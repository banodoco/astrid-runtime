from __future__ import annotations

import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from runtime_protocol.daemon import RuntimeDaemon
from runtime_protocol.errors import ConflictError, ValidationError
from runtime_protocol.service import RuntimeService
from runtime_protocol.store import RealmStore

TOUR = {'version': 1, 'outcome': 'started', 'step': 'welcome', 'at': '2026-10-21T00:00:00Z'}


@pytest.fixture
def service(tmp_path):
    root = tmp_path / 'realm'
    RealmStore.initialize(root).close()
    value = RuntimeService(root)
    yield value
    value.close()


def write(service, actor='alice', content=TOUR, version=0, idem='k1', key='editor-tour'):
    return service.update_app_state(key, content, version, idem, identity={'actor': actor})


def read(service, actor='alice', key='editor-tour'):
    return service.get_app_state(key, identity={'actor': actor})


def test_absent_read_is_empty_and_writes_nothing(service):
    before = service.store.conn.execute('SELECT COUNT(*) FROM command_idempotency').fetchone()[0]
    assert read(service) == {'scope': 'user', 'actor_id': 'alice', 'key': 'editor-tour', 'content': None,
                             'version': 0, 'created_at': None, 'updated_at': None}
    assert service.store.conn.execute('SELECT COUNT(*) FROM user_app_state').fetchone()[0] == 0
    assert service.store.conn.execute('SELECT COUNT(*) FROM command_idempotency').fetchone()[0] == before


def test_create_read_update_with_version_check(service):
    created = write(service)
    assert created['receipt'] is None and created['data']['version'] == 1
    assert read(service)['content'] == TOUR
    done = {**TOUR, 'outcome': 'completed', 'step': 'finale'}
    with pytest.raises(ConflictError):
        write(service, content=done, version=0, idem='stale-create')
    with pytest.raises(ConflictError):
        write(service, content=done, version=5, idem='future')
    updated = write(service, content=done, version=1, idem='k2')
    assert updated['data']['version'] == 2 and updated['data']['content'] == done
    with pytest.raises(ConflictError):
        write(service, content=TOUR, version=1, idem='stale-update')
    assert read(service)['content'] == done


def test_same_idempotency_key_replays_after_version_moves(service):
    first = write(service)
    write(service, content={**TOUR, 'outcome': 'completed'}, version=1, idem='k2')
    assert write(service) == first
    with pytest.raises(Exception):
        write(service, content={'other': True}, idem='k1')


def test_keys_are_independent_and_actors_are_isolated(service):
    write(service)
    write(service, key='other-key', content={'x': 1}, idem='o')
    assert read(service, key='other-key')['content'] == {'x': 1}
    assert read(service, actor='bob')['version'] == 0 and read(service, actor='bob')['content'] is None
    write(service, actor='bob', content={'bob': True}, idem='b')
    assert read(service)['content'] == TOUR
    assert read(service, actor='bob')['content'] == {'bob': True}
    with pytest.raises(ConflictError):
        write(service, actor='bob', version=0, idem='b2')


@pytest.mark.parametrize('key', ['', 'Upper', '-lead', 'a/b', 'a b', 'x' * 65, '.hidden'])
def test_bad_keys_rejected(service, key):
    with pytest.raises(ValidationError):
        read(service, key=key)
    with pytest.raises(ValidationError):
        write(service, key=key)


@pytest.mark.parametrize('content', ['text', 3, None, ['a'], True])
def test_content_must_be_an_object(service, content):
    with pytest.raises(ValidationError):
        write(service, content=content)


def test_oversize_content_rejected_and_boundary_accepted(service):
    with pytest.raises(ValidationError):
        write(service, content={'blob': 'x' * RuntimeService.APP_STATE_MAX_BYTES})
    assert service.store.conn.execute('SELECT COUNT(*) FROM user_app_state').fetchone()[0] == 0
    write(service, content={'blob': 'x' * (RuntimeService.APP_STATE_MAX_BYTES - 20)})


@pytest.mark.parametrize('version', [-1, True, '0', 1.5, None])
def test_expected_version_validation(service, version):
    with pytest.raises(ValidationError):
        write(service, version=version)


def test_actor_is_required(service):
    with pytest.raises(Exception):
        service.get_app_state('editor-tour', identity={})
    with pytest.raises(Exception):
        service.update_app_state('editor-tour', TOUR, 0, 'k', identity=None)


def request(daemon, token, method, route, body=None, key=None):
    raw = None if body is None else json.dumps(body).encode()
    headers = {'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'}
    if key:
        headers['Idempotency-Key'] = key
    req = Request(daemon.endpoint + route, data=raw, method=method, headers=headers)
    try:
        with urlopen(req) as response:
            return response.status, json.loads(response.read() or b'null')
    except HTTPError as error:
        return error.code, json.loads(error.read() or b'null')


def test_http_owner_comes_from_bearer_identity(tmp_path):
    root = tmp_path / 'realm'
    RealmStore.initialize(root).close()
    daemon = RuntimeDaemon(root, support_root=tmp_path / 'support').start()
    try:
        alice, _ = daemon.credentials.provision('alice', ['projects:read', 'projects:write'])
        bob, _ = daemon.credentials.provision('bob', ['projects:read', 'projects:write'])
        readonly, _ = daemon.credentials.provision('reader', ['projects:read'])
        route = '/v1/app-state/user/editor-tour'
        assert request(daemon, alice, 'GET', route)[1]['version'] == 0
        status, result = request(daemon, alice, 'PUT', route, {'content': TOUR, 'expected_version': 0}, 'a1')
        assert status == 200 and result['receipt'] is None and result['data']['actor_id'] == 'alice'
        assert request(daemon, alice, 'GET', route)[1]['content'] == TOUR
        assert request(daemon, bob, 'GET', route)[1]['content'] is None
        assert request(daemon, bob, 'PUT', route, {'content': {'b': 1}, 'expected_version': 1}, 'b1')[0] == 409
        assert request(daemon, bob, 'PUT', route, {'content': {'b': 1}, 'expected_version': 0}, 'b2')[0] == 200
        assert request(daemon, alice, 'GET', route)[1]['content'] == TOUR
        for field in ['actor_id', 'owner', 'scope']:
            assert request(daemon, alice, 'PUT', route, {'content': TOUR, 'expected_version': 1, field: 'bob'}, 'x')[0] == 400
        assert request(daemon, alice, 'PUT', route, {'content': TOUR, 'expected_version': 1})[0] == 400
        assert request(daemon, alice, 'GET', route + '?actor_id=bob')[0] in (400, 422)
        assert request(daemon, readonly, 'PUT', route, {'content': TOUR, 'expected_version': 1}, 'r')[0] == 401
        assert request(daemon, readonly, 'GET', route)[0] == 200
        assert request(daemon, alice, 'GET', '/v1/app-state/user/Bad_Key')[0] == 422
        big = {'content': {'blob': 'x' * 20000}, 'expected_version': 1}
        assert request(daemon, alice, 'PUT', route, big, 'big')[0] == 422
        assert request(daemon, alice, 'PUT', route, {'content': 'text', 'expected_version': 1}, 'txt')[0] == 422
    finally:
        daemon.stop()


def test_generated_python_client_round_trip(tmp_path):
    from astrid_runtime_client import WorkspaceClient
    root = tmp_path / 'realm'
    RealmStore.initialize(root).close()
    daemon = RuntimeDaemon(root, support_root=tmp_path / 'support').start()
    try:
        client = WorkspaceClient(daemon.endpoint, daemon.token)
        empty = client.get_user_app_state('editor-tour')
        assert empty.version == 0 and empty.content is None
        saved = client.update_user_app_state('editor-tour', TOUR, 0, 'one')
        assert saved.version == 1 and saved.content == TOUR
        assert client.update_user_app_state('editor-tour', TOUR, 0, 'one') == saved
        assert client.get_user_app_state('editor-tour').content == TOUR
    finally:
        daemon.stop()

EXT_ROUTE = '/v1/app-state/user/ext.demo'
AUTHORITY_FIELDS = ('actor_id', 'realm_id', 'runtime_instance_id', 'runtime_session_id')


def verified_authority(daemon, token, actor):
    status, health = request(daemon, token, 'GET', '/v1/health')
    assert status == 200 and health['status'] == 'ok'
    status, handshake = request(daemon, token, 'GET', '/v1/handshake')
    assert status == 200 and handshake['actor_id'] == actor
    status, realm = request(daemon, token, 'GET', '/v1/realm')
    assert status == 200 and realm['realm_id'] == handshake['realm_id']
    assert handshake['schema_digest'] == health['schema_digest']
    status, current = request(daemon, token, 'GET', '/v1/health')
    assert status == 200 and current['status'] == 'ok'
    for field in ('runtime_instance_id', 'runtime_session_id', 'schema_digest'):
        assert current[field] == health[field]
    result = {'actor_id': actor, 'realm_id': realm['realm_id'],
              'runtime_instance_id': health['runtime_instance_id'],
              'runtime_session_id': health['runtime_session_id']}
    assert all(isinstance(value, str) and value for value in result.values())
    return result


def provision(daemon, actor):
    return daemon.credentials.provision(actor, ['handshake', 'projects:read', 'projects:write'])[0]


def ext_body(authority, version=0, content=None):
    return {'content': {'setting': 'pending'} if content is None else content,
            'expected_version': version, 'expected_authority': authority}


def ledger_snapshot(daemon):
    store = daemon.service.store
    with store._mutex:
        return (
            [tuple(row) for row in store.conn.execute(
                'SELECT * FROM user_app_state ORDER BY actor_id, key')],
            [tuple(row) for row in store.conn.execute(
                'SELECT * FROM command_idempotency ORDER BY command_kind, aggregate_id, idempotency_key')],
        )


def assert_authority_refusal(daemon, token, body, idem):
    before = ledger_snapshot(daemon)
    status, result = request(daemon, token, 'PUT', EXT_ROUTE, body, idem)
    assert status == 409 and result['code'] == 'conflict'
    assert result['details'] == {'reason': 'app_state_authority_mismatch'}
    assert ledger_snapshot(daemon) == before


@pytest.mark.parametrize('version', [0, 1], ids=['absent', 'equal-nonzero'])
def test_ext_authority_fences_retargeted_writes(tmp_path, version):
    for name in ('first', 'second'):
        RealmStore.initialize(tmp_path / name).close()
    with RuntimeDaemon(tmp_path / 'first', support_root=tmp_path / 'support-a') as a, \
            RuntimeDaemon(tmp_path / 'second', support_root=tmp_path / 'support-b') as b:
        alice, bob, other_alice = provision(a, 'alice'), provision(a, 'bob'), provision(b, 'alice')
        a_authority = verified_authority(a, alice, 'alice')
        bob_authority = verified_authority(a, bob, 'bob')
        b_authority = verified_authority(b, other_alice, 'alice')
        assert a_authority['realm_id'] != b_authority['realm_id']
        assert a_authority['runtime_instance_id'] != b_authority['runtime_instance_id']
        if version:
            for daemon, token, authority in ((a, alice, a_authority), (a, bob, bob_authority),
                                              (b, other_alice, b_authority)):
                assert request(daemon, token, 'PUT', EXT_ROUTE,
                               ext_body(authority, content={'original': authority['actor_id']}),
                               'seed')[0] == 200
        for daemon, token in ((a, alice), (a, bob), (b, other_alice)):
            assert request(daemon, token, 'GET', EXT_ROUTE)[1]['version'] == version
        pending = ext_body(a_authority, version)
        # Actual bearer/target changes, rather than a mocked rejection.
        a_before, b_before = ledger_snapshot(a), ledger_snapshot(b)
        assert_authority_refusal(a, bob, pending, 'pending')
        assert_authority_refusal(b, other_alice, pending, 'pending')
        assert ledger_snapshot(a) == a_before and ledger_snapshot(b) == b_before
        # Independently fence each field, even when all other fields match.
        for field in AUTHORITY_FIELDS:
            assert_authority_refusal(a, alice, ext_body({**a_authority, field: 'wrong-' + field}, version),
                                     'wrong-' + field)
        # Correct current owner can still commit; the refused idempotency keys
        # have not claimed either target's record or durable receipt.
        for daemon, token, authority in ((a, bob, bob_authority), (b, other_alice, b_authority)):
            status, result = request(daemon, token, 'PUT', EXT_ROUTE, ext_body(authority, version), 'pending')
            assert status == 200 and result['receipt'] is None
            assert result['data']['actor_id'] == authority['actor_id']
            assert result['data']['version'] == version + 1
        status, result = request(a, alice, 'PUT', EXT_ROUTE, pending, 'pending')
        assert status == 200 and result['data']['actor_id'] == 'alice'
        assert result['data']['version'] == version + 1


def test_ext_authority_fences_known_replay_and_new_boot(tmp_path):
    root, support = tmp_path / 'realm', tmp_path / 'support'
    RealmStore.initialize(root).close()
    daemon = RuntimeDaemon(root, support_root=support)
    with daemon:
        alice = provision(daemon, 'alice')
        old = verified_authority(daemon, alice, 'alice')
        body = ext_body(old, content={'keep': True, 'remove': True})
        status, first = request(daemon, alice, 'PUT', EXT_ROUTE, body, 'first')
        assert status == 200 and first['data']['version'] == 1
        status, updated = request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(old, 1, {'keep': True}), 'second')
        assert status == 200 and updated['data']['version'] == 2 and updated['data']['content'] == {'keep': True}
        before = ledger_snapshot(daemon)
        assert request(daemon, alice, 'PUT', EXT_ROUTE, body, 'first') == (200, first)
        assert ledger_snapshot(daemon) == before
        # Wrong authority may not replay even an existing identical request.
        assert_authority_refusal(daemon, alice, ext_body({**old, 'runtime_session_id': 'stale'}, content=body['content']), 'first')
        assert request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(old, content={'different': True}), 'first')[0] == 409
        code, conflict = request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(old, 1), 'version-conflict')
        assert code == 409 and conflict['details'] == {'expected': 1, 'actual': 2}
        assert ledger_snapshot(daemon) == before
    # The same realm, actor, key and persisted receipt survive a real new boot.
    with daemon:
        alice = provision(daemon, 'alice')
        current = verified_authority(daemon, alice, 'alice')
        assert current['actor_id'] == old['actor_id'] and current['realm_id'] == old['realm_id']
        assert current['runtime_session_id'] != old['runtime_session_id']
        assert current['runtime_instance_id'] != old['runtime_instance_id']
        assert_authority_refusal(daemon, alice, body, 'first')
        assert_authority_refusal(daemon, alice, ext_body(old, 2), 'stale-new')
        before = ledger_snapshot(daemon)
        # A fresh verified epoch may replay the same logical owner/key/content.
        assert request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(current, content=body['content']), 'first') == (200, first)
        assert ledger_snapshot(daemon) == before
        assert request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(current, 2), 'fresh')[1]['data']['version'] == 3


def test_ext_authority_requires_live_listener_and_live_boot(tmp_path):
    root = tmp_path / 'realm'
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / 'support') as daemon:
        alice = provision(daemon, 'alice')
        authority = verified_authority(daemon, alice, 'alice')
        value = daemon.service
        before = ledger_snapshot(daemon)
        with pytest.raises(ConflictError, match='app-state authority mismatch'):
            value.update_app_state('ext.demo', {}, 0, 'direct', identity={'actor': 'alice'},
                                   expected_authority=authority)
        assert ledger_snapshot(daemon) == before
        # Simulate the durable boot witness moving independently of the
        # in-memory boot without weakening the listener or admission path.
        with value.store._mutex:
            value.store.conn.execute("UPDATE runtime_lifecycle SET boot_id=? WHERE id=1", ('other-boot',))
        try:
            assert_authority_refusal(daemon, alice, ext_body(authority), 'moved-boot')
        finally:
            with value.store._mutex:
                value.store.conn.execute("UPDATE runtime_lifecycle SET boot_id=? WHERE id=1", (authority['runtime_session_id'],))
        assert request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(authority), 'moved-boot')[0] == 200


def test_ext_authority_malformed_and_existing_safety_controls(tmp_path):
    root = tmp_path / 'realm'
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / 'support') as daemon:
        alice = provision(daemon, 'alice')
        authority = verified_authority(daemon, alice, 'alice')
        readonly, _ = daemon.credentials.provision('reader', ['handshake', 'projects:read'])
        reader_authority = verified_authority(daemon, readonly, 'reader')
        before = ledger_snapshot(daemon)
        for malformed in (None, {}, [], 'authority', {**authority, 'extra': 'no'},
                          *({k: v for k, v in authority.items() if k != field} for field in AUTHORITY_FIELDS),
                          *({**authority, field: invalid} for field in AUTHORITY_FIELDS
                            for invalid in ('', ' ', None, 1, True, [], {}))):
            assert request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(malformed), 'bad')[0] == 422
        assert request(daemon, alice, 'PUT', EXT_ROUTE, {'content': {}, 'expected_version': 0}, 'missing')[0] == 400
        raw = json.dumps(ext_body(authority)).replace('"actor_id": "alice"', '"actor_id": "bob", "actor_id": "alice"')
        duplicate = Request(daemon.endpoint + EXT_ROUTE, data=raw.encode(), method='PUT',
                            headers={'Authorization': f'Bearer {alice}', 'Content-Type': 'application/json',
                                     'Idempotency-Key': 'duplicate'})
        with pytest.raises(HTTPError) as error:
            urlopen(duplicate)
        assert error.value.code == 400
        assert request(daemon, alice, 'PUT', EXT_ROUTE + '?actor=alice', ext_body(authority), 'query')[0] == 400
        assert request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(authority))[0] == 400
        assert request(daemon, readonly, 'PUT', EXT_ROUTE, ext_body(reader_authority), 'readonly')[0] == 401
        assert request(daemon, 'unknown', 'PUT', EXT_ROUTE, ext_body(authority), 'unknown')[0] == 401
        revoked = provision(daemon, 'revoked')
        revoked_authority = verified_authority(daemon, revoked, 'revoked')
        daemon.credentials.revoke('revoked')
        assert request(daemon, revoked, 'PUT', EXT_ROUTE, ext_body(revoked_authority), 'revoked')[0] == 401
        assert request(daemon, alice, 'PUT', '/v1/app-state/user/grants.pack',
                       {'content': {}, 'expected_version': 0}, 'grant')[0] == 422
        assert request(daemon, alice, 'PUT', '/v1/app-state/user/editor-tour',
                       ext_body({**authority, 'runtime_session_id': 'stale'}), 'nonext')[0] == 409
        assert request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(authority, content='not an object'), 'object')[0] == 422
        assert request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(authority, True), 'version')[0] == 422
        overhead = len(json.dumps({'blob': ''}, separators=(',', ':')).encode())
        limit = RuntimeService.APP_STATE_MAX_BYTES - overhead
        assert request(daemon, alice, 'PUT', EXT_ROUTE, ext_body(authority, content={'blob': 'x' * (limit + 1)}), 'quota')[0] == 422
        assert ledger_snapshot(daemon) == before
        status, result = request(daemon, alice, 'PUT', EXT_ROUTE,
                                 ext_body(authority, content={'blob': 'x' * limit}), 'quota')
        assert status == 200 and result['data']['version'] == 1


def test_generated_python_extension_state_requires_frozen_authority(tmp_path):
    from astrid_runtime_client import ApiError, WorkspaceClient

    root = tmp_path / 'realm'
    RealmStore.initialize(root).close()
    with RuntimeDaemon(root, support_root=tmp_path / 'support') as daemon:
        alice, bob = provision(daemon, 'alice'), provision(daemon, 'bob')
        authority = verified_authority(daemon, alice, 'alice')
        client = WorkspaceClient(daemon.endpoint, alice)
        before = ledger_snapshot(daemon)
        with pytest.raises(ValueError, match='expected_authority'):
            client.update_user_app_state('ext.demo', TOUR, 0, 'missing')
        with pytest.raises(ApiError) as denied:
            WorkspaceClient(daemon.endpoint, bob).update_user_app_state(
                'ext.demo', TOUR, 0, 'first', expected_authority=authority)
        assert denied.value.status == 409 and denied.value.details == {'reason': 'app_state_authority_mismatch'}
        assert ledger_snapshot(daemon) == before
        saved = client.update_user_app_state('ext.demo', TOUR, 0, 'first', expected_authority=authority)
        assert saved.actor_id == 'alice' and saved.version == 1 and saved.content == TOUR
        assert client.get_user_app_state('ext.demo') == saved
        assert client.update_user_app_state('ext.demo', TOUR, 0, 'first', expected_authority=authority) == saved
