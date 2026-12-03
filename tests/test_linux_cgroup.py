"""Delegated custody validation and crash-safe publication controls."""
import json
import os
from pathlib import Path
import signal

import pytest

from runtime_protocol import linux_process_binding as cg


def test_no_delegation_refuses_before_any_workload_executes(tmp_path):
    fake = tmp_path / 'cgroup'
    fake.mkdir()
    for name in ('cgroup.procs', 'cgroup.subtree_control', 'cgroup.events'):
        (fake / name).touch()
    marker = tmp_path / 'executed'
    with pytest.raises(cg.CgroupError, match='cgroup v2'):
        cg.launch(['/usr/bin/touch', marker], record_path=tmp_path / 'record', root=fake)
    assert not marker.exists()
    assert not (tmp_path / 'record').exists()


@pytest.fixture
def binding(tmp_path, monkeypatch):
    # Unit fixture supplies kernel status deterministically. Only this fixture
    # bypasses fstatfs, which is exercised directly by the refusal test.
    monkeypatch.setattr(cg, '_installed_root', lambda: tmp_path)
    monkeypatch.setattr(cg, '_cgroup_fs', lambda fd: None)
    monkeypatch.setattr(cg, '_boot_id', lambda: '12345678-aaaa-ffff-bbbb-123456789abc')
    leaf = tmp_path / ('astrid-' + 'a' * 32)
    leaf.mkdir()
    for name, value in {'cgroup.events': 'frozen 1\npopulated 1\n',
                        'cgroup.procs': '123\n', 'cgroup.freeze': '0',
                        'cgroup.kill': '0'}.items():
        (leaf / name).write_text(value)
    boot = cg._boot_id()
    record = dict(version=1, path=str(leaf), dev=leaf.stat().st_dev, ino=leaf.stat().st_ino,
                  pid=123, birth_id=f'proc-start-ticks:42;boot:{boot};pidns:24', boot=boot)
    path = tmp_path / 'record'
    path.write_text(json.dumps(record))
    return path, leaf, record


def test_recovery_refuses_changed_identity_or_record(binding):
    path, leaf, record = binding
    with pytest.raises(cg.CgroupError, match='differs from requested'):
        cg.recover(path, expected_birth_id=record['birth_id'], expected_pid=124)
    workload = cg.recover(path, expected_birth_id=record['birth_id'], expected_pid=123)
    path.write_text(json.dumps({**record, 'ino': record['ino'] + 1}))
    with pytest.raises(cg.CgroupError, match='record changed'):
        workload.is_closed()
    path.write_text(json.dumps(record))
    leaf.rename(leaf.with_name('original'))
    leaf.mkdir()
    for op in (workload.kill, workload.members, workload.is_closed, workload.close):
        with pytest.raises(cg.CgroupError, match='was replaced'):
            op()
    assert not list(leaf.iterdir())


def test_populated_hierarchy_refuses_retirement_and_thaws(binding):
    path, leaf, _record = binding
    workload = cg.recover(path)
    assert workload.is_closed() is False
    with pytest.raises(cg.CgroupError, match='descendants remain'):
        workload.close()
    assert leaf.exists() and path.exists()
    assert (leaf / 'cgroup.freeze').read_text() == '0'


def test_empty_members_cannot_substitute_for_populated_state(binding):
    path, leaf, _record = binding
    (leaf / 'cgroup.procs').write_text('')
    workload = cg.recover(path)
    assert workload.is_closed() is False
    for op in (workload.members, workload.member_identities):
        with pytest.raises(cg.CgroupError):
            op()


def test_membership_change_after_pidfd_open_refuses_before_signal(binding, monkeypatch):
    path, leaf, _record = binding
    def open_pidfd(pid):
        assert (leaf / 'cgroup.freeze').read_text() == '1'
        (leaf / 'cgroup.procs').write_text('456\n')
        return os.open('/dev/null', os.O_RDONLY)
    monkeypatch.setattr(cg.platform, 'pidfd_open', open_pidfd)
    monkeypatch.setattr(cg.platform, 'pidfd_send_signal', lambda *args: pytest.fail('unverified signal'))
    with pytest.raises(cg.CgroupError, match='membership changed'):
        cg.recover(path).send_signal(signal.SIGTERM)
    assert (leaf / 'cgroup.freeze').read_text() == '0'


def test_exclusive_publication_preserves_original_record(binding):
    path, _leaf, record = binding
    with cg._locked(path, cg._end(None)) as parent:
        with pytest.raises(FileExistsError):
            cg._persist(path, {'replacement': True}, parent)
    assert json.loads(path.read_text()) == record
