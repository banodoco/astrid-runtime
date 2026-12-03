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


@pytest.mark.parametrize("endpoint", ["user/1234/systemd/private", "user/1234/bus",
                                     "dbus/system_bus_socket"])
def test_private_namespace_rejects_visible_manager_endpoints(monkeypatch, tmp_path, endpoint):
    from runtime_protocol import custody_setup

    for name in ("DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS",
                 "DBUS_STARTER_ADDRESS", "SYSTEMD_BUS_ADDRESS"):
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / endpoint
    path.parent.mkdir(parents=True)
    path.touch()
    monkeypatch.setattr(custody_setup, "Path", lambda path: tmp_path / Path(path).relative_to("/run"))
    with pytest.raises(RuntimeError, match="endpoint present"):
        custody_setup._refuse_unverified_container(1234)
    path.unlink()
    with pytest.raises(RuntimeError, match="persistent workload IPC"):
        custody_setup._refuse_unverified_container(1234)


@pytest.mark.parametrize("name", ["DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS",
                                  "DBUS_STARTER_ADDRESS", "SYSTEMD_BUS_ADDRESS"])
def test_container_rejects_explicit_manager_transports(monkeypatch, name):
    from runtime_protocol import custody_setup

    for key in ("DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS",
                "DBUS_STARTER_ADDRESS", "SYSTEMD_BUS_ADDRESS"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(name, "unclassified-transport")
    with pytest.raises(RuntimeError, match=name):
        custody_setup._refuse_unverified_container(1234)


def test_container_requires_nonroot_workload():
    from runtime_protocol import custody_setup

    with pytest.raises(RuntimeError, match="nonroot"):
        custody_setup._refuse_unverified_container(0)


def test_container_refuses_uninspectable_manager_path(monkeypatch):
    from runtime_protocol import custody_setup

    for name in ("DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS",
                 "DBUS_STARTER_ADDRESS", "SYSTEMD_BUS_ADDRESS"):
        monkeypatch.delenv(name, raising=False)

    def denied(path):
        raise PermissionError(path)

    monkeypatch.setattr(Path, "lstat", denied)
    with pytest.raises(RuntimeError, match="cannot inspect"):
        custody_setup._refuse_unverified_container(1234)


@pytest.mark.parametrize("writable", ["hierarchy", "astrid-1234"])
def test_workload_writable_parent_migration_control_refuses(tmp_path, monkeypatch, writable):
    from types import SimpleNamespace
    from runtime_protocol import custody_setup

    mount = tmp_path / "hierarchy"
    outer = mount / "astrid-1234"
    outer.mkdir(parents=True)
    for directory in (mount, outer):
        (directory / "cgroup.procs").touch()

    def effective_write_access(name, mode, *, dir_fd, effective_ids):
        assert name == "cgroup.procs" and mode == os.W_OK and effective_ids
        return Path(os.readlink(f"/proc/self/fd/{dir_fd}")).name == writable

    monkeypatch.setattr(custody_setup, "hierarchy", lambda: mount)
    monkeypatch.setattr(cg, "_cgroup_fs", lambda fd: None)
    # Model root-owned controls with a workload ACL granting effective write.
    monkeypatch.setattr(cg.os, "geteuid", lambda: 1234)
    monkeypatch.setattr(cg.os, "fstat", lambda fd: SimpleNamespace(st_uid=0, st_mode=0o755))
    monkeypatch.setattr(cg.os, "stat", lambda *a, **kw: SimpleNamespace(st_uid=0))
    monkeypatch.setattr(cg.os, "access", effective_write_access)
    with pytest.raises(cg.CgroupError, match="unprotected cgroup migration boundary"):
        cg._installed_root()
