"""Delegated custody validation and crash-safe publication controls."""
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import signal
import sys

import pytest

from runtime_protocol import linux_process_binding as cg

_actual_installed_root = cg._installed_root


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
    from runtime_protocol import custody_setup
    monkeypatch.setattr(custody_setup, 'private_hierarchy', lambda: False)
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


def _thread_status(uid):
    return (f"Uid: {uid} {uid} {uid} {uid}\nGid: 1234 1234 1234 1234\nGroups: 1234\nNoNewPrivs: 1\n" +
            "".join(f"{cap}: {0:016x}\n" for cap in ("CapInh", "CapEff", "CapPrm", "CapAmb")))


def _opened_directory_path(fd):
    if sys.platform == "darwin":
        # macOS has no Linux procfs descriptor symlink. F_GETPATH queries
        # the actual open directory rather than inferring it from a test name.
        import fcntl
        return Path(os.fsdecode(fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).split(b"\0", 1)[0]))
    return Path(os.readlink(f"/proc/self/fd/{fd}"))


@pytest.fixture
def container_profile(tmp_path, monkeypatch):
    from runtime_protocol import custody_setup as setup

    proc, run = tmp_path / "proc", tmp_path / "run"
    if sys.platform == "darwin":
        # The proc tree below is synthetic, not an actual Linux process
        # census. Keep the real directory open and resolve its native fd
        # for these immutable fixture paths. Linux exercises _pinned itself.
        @contextmanager
        def pinned_fixture_directory(directory):
            fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
            try:
                opened = _opened_directory_path(fd)
                assert opened.is_relative_to(proc.resolve())
                assert os.path.samestat(os.fstat(fd), opened.stat())
                yield opened
            finally:
                os.close(fd)

        monkeypatch.setattr(setup, "_pinned", pinned_fixture_directory)
    (run / "systemd").mkdir(parents=True)
    (proc / "1/ns").mkdir(parents=True)
    (proc / "self").symlink_to(proc / "1")
    namespaces = []
    for name in ("pid", "mnt", "user", "cgroup"):
        ns = proc / "1/ns" / name
        ns.touch()
        namespaces.append(ns.stat().st_ino)
    boot = proc / "sys/kernel/random/boot_id"
    boot.parent.mkdir(parents=True)
    boot.write_text("boot-a")
    task = proc / "1/task/1"
    task.mkdir(parents=True)
    (task / "ns").symlink_to(proc / "1/ns")
    executable = tmp_path / "init"
    executable.write_bytes(b"qualified image bytes")
    (task / "exe").symlink_to(executable)
    (proc / "1/exe").symlink_to(executable)
    argv = b"/sbin/init\0"
    (task / "cmdline").write_bytes(argv)
    (task / "stat").write_bytes(b"1 (init) S " + b"0 " * 18 + b"42")
    status = _thread_status(0)
    (task / "status").write_text(status)
    st = executable.stat()
    role = setup.PrivilegedRole(1, 1, 42, st.st_dev, st.st_ino,
                                hashlib.sha256(b"qualified image bytes").hexdigest(),
                                hashlib.sha256(argv).hexdigest(),
                                tuple(sorted(status.encode().splitlines())))
    profile = setup.ContainerProfile("boot-a", tuple(namespaces), 1234, frozenset({1234}), frozenset({role}))
    monkeypatch.setattr(setup, "_inspect_container",
                        lambda uid, **_: setup._inspect_profile(uid, profile, proc=proc, run=run))
    return proc, run, profile


@pytest.mark.parametrize(("change", "reason"), [
    ("systemd-pid1", "PID 1 is systemd"), ("systemd-dir", "/run/systemd/system"),
    ("privileged", "no image-qualified role"), ("unknown", "cannot verify"),
    ("exe", "no image-qualified role"), ("argv", "no image-qualified role"),
    ("boot", "scope changed"), ("missing-role", "cannot verify"),
])
@pytest.mark.parametrize("operation", ["launch", "is_closed", "close"])
def test_private_namespace_privilege_refusal(binding, container_profile, monkeypatch, change, reason, operation):
    from runtime_protocol import custody_setup as setup

    record_path, leaf, record = binding
    work = cg.CgroupWorkload(record_path, record)
    (leaf / "cgroup.events").write_text("frozen 1\npopulated 0\n")
    proc, run, _profile = container_profile
    # The original observation succeeded. Repeat the same check after a change.
    setup._inspect_container(1234, proc=proc, run=run)
    if change == "systemd-dir":
        (run / "systemd/system").mkdir()
    elif change == "systemd-pid1":
        (proc / "1/exe").unlink()
        (proc / "1/exe").symlink_to("/usr/bin/systemd")
    elif change == "privileged":
        import shutil
        shutil.copytree(proc / "1/task/1", proc / "2/task/2", symlinks=True)
        (proc / "2/task/2/stat").write_bytes(b"2 (init) S " + b"0 " * 18 + b"42")
    elif change == "unknown":
        (proc / "1/task/1/status").unlink()
    elif change == "missing-role":
        (proc / "1/task/1").rename(proc / "1/task/4")
    elif change == "exe":
        (proc / "1/task/1/exe").write_bytes(b"changed")
    elif change == "argv":
        (proc / "1/task/1/cmdline").write_bytes(b"/bin/sh\0")
    elif change == "boot":
        (proc / "sys/kernel/random/boot_id").write_text("boot-b")

    monkeypatch.setattr(cg, "_installed_root", _actual_installed_root)
    monkeypatch.setattr(setup, "hierarchy", lambda: setup._inspect_container(1234, proc=proc, run=run))
    monkeypatch.setattr(cg, "_current_path", lambda: leaf)
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "tcp:host=localhost")
    with pytest.raises(cg.CgroupError, match=reason):
        if operation == "launch":
            cg.launch(["/usr/bin/false"], record_path=record_path.parent / "new")
        else:
            getattr(work, operation)()
    assert record_path.exists() and leaf.exists() and not (record_path.parent / "new").exists()


def test_unqualified_image_refuses_before_walking_proc(tmp_path, monkeypatch):
    from runtime_protocol import custody_witness
    monkeypatch.setattr(custody_witness, "_DIRECTORY", tmp_path / "missing")
    from runtime_protocol import custody_setup
    with pytest.raises(RuntimeError, match="image policy is unverified"):
        custody_setup._inspect_container(1234)


@pytest.fixture
def private_binding(binding, container_profile, monkeypatch):
    from runtime_protocol import custody_setup as setup

    proc, run, _profile = container_profile
    (proc / "thread-self").mkdir()
    (proc / "thread-self/status").write_text(_thread_status(1234))
    for tid in (123, 124):
        task = proc / f"123/task/{tid}"
        task.mkdir(parents=True)
        (task / "status").write_text(_thread_status(1234))
    inspect = setup._inspect_container
    check = setup.verify_workload_privilege
    monkeypatch.setattr(setup, "private_hierarchy", lambda: True)
    monkeypatch.setattr(setup, "_inspect_container", lambda uid: inspect(uid, proc=proc, run=run))
    monkeypatch.setattr(setup, "verify_workload_privilege", lambda uid, pids: check(uid, pids, proc=proc))
    monkeypatch.setattr(os, "geteuid", lambda: 1234)
    path, leaf, record = binding
    fd = os.open(leaf, os.O_DIRECTORY)
    try:
        record["container_privilege"] = cg._check_workload_privilege(fd)
    finally:
        os.close(fd)
    path.write_text(json.dumps(record))
    return proc, leaf, cg.CgroupWorkload(path, record)


@pytest.mark.parametrize(("field", "replacement", "reason"), [
    ("NoNewPrivs", "", "cannot verify NoNewPrivs"),
    ("NoNewPrivs", "NoNewPrivs: 0", "lacks NoNewPrivs"),
    *((name, f"{name}: {1:016x}", "has a capability")
      for name in ("CapEff", "CapPrm", "CapAmb", "CapInh")),
    ("Uid", "Uid: 1234 1234 0 1234", "unexpected UIDs"),
    ("Groups", "Groups: 1234 5000", "additional groups"),
])
@pytest.mark.parametrize("operation", ["admission", "is_closed", "close"])
def test_workload_privilege_refuses_any_thread(private_binding, field, replacement, reason, operation):
    proc, leaf, work = private_binding
    task = proc / "123/task/124/status"
    task.write_text("\n".join(replacement if row.startswith(field + ":") else row
                              for row in task.read_text().splitlines()))
    with pytest.raises(cg.CgroupError, match=reason):
        if operation == "admission":
            fd = os.open(leaf, os.O_DIRECTORY)
            try:
                cg._check_workload_privilege(fd)
            finally:
                os.close(fd)
        else:
            getattr(work, operation)()
    assert work.record_path.exists() and leaf.exists()


def test_closure_refuses_changed_observer_credentials(private_binding):
    proc, _leaf, work = private_binding
    status = proc / "thread-self/status"
    status.write_text(status.read_text().replace("NoNewPrivs: 1", "NoNewPrivs: 0"))
    with pytest.raises(cg.CgroupError, match="observer privilege is unverified"):
        work.is_closed()


def test_qualified_profile_rechecks_empty_subtree(private_binding, monkeypatch):
    from runtime_protocol import custody_setup as setup

    _proc, leaf, work = private_binding
    assert work.is_closed() is False
    (leaf / "cgroup.procs").write_text("")
    (leaf / "cgroup.events").write_text("frozen 1\npopulated 0\n")
    assert work.is_closed() is True
    monkeypatch.setattr(setup, "_inspect_container", lambda uid: "different-qualified-policy")
    with pytest.raises(cg.CgroupError, match="differs from admission"):
        work.close()
    assert work.record_path.exists() and leaf.exists()


def test_container_requires_nonroot_workload():
    from runtime_protocol import custody_setup
    with pytest.raises(RuntimeError, match="nonroot"):
        custody_setup._inspect_container(0)


@pytest.mark.parametrize("writable", ["hierarchy", "astrid-1234"])
@pytest.mark.parametrize("control", ["cgroup.procs", "cgroup.threads"])
def test_workload_writable_parent_migration_control_refuses(tmp_path, monkeypatch, writable, control):
    from types import SimpleNamespace
    from runtime_protocol import custody_setup

    mount = tmp_path / "hierarchy"
    outer = mount / "astrid-1234"
    outer.mkdir(parents=True)
    for directory in (mount, outer):
        (directory / "cgroup.procs").touch()

    def effective_write_access(name, mode, *, dir_fd, effective_ids):
        assert mode == os.W_OK and effective_ids
        return name == control and _opened_directory_path(dir_fd).name == writable

    monkeypatch.setattr(custody_setup, "hierarchy", lambda: mount)
    monkeypatch.setattr(cg, "_cgroup_fs", lambda fd: None)
    # Model root-owned controls with a workload ACL granting effective write.
    monkeypatch.setattr(cg, "os", SimpleNamespace(**vars(cg.os)))
    monkeypatch.setattr(cg.os, "geteuid", lambda: 1234)
    monkeypatch.setattr(cg.os, "fstat", lambda fd: SimpleNamespace(st_uid=0, st_mode=0o755))
    monkeypatch.setattr(cg.os, "stat", lambda *a, **kw: SimpleNamespace(st_uid=0))
    monkeypatch.setattr(cg.os, "access", effective_write_access)
    with pytest.raises(cg.CgroupError, match="unprotected cgroup migration boundary"):
        cg._installed_root()


@pytest.fixture
def retirement_binding(binding, monkeypatch):
    # The fixture filesystem need not implement Linux name_to_handle_at.
    # Model its opaque generation handle, retaining a descriptor so an
    # unlinked directory's inode cannot be reused for a different generation.
    generations = {}
    with ExitStack() as held:
        def directory_identity(fd):
            st = os.fstat(fd)
            coordinate = (st.st_dev, st.st_ino)
            if coordinate not in generations:
                held.callback(os.close, os.dup(fd))
                generations[coordinate] = f"{len(generations) + 1:08x}"
            return [*coordinate, 1, 1, generations[coordinate]]

        monkeypatch.setattr(cg, '_directory_identity', directory_identity)
        yield binding


@pytest.fixture
def interrupted_retirement(retirement_binding, monkeypatch):
    """Simulate kernfs rmdir followed by a crash before record unlink."""
    path, leaf, _record = retirement_binding
    (leaf / 'cgroup.events').write_text('frozen 1\npopulated 0\n')
    (leaf / 'cgroup.procs').write_text('')
    original_rmdir = os.rmdir
    original_unlink = Path.unlink

    def kernfs_rmdir(name, *, dir_fd):
        assert (os.fstat(dir_fd).st_ino, name) == (leaf.parent.stat().st_ino, leaf.name)
        for control in leaf.iterdir():
            original_unlink(control)
        original_rmdir(name, dir_fd=dir_fd)

    def crash_before_record_unlink(file, *args, **kwargs):
        if file == path:
            raise RuntimeError("simulated crash after kernfs rmdir")
        return original_unlink(file, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(cg.os, 'rmdir', kernfs_rmdir)
        patch.setattr(Path, 'unlink', crash_before_record_unlink)
        with pytest.raises(RuntimeError, match='simulated crash'):
            cg.recover(path).close()
    assert not leaf.exists() and json.loads(path.read_text())['phase'] == 'drained'
    return path, leaf


def test_recover_drained_after_rmdir_and_consume_record(interrupted_retirement):
    path, _leaf = interrupted_retirement
    record = json.loads(path.read_text())
    with pytest.raises(cg.CgroupError, match='differs from requested'):
        cg.recover(path, expected_pid=record['pid'] + 1)
    work = cg.recover(path, expected_pid=record['pid'], expected_birth_id=record['birth_id'])
    assert work.is_closed()
    assert work.members() == () and work.member_identities() == {}
    work.send_signal(signal.SIGTERM)
    work.kill()
    work.close()
    assert not path.exists()


@pytest.mark.parametrize('change', ['live', 'legacy', 'parent', 'replacement', 'reused-ino', 'boot', 'scope'])
def test_missing_or_changed_retirement_evidence_refuses(interrupted_retirement, monkeypatch, change):
    path, leaf = interrupted_retirement
    record = json.loads(path.read_text())
    if change == 'live':
        record['phase'] = 'live'
    elif change == 'legacy':
        del record['retirement_parent']
    elif change == 'parent':
        record['retirement_parent'][-1] = '00'
    elif change in ('replacement', 'reused-ino'):
        leaf.mkdir()
        if change == 'reused-ino':
            # A new kernfs generation can occupy the old inode coordinate.
            st = leaf.stat()
            record['dev'], record['ino'] = st.st_dev, st.st_ino
            record['retirement_leaf'][:2] = [st.st_dev, st.st_ino]
    elif change == 'boot':
        monkeypatch.setattr(cg, '_boot_id', lambda: 'another-boot')
    else:
        monkeypatch.setattr(cg, '_installed_root', lambda: leaf.parent / 'different')
    path.write_text(json.dumps(record))
    with pytest.raises(cg.CgroupError):
        cg.recover(path)
    assert path.exists()


def test_drained_leaf_renamed_does_not_certify_closure(retirement_binding):
    path, leaf, record = retirement_binding
    fd = os.open(leaf.parent, os.O_DIRECTORY)
    child = os.open(leaf, os.O_DIRECTORY)
    try:
        record.update(phase='drained', retirement_parent=cg._directory_identity(fd),
                      retirement_leaf=cg._directory_identity(child))
    finally:
        os.close(fd)
        os.close(child)
    path.write_text(json.dumps(record))
    leaf.rename(leaf.with_name('renamed'))
    with pytest.raises(cg.CgroupError, match='renamed'):
        cg.recover(path)
    assert path.exists()


def test_retirement_consumption_refuses_uninspectable_sibling(interrupted_retirement, monkeypatch):
    path, leaf = interrupted_retirement
    work = cg.recover(path)
    (leaf.parent / 'sibling').mkdir()
    original = os.stat

    def denied(name, *args, **kwargs):
        if name == 'sibling' and 'dir_fd' in kwargs:
            raise PermissionError('sibling census unavailable')
        return original(name, *args, **kwargs)

    monkeypatch.setattr(os, 'stat', denied)
    with pytest.raises(cg.CgroupError, match='sibling census unavailable'):
        work.close()
    assert path.exists()

