"""One-time privileged Linux cgroup setup for an installed Runtime."""
import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile


def _credentials(status):
    """Read the four kernel UIDs and capability sets of a single Linux thread."""
    fields = {}
    for row in status.splitlines():
        name, _, value = row.partition(b":")
        if name in (b"Uid", b"NoNewPrivs", b"CapInh", b"CapEff", b"CapPrm", b"CapAmb"):
            if name in fields:
                raise RuntimeError("duplicate thread credential field")
            fields[name] = value.strip()
    uids = fields.get(b"Uid", b"").split()
    if len(uids) != 4 or any(not value.isdigit() or int(value) >= 0xffffffff for value in uids):
        raise RuntimeError("cannot verify thread UIDs")
    nnp = fields.get(b"NoNewPrivs")
    if nnp not in (b"1", b"0"):
        raise RuntimeError("cannot verify NoNewPrivs")
    caps = []
    for name in (b"CapInh", b"CapEff", b"CapPrm", b"CapAmb"):
        value = fields.get(name, b"")
        if not re.fullmatch(b"[0-9a-fA-F]{16}", value):
            raise RuntimeError(f"cannot verify {name.decode()}")
        caps.append(int(value, 16))
    return tuple(map(int, uids)), nnp == b"1", any(caps)


def verify_workload_privilege(uid, pids, *, proc=Path("/proc")):
    # Admission supplies the single gated process. Closure supplies the
    # kernel-frozen subtree, before any assertion that it is empty.
    observer = (proc / "thread-self/status").read_bytes()
    uids, nnp, caps = _credentials(observer)
    if uid == 0 or uids != (uid,) * 4 or not nnp or caps:
        raise RuntimeError("observer privilege is unverified")
    observer_groups = _groups(observer)
    for pid in pids:
        with _pinned(proc / str(pid)) as process:
            tasks = process / "task"
            tids = {t.name for t in tasks.iterdir()}
            if str(pid) not in tids:
                raise RuntimeError("cannot verify thread group leader")
            for tid in tids:
                with _pinned(tasks / tid) as task:
                    status = (task / "status").read_bytes()
                    uids, nnp, caps = _credentials(status)
                    if uids != (uid,) * 4:
                        raise RuntimeError("workload thread has unexpected UIDs")
                    if not _groups(status).issubset(observer_groups):
                        raise RuntimeError("workload thread has additional groups")
                    if not nnp:
                        raise RuntimeError("workload thread lacks NoNewPrivs")
                    if caps:
                        raise RuntimeError("workload thread has a capability")
            if {t.name for t in tasks.iterdir()} != tids:
                raise RuntimeError("workload thread census changed")


def private_hierarchy():
    return Path("/proc/self/ns/cgroup").stat().st_ino != 0xEFFFFFFB


@dataclass(frozen=True)
class PrivilegedRole:
    pid: int
    tid: int
    start_ticks: int
    exe_dev: int
    exe_ino: int
    exe_sha256: str
    argv_sha256: str
    credentials: tuple


@dataclass(frozen=True)
class ContainerProfile:
    boot_id: str
    namespaces: tuple
    uid: int
    gids: frozenset
    roles: frozenset

    def binding(self):
        # A changed qualified profile cannot take over an older custody record.
        roles = [[r.pid, r.tid, r.start_ticks, r.exe_dev, r.exe_ino,
                  r.exe_sha256, r.argv_sha256, [line.hex() for line in r.credentials]]
                 for r in self.roles]
        value = [self.boot_id, self.namespaces, self.uid, sorted(self.gids), sorted(roles)]
        return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


def _qualified_container_profile(uid):
    # This must come from independent image qualification and a privileged
    # boot witness. Learning roles from the process list would authorize the
    # very process this boundary is meant to detect.
    raise RuntimeError("container privileged image policy is unverified")


@contextmanager
def _pinned(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        yield Path(f"/proc/self/fd/{fd}")
    finally:
        os.close(fd)


def _groups(status):
    groups = []
    for field in (b"Gid:", b"Groups:"):
        rows = [line.split()[1:] for line in status.splitlines() if line.startswith(field)]
        if len(rows) != 1 or (field == b"Gid:" and len(rows[0]) != 4):
            raise RuntimeError("cannot verify thread groups")
        for value in rows[0]:
            if not value.isdigit() or int(value) >= 0xffffffff:
                raise RuntimeError("cannot verify thread groups")
            groups.append(int(value))
    return frozenset(groups)


def _role(task, pid, tid, status):
    stat_pid, sep, stat_tail = (task / "stat").read_bytes().rpartition(b")")
    fields = stat_tail.split()
    if (not sep or stat_pid.split(b" ", 1)[0] != str(tid).encode()
            or len(fields) < 20 or not fields[19].isdigit()):
        raise RuntimeError("cannot verify privileged thread identity")
    argv = (task / "cmdline").read_bytes()
    with (task / "exe").open("rb") as stream:
        st = os.fstat(stream.fileno())
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(131072), b""):
            digest.update(block)
        final = (task / "exe").stat()
        if ((st.st_dev, st.st_ino, st.st_ctime_ns) != (final.st_dev, final.st_ino, final.st_ctime_ns)
                or argv != (task / "cmdline").read_bytes()):
            raise RuntimeError("privileged executable changed during observation")
    keys = {b"Uid:", b"Gid:", b"Groups:", b"NoNewPrivs:", b"CapInh:", b"CapEff:", b"CapPrm:", b"CapAmb:"}
    def credential_rows(data):
        return tuple(sorted(line for line in data.splitlines() if line.partition(b":")[0] + b":" in keys))

    creds = credential_rows(status)
    if creds != credential_rows((task / "status").read_bytes()):
        raise RuntimeError("privileged credentials changed during observation")
    return PrivilegedRole(pid, tid, int(fields[19]), st.st_dev, st.st_ino, digest.hexdigest(),
                          hashlib.sha256(argv).hexdigest(), creds)


def _namespace_ids(path):
    return tuple((path / "ns" / ns).stat().st_ino for ns in ("pid", "mnt", "user", "cgroup"))


def _inspect_container(uid, *, proc=Path("/proc"), run=Path("/run")):
    if type(uid) is not int or not 0 < uid < 2**32 - 1:
        raise RuntimeError("container custody requires a distinct nonroot workload UID")
    profile = _qualified_container_profile(uid)
    try:
        if (uid != profile.uid or (proc / "sys/kernel/random/boot_id").read_text().strip() != profile.boot_id
                or _namespace_ids(proc / "self") != profile.namespaces
                or _namespace_ids(proc / "1") != profile.namespaces):
            raise RuntimeError("container privilege observation scope changed")
        if (proc / "1/exe").readlink().name.removesuffix(" (deleted)") == "systemd":
            raise RuntimeError("container PID 1 is systemd")
        try:
            (run / "systemd/system").lstat()
        except FileNotFoundError:
            pass
        else:
            raise RuntimeError("/run/systemd/system is present")

        def process_ids():
            return {p.name for p in proc.iterdir() if p.name.isascii() and p.name.isdigit()}

        pids = process_ids()
        if "1" not in pids:
            raise RuntimeError("cannot verify PID 1")
        observed = set()
        for pid in pids:
            with _pinned(proc / pid) as process:
                tasks = process / "task"
                tids = {t.name for t in tasks.iterdir()}
                if pid not in tids:
                    raise RuntimeError("cannot verify thread group leader")
                for tid in tids:
                    with _pinned(tasks / tid) as task:
                        status = (task / "status").read_bytes()
                        uids, _, caps = _credentials(status)
                        if (int(pid) == 1 or uids != (uid,) * 4 or caps
                                or not _groups(status).issubset(profile.gids)):
                            if _namespace_ids(task) != profile.namespaces:
                                raise RuntimeError("privileged role observation scope changed")
                            role = _role(task, int(pid), int(tid), status)
                            if role not in profile.roles:
                                raise RuntimeError(f"privileged thread has no image-qualified role: {tid}")
                            observed.add(role)
                if tids != {t.name for t in tasks.iterdir()}:
                    raise RuntimeError("thread census changed")
        if pids != process_ids() or observed != profile.roles:
            raise RuntimeError("container privileged population changed")
        return profile.binding()
    except OSError as exc:
        raise RuntimeError(f"cannot verify container privilege: {exc}") from exc


def hierarchy(uid=None):
    # Linux reserves CGROUP_NS_INIT_INO for the initial cgroup namespace.
    # A private namespace can display '/' for an arbitrary host subtree.
    if private_hierarchy():
        _inspect_container(os.geteuid() if uid is None else uid)
    # Support both unified systems and the hybrid layout on older desktops.
    for mount in (Path("/sys/fs/cgroup"), Path("/sys/fs/cgroup/unified")):
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            before, _, after = line.partition(" - ")
            fields = before.split()
            if fields[3:5] == ["/", str(mount)] and after.startswith("cgroup2 "):
                return mount
    raise RuntimeError("a full writable cgroup v2 hierarchy is required")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uid", required=True, type=int)
    parser.add_argument("--restore", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    uid = args.uid
    if os.geteuid() != 0 or not 0 < uid < 2**32 - 1:
        parser.error("run as root and specify the nonroot workload UID")
    mount = hierarchy(uid)
    parent = mount / "cgroup.procs"
    if parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022:
        parser.error("hierarchy migration control must be protected")
    root = mount / f"astrid-{uid}"
    root.mkdir(exist_ok=True)
    if root.stat().st_uid != 0 or root.stat().st_mode & 0o022:
        parser.error("existing Astrid root is untrusted")
    delegated = root / "launches"
    delegated.mkdir(exist_ok=True)
    for path in (delegated, *(delegated / name for name in
                             ("cgroup.procs", "cgroup.threads", "cgroup.subtree_control"))):
        os.chown(path, uid, -1)
    dest = Path("/usr/local/libexec/astrid")
    for ancestor in (Path("/usr/local"), dest.parent, dest):
        ancestor.mkdir(exist_ok=True)
        if ancestor.is_symlink() or ancestor.stat().st_uid or ancestor.stat().st_mode & 0o022:
            parser.error(f"untrusted install directory {ancestor}")
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        binary = Path(tmp) / "admit"
        ns = Path("/proc/self/ns/mnt").stat()
        subprocess.run(["/usr/bin/cc", "-Wall", "-Werror", "-O2",
                        f'-DROOT="{delegated}"', f"-DUSER_ID={uid}U",
                        f"-DROOT_DEV={delegated.stat().st_dev}ULL",
                        f"-DROOT_INO={delegated.stat().st_ino}ULL",
                        f"-DMOUNT_NS={ns.st_ino}ULL",
                        str(Path(__file__).with_name("custody_admit.c")), "-o", binary],
                       check=True, env={"PATH": "/usr/bin:/bin"})
        binary.chmod(0o4755)
        os.replace(binary, dest / f"admit-{uid}")
    # cgroupfs is volatile. Boot restoration uses root-owned source copies,
    # independent of the account's virtualenv and the caller's environment.
    if not args.restore and Path("/run/systemd/system").is_dir():
        with tempfile.TemporaryDirectory(dir=dest) as tmp:
            for name in ("custody_setup.py", "custody_admit.c"):
                copy = Path(tmp) / name
                copy.write_bytes(Path(__file__).with_name(name).read_bytes())
                copy.chmod(0o644)
                os.replace(copy, dest / name)
        unit = Path(f"/etc/systemd/system/astrid-custody-{uid}.service")
        content = (
            "[Unit]\nDescription=Restore Astrid workload delegation\nBefore=systemd-user-sessions.service\n"
            "[Service]\nType=oneshot\n"
            f"ExecStart=/usr/bin/python3 -I -S {dest}/custody_setup.py --restore --uid {uid}\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )
        with tempfile.NamedTemporaryFile(mode="w", dir=unit.parent, delete=False) as stream:
            stream.write(content)
        os.chmod(stream.name, 0o644)
        os.replace(stream.name, unit)
        subprocess.run(["/usr/bin/systemctl", "enable", unit.name], check=True)
    print(delegated)


if __name__ == "__main__":
    main()
