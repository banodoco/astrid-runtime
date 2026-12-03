"""One-time privileged Linux cgroup setup for an installed Runtime."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def hierarchy():
    # Linux reserves CGROUP_NS_INIT_INO for the initial cgroup namespace.
    # A private namespace can display '/' for an arbitrary host subtree.
    if Path("/proc/self/ns/cgroup").stat().st_ino != 0xEFFFFFFB:
        raise RuntimeError("host cgroup ancestry is hidden by a private cgroup namespace")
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
    mount = hierarchy()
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
