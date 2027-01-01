"""Read-only, boot-bound container custody witness. Start from a root-owned install."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat

from .custody_setup import ContainerProfile, PrivilegedRole, _inspect_profile, _namespace_ids


_DIRECTORY = Path("/run/astrid-custody-witness")
_PROC = Path("/proc")
_RUN = Path("/run")
_SCOPE = "all-privileged-roles-visible-in-allocation"
_HASH = re.compile("[0-9a-f]{64}")
_BOOT = re.compile("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_ERROR = "container privileged image policy is unverified"


def _require(condition):
    if not condition:
        raise ValueError(_ERROR)


def _integer(value, minimum=1):
    return type(value) is int and minimum <= value < 2**64


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def _directory():
    for path in (*reversed(_DIRECTORY.parents), _DIRECTORY):
        st = path.lstat()
        _require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022)
    return _DIRECTORY


def _unique(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs))
    return result


def _policy():
    path = _directory() / "effective-policy.json"
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        _require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077)
        data = stream.read(1_048_577)
        _require(len(data) <= 1_048_576 and os.fstat(fd).st_ctime_ns == st.st_ctime_ns)
    policy = json.loads(data, object_pairs_hook=_unique)
    _require(set(policy) == {"schema", "scope", "boot_id", "namespaces", "uid", "gids",
                             "roles", "mountinfo_sha256", "deployment_policy_sha256"})
    _require(policy["schema"] == "astrid.custody-witness.v1" and policy["scope"] == _SCOPE)
    _require(_BOOT.fullmatch(policy["boot_id"]) and
             all(_HASH.fullmatch(policy[k]) for k in ("deployment_policy_sha256", "mountinfo_sha256")))
    uid, gids, ns = policy["uid"], policy["gids"], policy["namespaces"]
    _require(_integer(uid) and uid < 2**32-1 and isinstance(gids, list) and gids and
             all(_integer(gid) and gid < 2**32-1 for gid in gids) and len(set(gids)) == len(gids))
    _require(isinstance(ns, list) and len(ns) == 4 and all(_integer(v) for v in ns))
    roles = []
    for row in policy["roles"]:
        pid, tid, ticks, dev, ino, executable, argv, creds = row
        _require(all(_integer(n) for n in (pid, tid, ticks, ino)) and _integer(dev, 0))
        _require(_HASH.fullmatch(executable) and _HASH.fullmatch(argv) and isinstance(creds, list))
        roles.append(PrivilegedRole(pid, tid, ticks, dev, ino, executable, argv,
                                    tuple(bytes.fromhex(v) for v in creds)))
    _require(any(role.pid == role.tid == 1 for role in roles) and
             len({(r.pid, r.tid) for r in roles}) == len(roles))
    return (ContainerProfile(policy["boot_id"], tuple(ns), uid, frozenset(gids), frozenset(roles)),
            policy["mountinfo_sha256"], _digest(data))


def _scope(mount_digest):
    # Owner qualifies a complete proc view independently. Reject filtering, stacked
    # proc mounts, subtree mounts and paths overlaid below /proc even if misdeclared.
    data = (_PROC / "self/mountinfo").read_bytes()
    _require(_digest(data) == mount_digest)
    matches = []
    for row in data.splitlines():
        first, last = row.split(b" - ")
        fields = first.split()
        _require(not fields[4].startswith(b"/proc/"))
        if fields[4] == b"/proc":
            matches.append((fields, last.split()))
    _require(len(matches) == 1)
    fields, tail = matches[0]
    _require(fields[3] == b"/" and tail[0] == b"proc")
    for field in (*fields[5:], *tail[2:]):
        _require(all(not opt.startswith((b"hidepid=", b"subset=")) for opt in field.split(b",")))


def _peer(connection):
    from .linux_process_binding import _peer_credentials

    return _peer_credentials(connection)


def _send(connection, obj):
    connection.send(json.dumps(obj, separators=(",", ":")).encode())


def _read(connection):
    packet, ancillary, flags, _ = connection.recvmsg(2048)
    _require(packet and not flags and not ancillary)
    return json.loads(packet, object_pairs_hook=_unique)


def _observe(connection):
    pid, peer_uid, _ = _peer(connection)
    req = _read(connection)
    _require(set(req) == {"uid", "nonce"} and _HASH.fullmatch(req["nonce"]))
    profile, mount_digest, binding = _policy()
    _require(type(req["uid"]) is int and req["uid"] == profile.uid and peer_uid in (0, profile.uid))
    _require(_namespace_ids(_PROC / str(pid)) == profile.namespaces)
    _scope(mount_digest)
    _inspect_profile(profile.uid, profile, proc=_PROC, run=_RUN)
    _scope(mount_digest)
    _require(_policy()[2] == binding)
    _send(connection, {"nonce": req["nonce"], "uid": profile.uid, "boot": profile.boot_id,
                       "ns": profile.namespaces, "binding": binding})


def inspect_container(uid):
    from .linux_process_binding import _read_boot_id

    try:
        address = _directory() / "witness.sock"
        st = address.lstat()
        _require(stat.S_ISSOCK(st.st_mode) and st.st_uid == 0)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
            connection.settimeout(5)
            connection.connect(str(address))
            pid, owner, _ = _peer(connection)
            _require(pid > 0 and owner == 0)
            nonce = secrets.token_hex(32)
            _send(connection, {"uid": uid, "nonce": nonce})
            reply = _read(connection)
            ns = _namespace_ids(_PROC / "self")
            _require(set(reply) == {"nonce", "uid", "boot", "ns", "binding"} and
                     reply["nonce"] == nonce and type(reply["uid"]) is int and reply["uid"] == uid and
                     reply["boot"] == _read_boot_id(_PROC) and
                     reply["ns"] == list(ns) and _HASH.fullmatch(reply["binding"]))
            return reply["binding"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise RuntimeError(_ERROR) from exc


def main():
    _require(os.geteuid() == 0)
    address = _directory() / "witness.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        # Existing socket requires independent lifecycle reconciliation.
        listener.bind(str(address))
        address.chmod(0o666)
        listener.listen(8)
        while True:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(2)
                try:
                    _observe(connection)
                except (OSError, ValueError, KeyError, TypeError, RuntimeError, RecursionError):
                    # Closing the connection is refusal. Never release policy material.
                    pass


if __name__ == "__main__":
    main()
