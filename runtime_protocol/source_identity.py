"""Capture a deterministic identity for a pair of source Git checkouts."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


class SourceIdentityError(ValueError):
    """The requested source checkouts could not be observed reliably."""


def _git(root: Path, *args: str, input: bytes | None = None) -> bytes:
    # The explicit checkout paths are the source of truth. Inherited Git
    # variables can redirect -C to a different index, worktree, or object store.
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    try:
        result = subprocess.run(
            ["git", "-C", os.fspath(root), *args],
            env=env,
            stdin=subprocess.DEVNULL if input is None else None,
            input=input,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            timeout=30,
        )
        return result.stdout
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise SourceIdentityError(f"cannot inspect Git checkout ({args[0]}) at {root}") from exc


def _frame(hasher: "hashlib._Hash", label: bytes, value: bytes) -> None:
    hasher.update(len(label).to_bytes(8, "big"))
    hasher.update(label)
    hasher.update(len(value).to_bytes(8, "big"))
    hasher.update(value)


def _untracked(root: Path) -> list[bytes]:
    return [path for path in _git(root, "ls-files", "--others", "--exclude-standard", "-z").split(b"\0") if path]


def _head(root: Path) -> str:
    head = _git(root, "rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii", "strict")
    if len(head) not in (40, 64) or any(c not in "0123456789abcdef" for c in head):
        raise SourceIdentityError(f"Git returned an invalid full commit ID for {root}")
    return head


def _resolve_checkout_root(root: Path) -> Path:
    """Resolve an explicit absolute worktree root without observing its contents."""
    root = Path(root)
    if not root.is_absolute():
        raise SourceIdentityError(f"source checkout path must be absolute: {root}")
    if not root.is_dir():
        raise SourceIdentityError(f"source checkout is not a directory: {root}")
    try:
        return root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SourceIdentityError(f"cannot resolve source checkout: {root}") from exc


def _marker_git_dir(root: Path) -> Path:
    """Resolve the Git directory named by ``root``'s ``.git`` marker, without Git.

    The marker is the same authority :func:`validate_checkout_root` cross-checks
    against ``git rev-parse --absolute-git-dir``.  Reading it directly lets the
    unchanged-checkout cache locate its file without starting a Git process, and
    a marker that disagrees with Git is refused by the full capture as before.
    """
    marker = root / ".git"
    info = marker.lstat()
    if stat.S_ISDIR(info.st_mode):
        return marker.resolve(strict=True)
    if stat.S_ISREG(info.st_mode):
        data = marker.read_bytes()
        prefix = b"gitdir: "
        if not data.startswith(prefix):
            raise SourceIdentityError(f"invalid Git worktree marker: {marker}")
        target = Path(os.fsdecode(data[len(prefix):].rstrip(b"\r\n")))
        if not target.is_absolute():
            target = marker.parent / target
        return target.resolve(strict=True)
    raise SourceIdentityError(f"source checkout has no usable .git marker: {root}")


def validate_checkout_root(root: Path) -> Path:
    """Admit an explicit absolute worktree root without capturing its contents."""
    root = _resolve_checkout_root(root)
    try:
        # rev-parse emits a newline terminator; a top-level worktree's prefix
        # is exactly that terminator, while a nested directory has more bytes.
        prefix = _git(root, "rev-parse", "--show-prefix")
        if prefix != b"\n":
            raise SourceIdentityError(f"source path is not the root of its Git checkout: {root}")
        actual_git_dir = Path(os.fsdecode(_git(root, "rev-parse", "--absolute-git-dir").removesuffix(b"\n")))
        actual_git_dir = actual_git_dir.resolve(strict=True)
        expected_git_dir = _marker_git_dir(root)
    except SourceIdentityError:
        raise
    except (OSError, RuntimeError, UnicodeError, subprocess.SubprocessError) as exc:
        raise SourceIdentityError(f"cannot bind Git metadata to source checkout: {root}") from exc
    if actual_git_dir != expected_git_dir:
        raise SourceIdentityError(f"source path is not the root of its Git checkout: {root}")
    return root


def _blob_ids(root: Path, paths: list[bytes]) -> list[bytes]:
    """Hash raw files using Git's quoted pathname input."""
    if not paths:
        return []
    # Quoting every byte makes newlines, quotes and non-UTF-8 names unambiguous
    # to Git's --stdin-paths parser. Prefix prevents option-like pathnames.
    quotes = [f"\\{byte:03o}".encode("ascii") for byte in range(256)]

    def batch(items: list[bytes]) -> list[bytes]:
        encoded = b"".join(
            b'"' + b"".join(quotes[byte] for byte in b"./" + path) + b'"\n'
            for path in items
        )
        result = _git(root, "hash-object", "--no-filters", "--stdin-paths", input=encoded).splitlines()
        if len(result) != len(items):
            raise SourceIdentityError(f"Git returned incomplete raw blob hashes at {root}")
        return result

    if len(paths) < 512:
        return batch(paths)

    # Hash interleaved slices concurrently, then restore path order.
    workers = 4
    batches = (paths[offset::workers] for offset in range(workers))
    result = [b""] * len(paths)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for offset, hashes in enumerate(pool.map(batch, batches)):
            result[offset::workers] = hashes
    return result


def _worktree_rows(root: Path, paths: list[bytes], *, allow_directories: bool, object_format: str) -> list[tuple[bytes, bytes, bytes]]:
    """Frame path/type/mode metadata around Git's raw blob hashes.

    One metadata observation per path is enough here: capture_source_identity
    compares two complete observations, including hashes, of both checkouts.
    Symlinks hash their link text, never the referent (which may not exist).
    Only tracked replacements can be directories: Git may enumerate an entire
    untracked nested checkout as one directory, hiding its source files.
    """
    rows = []
    regular = []
    for relative in sorted(set(paths)):
        path = root / os.fsdecode(relative)
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            rows.append((relative, b"missing", b""))
            continue
        if stat.S_ISREG(mode):
            rows.append((relative, b"100755" if mode & 0o111 else b"100644", b""))
            regular.append(relative)
        elif stat.S_ISLNK(mode):
            target = os.fsencode(os.readlink(path))
            blob = b"blob " + str(len(target)).encode("ascii") + b"\0" + target
            oid = hashlib.new(object_format, blob).hexdigest().encode("ascii")
            rows.append((relative, b"120000", oid))
        elif stat.S_ISDIR(mode):
            if not allow_directories:
                raise SourceIdentityError(f"untracked source directory is unsupported: {path}")
            # Git can omit a nested checkout replacing an indexed file from
            # untracked enumeration entirely. Refuse its marker without walking
            # the directory or treating ordinary directory replacements as repos.
            try:
                (path / ".git").lstat()
            except FileNotFoundError:
                pass
            else:
                raise SourceIdentityError(f"nested source checkout is unsupported: {path}")
            rows.append((relative, b"040000", b""))
        else:
            raise SourceIdentityError(f"unsupported source filesystem entry: {path}")
    hashes = dict(zip(regular, _blob_ids(root, regular)))
    return [(path, mode, hashes.get(path, oid)) for path, mode, oid in rows]


def _capture_repo(root_arg: Path) -> tuple[str, bytes, bool, tuple]:
    root = validate_checkout_root(root_arg)
    head = _head(root)
    # Gitlinks have independent worktrees and need recursive capture. Fail closed until
    # that representation is supported rather than treating their pointer as clean.
    index = _git(root, "ls-files", "--stage", "-z")
    if any(record.startswith(b"160000 ") for record in index.split(b"\0") if record):
        raise SourceIdentityError(f"submodules are not supported for source identity: {root}")
    # ls-files -v lowercases assume-unchanged tags and uses S for skip-worktree.
    flags = _git(root, "ls-files", "-v", "-z")
    if any((record[:1].islower() or record.startswith(b"S ")) for record in flags.split(b"\0") if record):
        raise SourceIdentityError(f"assume-unchanged/skip-worktree entries are unsupported: {root}")
    expected = _git(root, "ls-tree", "-rz", "--full-tree", head)
    expected_rows: list[tuple[bytes, bytes, bytes]] = []
    for row in expected.split(b"\0"):
        if not row:
            continue
        metadata, relative = row.split(b"\t", 1)
        mode, kind, oid = metadata.split(b" ", 2)
        if mode == b"160000" or kind != b"blob":
            raise SourceIdentityError(f"submodules or unsupported tree entries are not supported: {root}")
        expected_rows.append((relative, mode, oid))
    expected_rows.sort(key=lambda item: item[0])
    object_format = "sha1" if len(head) == 40 else "sha256"
    unknown = _worktree_rows(root, _untracked(root), allow_directories=False, object_format=object_format)
    tracked_paths = [row.split(b"\t", 1)[1] for row in index.split(b"\0") if row]
    tracked = _worktree_rows(root, tracked_paths, allow_directories=True, object_format=object_format)
    for _, mode, oid in tracked + unknown:
        if mode in (b"100644", b"100755", b"120000") and (
            len(oid) != len(head) or any(c not in b"0123456789abcdef" for c in oid)
        ):
            raise SourceIdentityError(f"Git returned an invalid raw blob hash at {root}")
    index_rows = []
    for record in index.split(b"\0"):
        if not record:
            continue
        metadata, relative = record.split(b"\t", 1)
        mode, oid, stage = metadata.split(b" ", 2)
        index_rows.append((relative, mode, oid, stage))
    index_rows.sort()
    expected_index = [(relative, mode, oid, b"0") for relative, mode, oid in expected_rows]
    dirty = bool(unknown or index_rows != expected_index or tracked != expected_rows)
    digest = hashlib.sha256()
    for relative, mode, oid, stage in index_rows:
        _frame(digest, b"index-row", b"\0".join((relative, mode, oid, stage)))
    for label, rows in ((b"tracked", tracked), (b"untracked", unknown)):
        for relative, mode, oid in rows:
            _frame(digest, label + b"-path", relative)
            _frame(digest, label + b"-entry", b"\0".join((mode, oid)))
    signature = (head, index_rows, flags, tuple(tracked), tuple(unknown))
    return head, digest.digest(), dirty, signature


# ---------------------------------------------------------------------------
# Unchanged-checkout cache
#
# ``capture_source_identity`` runs on every connect and every owner probe, and a
# real pair of checkouts costs tens of Git processes: both trees are walked for
# tracked and untracked paths, every tracked file's raw bytes are hashed through
# ``git hash-object``, and the whole pair is observed twice for the race check.
# Almost every call sees a checkout that has not changed since the last one, so
# the identity is remembered in the Runtime checkout's Git directory and reused
# while a Git-free observation of the *whole* pair is byte-for-byte the one the
# cached identity was captured against.
#
# The observation covers every worktree entry (path, file type, permission bits,
# size, inode and nanosecond mtime/ctime) plus the Git metadata that any other
# identity input derives from: ``HEAD`` and the ref it names, the index, packed
# refs, the local config and the local excludes.  A ``ctime`` cannot be set from
# userspace, so a same-size edit in place still changes the observation; a change
# that the observation cannot see (an unreadable directory, a missing marker, a
# malformed cache) simply falls back to a real capture, which stays the only
# authority on the returned identity.

_CACHE_NAME = "astrid-source-identity.json"
_CACHE_SCHEMA = 1
_MAX_TREE_ENTRIES = 250_000


def _state_bytes(info: os.stat_result) -> bytes:
    """Frame the filesystem facts a changed file cannot keep unchanged."""
    return b"%d\0%d\0%d\0%d\0%d\0%d" % (
        info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_ino, info.st_dev,
    )


def _worktree_state(root: Path) -> bytes | None:
    """Digest every worktree entry below ``root`` without reading file contents.

    ``None`` means the observation was incomplete (an unreadable directory, more
    entries than the cache will reason about) and the caller must capture afresh.
    """
    hasher = hashlib.sha256()
    pending = [(root, b"")]
    seen = 0
    while pending:
        directory, prefix = pending.pop()
        try:
            with os.scandir(directory) as scan:
                entries = []
                for entry in scan:
                    if entry.name == ".git":
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        info = None
                    entries.append((entry.name, entry.path, info))
        except OSError:
            return None
        entries.sort(key=lambda item: item[0])
        for name, path, info in entries:
            seen += 1
            if seen > _MAX_TREE_ENTRIES:
                return None
            relative = prefix + os.fsencode(name)
            if info is None:
                _frame(hasher, b"worktree-missing", relative)
                continue
            _frame(hasher, b"worktree-entry", relative + b"\0" + _state_bytes(info))
            if stat.S_ISDIR(info.st_mode):
                pending.append((Path(path), relative + b"/"))
    return hasher.digest()


def _common_git_dir(git_dir: Path) -> Path | None:
    """The shared Git directory of a linked worktree, or ``None``."""
    try:
        target = (git_dir / "commondir").read_text(encoding="utf-8", errors="surrogateescape").strip()
    except OSError:
        return None
    if not target:
        return None
    path = Path(target)
    if not path.is_absolute():
        path = git_dir / path
    try:
        return path.resolve(strict=True)
    except (OSError, RuntimeError):
        return None


def _git_state(git_dir: Path) -> bytes | None:
    """Digest the Git metadata a source identity derives from, without Git."""
    try:
        head = (git_dir / "HEAD").read_bytes()
    except OSError:
        return None
    hasher = hashlib.sha256()
    _frame(hasher, b"HEAD", head)
    # The Git directory itself and its object store are deliberately not framed:
    # the cache file lives in the Git directory, and ``ls-tree HEAD`` is a pure
    # function of the framed HEAD, index and refs, so frame only those.
    watched = [git_dir / name for name in ("index", "packed-refs", "config", "info/exclude")]
    if head.startswith(b"ref: "):
        ref = os.fsdecode(head[len(b"ref: "):].strip())
        if ref:
            watched.append(git_dir / ref)
            common = _common_git_dir(git_dir)
            if common is not None and common != git_dir:
                watched.append(common / ref)
                watched.append(common / "packed-refs")
    for path in watched:
        try:
            info = path.lstat()
        except OSError:
            _frame(hasher, b"git-missing", os.fsencode(os.fspath(path)))
            continue
        _frame(hasher, b"git-file", os.fsencode(os.fspath(path)) + b"\0" + _state_bytes(info))
    return hasher.digest()


def _pair_state(runtime_checkout: Path, agent_checkout: Path) -> tuple[str, bytes, Path] | None:
    """Observe both checkouts without Git: ``(cache key, digest, cache path)``."""
    try:
        runtime_root = _resolve_checkout_root(runtime_checkout)
        runtime_git_dir = _marker_git_dir(runtime_root)
        agent_root = _resolve_checkout_root(agent_checkout)
        agent_git_dir = _marker_git_dir(agent_root)
    except (OSError, RuntimeError, UnicodeError, SourceIdentityError):
        return None
    hasher = hashlib.sha256()
    for label, root, git_dir in ((b"runtime", runtime_root, runtime_git_dir), (b"agent", agent_root, agent_git_dir)):
        worktree = _worktree_state(root)
        metadata = _git_state(git_dir)
        if worktree is None or metadata is None:
            return None
        _frame(hasher, label + b"-worktree", worktree)
        _frame(hasher, label + b"-git", metadata)
    key = f"{os.fspath(runtime_root)}\0{os.fspath(agent_root)}"
    return key, hasher.digest(), runtime_git_dir / _CACHE_NAME


def _is_source_identity(value) -> bool:
    """Whether ``value`` is exactly the identity this module returns."""
    if not isinstance(value, dict) or set(value) != {
        "release", "managed_by", "runtime_head", "agent_head", "dirty", "dirty_hash",
    }:
        return False
    if value["release"] != 0 or value["managed_by"] != "source" or type(value["dirty"]) is not bool:
        return False
    for field in ("runtime_head", "agent_head"):
        head = value[field]
        if not isinstance(head, str) or len(head) not in (40, 64):
            return False
        if any(character not in "0123456789abcdef" for character in head):
            return False
    dirty_hash = value["dirty_hash"]
    return (isinstance(dirty_hash, str) and len(dirty_hash) == 64
            and all(character in "0123456789abcdef" for character in dirty_hash))


def _read_cached_identity(path: Path, key: str, digest: bytes) -> dict | None:
    try:
        document = json.loads(path.read_bytes())
    except (OSError, ValueError, UnicodeError):
        return None
    if (not isinstance(document, dict) or document.get("schema") != _CACHE_SCHEMA
            or document.get("key") != key or document.get("digest") != digest.hex()):
        return None
    identity = document.get("identity")
    return dict(identity) if _is_source_identity(identity) else None


def _write_cached_identity(path: Path, key: str, digest: bytes, identity: dict) -> None:
    """Publish ``identity`` for ``key``/``digest``; a failed write is not fatal."""
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    payload = json.dumps(
        {"schema": _CACHE_SCHEMA, "key": key, "digest": digest.hex(), "identity": identity},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    try:
        handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(handle, payload)
        finally:
            os.close(handle)
        os.replace(temporary, path)
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass


def capture_source_identity(runtime_checkout: Path, agent_checkout: Path) -> dict:
    """Return a content-sensitive, deterministic identity for both source trees.

    Dirty trees are valid inputs. Ignored files and filesystem timestamps do not
    contribute to the digest. Tracked bytes are compared with the HEAD blob bytes,
    so checkout transformations such as autocrlf or smudge filters count as dirty
    when they differ from the committed raw blob. Git inspection failures and
    unsupported submodules raise :class:`SourceIdentityError`.

    The identity is remembered in the Runtime checkout's Git directory and
    returned without a Git process while the pair's Git-free observation is
    unchanged; every other call, and every state the observation cannot describe,
    runs the full Git capture below.
    """
    state = _pair_state(Path(runtime_checkout), Path(agent_checkout))
    if state is not None:
        cache_key, state_digest, cache_path = state
        cached = _read_cached_identity(cache_path, cache_key, state_digest)
        if cached is not None:
            return cached
    try:
        runtime_head, runtime_state, runtime_dirty, runtime_signature = _capture_repo(Path(runtime_checkout))
        agent_head, agent_state, agent_dirty, agent_signature = _capture_repo(Path(agent_checkout))
        # Re-observe the whole pair so a head/index transition between the first
        # checkout and the second, or during pair capture, cannot slip through.
        runtime_again = _capture_repo(Path(runtime_checkout))
        agent_again = _capture_repo(Path(agent_checkout))
        if runtime_signature != runtime_again[3] or agent_signature != agent_again[3]:
            raise SourceIdentityError("source checkouts changed during identity capture")
    except (OSError, UnicodeError, ValueError) as exc:
        if isinstance(exc, SourceIdentityError):
            raise
        raise SourceIdentityError("invalid source checkout state") from exc
    digest = hashlib.sha256()
    _frame(digest, b"runtime-head", runtime_head.encode("ascii"))
    _frame(digest, b"runtime-state", runtime_state)
    _frame(digest, b"agent-head", agent_head.encode("ascii"))
    _frame(digest, b"agent-state", agent_state)
    identity = {
        "release": 0,
        "managed_by": "source",
        "runtime_head": runtime_head,
        "agent_head": agent_head,
        "dirty": runtime_dirty or agent_dirty,
        "dirty_hash": digest.hexdigest(),
    }
    if state is not None:
        _write_cached_identity(cache_path, cache_key, state_digest, identity)
    return identity


# ---------------------------------------------------------------------------
# Loaded-file manifest
#
# A source owner's whole-tree identity says "what a client would run", not
# "what the owner runs". Python code the owner already imported cannot change
# underneath it, so only edits to files the owner actually loaded can make a
# client incompatible. The owner therefore publishes ``{key: sha256}`` for every
# module it has loaded from the two checkouts; clients re-hash just those files.
# Keys are ``runtime:<posix path>`` or ``agent:<posix path>`` relative to the
# respective checkout root.

MANIFEST_FIELD = "loaded_manifest"
_ROOT_LABELS = ("runtime", "agent")
_MAX_MANIFEST_ENTRIES = 50_000


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class LoadedSourceManifest:
    """Hashes of the source files an owner process has loaded from two checkouts.

    ``refresh`` scans ``sys.modules`` and hashes each newly seen file once; a
    recorded file is never re-hashed, so the manifest describes the bytes as of
    first sight. It runs at owner start and on every owner identity probe.
    """

    def __init__(self, runtime_checkout: Path, agent_checkout: Path):
        import threading
        roots = []
        for label, root in zip(_ROOT_LABELS, (runtime_checkout, agent_checkout)):
            for candidate in {os.path.abspath(root), os.path.realpath(root)}:
                roots.append((label, candidate))
        # Longest root first so a nested checkout is attributed to the inner one.
        self._roots = sorted(roots, key=lambda item: len(item[1]), reverse=True)
        self._entries: dict[str, str] = {}
        self._lock = threading.Lock()

    def _key(self, filename: str) -> str | None:
        for candidate in {os.path.abspath(filename), os.path.realpath(filename)}:
            for label, root in self._roots:
                try:
                    relative = os.path.relpath(candidate, root)
                except ValueError:
                    continue
                if relative == os.curdir or relative == os.pardir or relative.startswith(os.pardir + os.sep):
                    continue
                return f"{label}:{Path(relative).as_posix()}"
        return None

    def record(self, key: str, digest: str, *, overwrite: bool) -> None:
        with self._lock:
            if overwrite or key not in self._entries:
                self._entries[key] = digest

    def install(self) -> None:
        """Hash guarded source files at the moment they are imported.

        One process-wide finder sits at the front of ``sys.meta_path`` and asks
        the remaining finders (``PathFinder`` and e.g. editable-install
        finders) for the spec, returning it unchanged except that, for a
        ``SourceFileLoader`` whose origin lies inside an installed manifest's
        root, the loader instance records the sha256 of the bytes it compiles.
        Other loaders and paths are ignored; import semantics do not change.
        """
        import sys
        with _ACTIVE_LOCK:
            if self not in _ACTIVE:
                _ACTIVE.append(self)
            if _FINDER not in sys.meta_path:
                sys.meta_path.insert(0, _FINDER)
        # The one approximation: modules imported before this finder existed
        # are hashed here, at first sight, moments after they were loaded at
        # startup. Everything imported later is hashed by the finder.
        self.refresh()

    def uninstall(self) -> None:
        import sys
        with _ACTIVE_LOCK:
            if self in _ACTIVE:
                _ACTIVE.remove(self)
            if not _ACTIVE and _FINDER in sys.meta_path:
                sys.meta_path.remove(_FINDER)

    def refresh(self) -> dict[str, str]:
        import sys
        with self._lock:
            for module in list(sys.modules.values()):
                filename = getattr(module, "__file__", None)
                if not isinstance(filename, str) or not filename:
                    continue
                key = self._key(filename)
                if key is None or key in self._entries:
                    continue
                try:
                    self._entries[key] = hash_file(Path(filename))
                except OSError:
                    continue
            return dict(self._entries)


_ACTIVE: list[LoadedSourceManifest] = []
_ACTIVE_LOCK = __import__("threading").Lock()


class _HashingFinder:
    """``sys.meta_path`` finder that delegates and instruments guarded source loaders."""

    def find_spec(self, name, path=None, target=None):
        import sys
        from importlib.machinery import SourceFileLoader
        spec = None
        for finder in list(sys.meta_path):
            if finder is self:
                continue
            find = getattr(finder, "find_spec", None)
            if find is None:
                continue
            spec = find(name, path, target)
            if spec is not None:
                break
        if spec is None:
            return None
        loader, origin = spec.loader, spec.origin
        if isinstance(loader, SourceFileLoader) and isinstance(origin, str) and spec.has_location:
            targets = []
            for manifest in list(_ACTIVE):
                key = manifest._key(origin)
                if key is not None:
                    targets.append((manifest, key))
            if targets:
                self._instrument(loader, origin, targets)
        return spec

    @staticmethod
    def _instrument(loader, origin: str, targets) -> None:
        get_data, get_code = loader.get_data, loader.get_code
        seen = []

        def record(digest):
            for manifest, key in targets:
                manifest.record(key, digest, overwrite=True)

        def hashing_get_data(path):
            data = get_data(path)
            if os.fspath(path) == origin:
                # The exact source bytes that are about to be compiled.
                record(hashlib.sha256(data).hexdigest())
                seen.append(True)
            return data

        def hashing_get_code(fullname):
            seen.clear()
            code = get_code(fullname)
            if not seen:  # served from bytecode: hash the file at this moment
                try:
                    record(hash_file(Path(origin)))
                except OSError:
                    pass
            return code

        loader.get_data, loader.get_code = hashing_get_data, hashing_get_code


_FINDER = _HashingFinder()


def validate_manifest(value) -> dict[str, str] | None:
    """Return a well-formed non-empty manifest, or None (fail closed)."""
    if not isinstance(value, dict) or not value or len(value) > _MAX_MANIFEST_ENTRIES:
        return None
    for key, digest in value.items():
        if not isinstance(key, str) or not isinstance(digest, str):
            return None
        label, _, relative = key.partition(":")
        parts = relative.split("/")
        if (label not in _ROOT_LABELS or not relative or relative.startswith("/")
                or any(part in ("", ".", "..") for part in parts)):
            return None
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            return None
    return dict(value)


def changed_manifest_files(manifest: dict[str, str], runtime_checkout: Path,
                           agent_checkout: Path) -> list[str]:
    """Sorted manifest keys whose bytes on disk differ or are missing."""
    roots = {"runtime": Path(runtime_checkout), "agent": Path(agent_checkout)}
    changed = []
    for key in sorted(manifest):
        label, _, relative = key.partition(":")
        try:
            current = hash_file(roots[label] / relative)
        except OSError:
            current = None
        if current != manifest[key]:
            changed.append(key)
    return changed
