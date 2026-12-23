"""Clone a regular file when the filesystem supports it, otherwise copy it safely."""

from __future__ import annotations

import ctypes
import errno
import os as _os
from .dirfd import filesystem as os
from pathlib import Path
import stat

from .dirfd import copy_file_at

_UNSUPPORTED = {errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.EINVAL}


def _descriptor_clone():
    """The platform's clone-from-descriptor call, or None where it does not exist.

    ``fclonefileat`` is Darwin-only. Windows has no ``ctypes.CDLL(None)`` (the
    process is not a shared library there), so it must never be reached.
    """
    if _os.name == "nt":
        return None
    try:
        libc = ctypes.CDLL(None, use_errno=True)
    except OSError:
        return None
    return getattr(libc, "fclonefileat", None)


def descriptor_clone_supported() -> bool:
    """True only where a clone-from-descriptor call exists (macOS)."""
    return _descriptor_clone() is not None


def clone_descriptor(source_fd: int, destination_fd: int, destination_name: str) -> bool:
    """Clone an already-open source into ``destination_fd``/``destination_name``.

    ``source_fd`` was opened and identity-checked by the caller, so the clone
    reads exactly that file even if its name is swapped underneath.  Returns
    False where no clone call exists (Windows, Linux); raises ``OSError`` for
    any other refusal from an available call.
    """
    clone = _descriptor_clone()
    if clone is None:
        return False
    clone.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    clone.restype = ctypes.c_int
    # The source is a descriptor this process already owns and the destination
    # name is one we chose, so no CLONE_NOFOLLOW flag is needed.
    result = clone(source_fd, destination_fd, os.fsencode(destination_name), 0)
    if result == 0:
        return True
    error = ctypes.get_errno()
    if error in _UNSUPPORTED:
        return False
    raise OSError(error, os.strerror(error), destination_name)


def normalize_clone(fd: int, path: str | Path) -> None:
    """Set a fresh clone to mode 0600 and strip inherited flags, xattrs and ACLs.

    A ``fclonefileat`` on some volumes copies the source's mode, BSD flags,
    extended attributes and ACLs; that would leak the creator's file metadata
    into Astrid's store, so every one of them is cleared.  Only the mode is
    load-bearing; the rest is best-effort because not every filesystem has them.
    """
    os.fchmod(fd, 0o600)
    _clear_flags(fd)
    _clear_xattrs(fd, path)
    _clear_acl(fd, path)


def _clear_flags(fd: int) -> None:
    fchflags = getattr(os, "fchflags", None)
    if fchflags is not None:  # macOS/BSD: clears st_flags wholesale.
        try:
            fchflags(fd, 0)
        except OSError:
            pass
        return
    # Linux inode flags (FS_IOC_SETFLAGS); clearing inherited immutable/append
    # bits matters if the source was so marked.  Best-effort on non-Linux.
    import fcntl
    import struct
    try:
        flags = struct.unpack("I", fcntl.ioctl(fd, 0x80086601, b"\0\0\0\0"))[0]  # FS_IOC_GETFLAGS
        if flags:
            fcntl.ioctl(fd, 0x40086602, struct.pack("I", 0))  # FS_IOC_SETFLAGS
    except (OSError, ImportError):
        pass


def _clear_xattrs(fd: int, path: str | Path) -> None:
    for target in (fd, os.fspath(path)):
        try:
            names = os.listxattr(target)
        except (AttributeError, OSError):
            continue
        for name in names:
            try:
                os.removexattr(target, name)
            except OSError:
                pass
        return


def _clear_acl(fd: int, path: str | Path) -> None:
    # On Linux an access ACL is the ``system.posix_acl_access`` xattr, already
    # cleared above.  Darwin keeps ACLs outside xattrs, so delete them here.
    if _os.name != "posix" or _os.uname().sysname != "Darwin":
        return
    libc = ctypes.CDLL(None, use_errno=True)
    delete = getattr(libc, "acl_delete_file_np", None)
    if delete is None:
        return
    delete.argtypes = [ctypes.c_char_p, ctypes.c_int]
    delete.restype = ctypes.c_int
    delete(os.fsencode(path), 0)


def clone_file(source: Path, destination: Path) -> bool:
    """Create destination with APFS clonefileat; return False for unsupported volumes."""
    if not hasattr(ctypes.CDLL(None), "clonefileat"):
        return False
    source_fd = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    destination_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        metadata = os.stat(source.name, dir_fd=source_fd, follow_symlinks=False)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"clone source is not a regular file: {source}")
        libc = ctypes.CDLL(None, use_errno=True)
        clonefileat = libc.clonefileat
        clonefileat.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        clonefileat.restype = ctypes.c_int
        # CLONE_NOFOLLOW is 1 on Darwin. Source entries were also lstat-checked.
        result = clonefileat(source_fd, os.fsencode(source.name), destination_fd, os.fsencode(destination.name), 1)
        if result == 0:
            return True
        error = ctypes.get_errno()
        if error in _UNSUPPORTED:
            return False
        raise OSError(error, os.strerror(error), str(source))
    finally:
        os.close(destination_fd)
        os.close(source_fd)


def clone_or_copy_file(source: Path, destination: Path, *, allow_copy: bool = True) -> str:
    """Materialize one file, preserving mode and rejecting symlinks."""
    if clone_file(source, destination):
        return "cloned"
    if not allow_copy:
        return "unsupported"
    source_fd = os.open(source.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    destination_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        copy_file_at(source_fd, source.name, destination_fd, destination.name)
    finally:
        os.close(destination_fd)
        os.close(source_fd)
    return "copied"
