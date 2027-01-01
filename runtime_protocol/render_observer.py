"""Runtime-owned context for the admitted render-observation path.

The descriptor is minted by the retained Runtime host launcher.  It is never
read from a task, profile overlay, or ambient ``ASTRID_*`` environment value.
The installed host is the only child that receives the write end; its admitted
render action is responsible for forwarding that exact descriptor to the real
renderer.
"""
from __future__ import annotations

import os
import re
import sys

from .errors import ConflictError


TIMELINE_OBSERVER_FD_ENV = "ASTRID_TIMELINE_OBSERVER_FD"
RUN_ID_RE = re.compile(r"[0-9a-f]{32}\Z")


def admitted_run_id(task_run_id, run_id) -> str:
    """Return only the Runtime-owned run identity for an admitted action."""
    if type(run_id) is not str or RUN_ID_RE.fullmatch(run_id) is None:
        raise ConflictError("admitted render run_id is missing or invalid")
    if task_run_id != run_id:
        raise ConflictError("admitted render run_id disagrees with task ownership")
    return run_id


def open_host_observer() -> tuple[int, int]:
    """Create a nonblocking Runtime-retained FIFO and host-only write end."""
    if os.name == "nt":
        _require_native_windows()
        read_fd, write_fd = os.pipe()
        try:
            for descriptor in (read_fd, write_fd):
                # Python 3.11 has no Windows os.set_blocking implementation.
                # Set the native anonymous-pipe mode, not a CRT approximation.
                _windows_pipe_nonblocking(descriptor)
                os.set_inheritable(descriptor, False)
            validate_windows_observer_write(write_fd)
            return read_fd, write_fd
        except BaseException:
            close_observer(read_fd)
            close_observer(write_fd)
            raise
    flags = os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        read_fd, write_fd = os.pipe2(flags)
    except AttributeError:
        read_fd, write_fd = os.pipe()
        try:
            for descriptor in (read_fd, write_fd):
                os.set_blocking(descriptor, False)
                os.set_inheritable(descriptor, False)
        except BaseException as primary:
            from . import platform as runtime_platform
            if runtime_platform.sys.platform == "darwin":
                # Both ends are owned as soon as pipe returns, including
                # when configuration of the first end fails. Release each
                # once and preserve the original setup/cancellation.
                for descriptor in (read_fd, write_fd):
                    try:
                        close_observer(descriptor)
                    except BaseException as cleanup:
                        if cleanup is not primary and not any(
                                existing is cleanup for existing in getattr(primary, "native_release_errors", ())):
                            primary.native_release_errors = (*getattr(primary, "native_release_errors", ()), cleanup)
                            primary.add_note("Additional Darwin observer release failed: " + str(cleanup))
            raise
    return read_fd, write_fd


def _require_native_windows() -> None:
    # A projected platform (for example a portable descriptor test) cannot
    # supply the Windows CRT or kernel pipe APIs on a POSIX host.
    if sys.platform != "win32":
        raise ConflictError("render observer is unavailable on Windows without a native Windows host")


def _windows_pipe_state(descriptor: int):
    _require_native_windows()
    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetFileType.argtypes = [wintypes.HANDLE]
    kernel.GetFileType.restype = wintypes.DWORD
    kernel.GetNamedPipeHandleStateW.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
    ]
    kernel.GetNamedPipeHandleStateW.restype = wintypes.BOOL
    handle = msvcrt.get_osfhandle(descriptor)
    state = wintypes.DWORD()
    # FILE_TYPE_PIPE alone also admits sockets. A successful pipe-state query
    # is required before this handle can be an observation pipe.
    if (kernel.GetFileType(handle) != 3 or not kernel.GetNamedPipeHandleStateW(
            handle, ctypes.byref(state), None, None, None, None, 0)):
        raise OSError("render observer is not an available native pipe")
    return kernel, handle, state


def _windows_pipe_nonblocking(descriptor: int) -> None:
    import ctypes
    from ctypes import wintypes

    kernel, handle, state = _windows_pipe_state(descriptor)
    kernel.SetNamedPipeHandleState.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.c_void_p,
    ]
    kernel.SetNamedPipeHandleState.restype = wintypes.BOOL
    state.value |= 1  # PIPE_NOWAIT; preserve the pipe's existing read mode.
    if not kernel.SetNamedPipeHandleState(handle, ctypes.byref(state), None, None):
        raise ctypes.WinError(ctypes.get_last_error())
    if not _windows_pipe_state(descriptor)[2].value & 1:
        raise OSError("render observer native pipe remained blocking")


def validate_windows_observer_write(descriptor: int) -> None:
    """Require a nonblocking pipe with native write-only data access.

    CRT access flags cannot establish this: the Windows worker reconstructs
    inherited CRT descriptors, while the original kernel access stays fixed.
    """
    import ctypes
    from ctypes import wintypes

    _kernel, handle, state = _windows_pipe_state(descriptor)

    class ObjectBasicInformation(ctypes.Structure):
        _fields_ = [("Attributes", wintypes.ULONG), ("GrantedAccess", wintypes.DWORD),
                    ("HandleCount", wintypes.ULONG), ("PointerCount", wintypes.ULONG),
                    ("Reserved", wintypes.ULONG * 10)]

    query = ctypes.WinDLL("ntdll").NtQueryObject
    query.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                      wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
    query.restype = ctypes.c_long
    information = ObjectBasicInformation()
    returned = wintypes.ULONG()
    if query(handle, 0, ctypes.byref(information), ctypes.sizeof(information), ctypes.byref(returned)) < 0:
        raise OSError("render observer native access is unavailable")
    # FILE_WRITE_DATA is required; FILE_READ_DATA would make it bidirectional.
    if not state.value & 1 or information.GrantedAccess & 3 != 2:
        raise ConflictError("render observer is not a nonblocking write-only native pipe")


def close_observer(descriptor: int | None) -> None:
    """Consume one close attempt; Darwin owners must see an uncertain result."""
    if descriptor is None:
        return
    try:
        os.close(descriptor)
    except OSError:
        from . import platform as runtime_platform
        if runtime_platform.sys.platform == "darwin":
            # Never retry this integer: the kernel may already have consumed
            # it and a different resource could acquire the same number.
            raise
        # Preserve the existing best-effort close contract for other users.
        pass
