"""Runtime owner rendezvous; the address selects a peer, not authority.

Only the daemon itself creates its listening socket. A controller authenticates
the original kernel peer against its selected full process identity and retains
the native reference independently of the connection. There is no server-side
RPC, request payload, or process signal.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import socket
import stat
import threading
import time

from . import platform, process_binding


def _address(instance_id: str) -> bytes | str:
    if not isinstance(instance_id, str) or not instance_id:
        raise process_binding.ProcessBindingError("native Runtime owner instance is unavailable")
    if process_binding.backend() == "darwin":
        parent = platform.handoff_socket_parent()
        observed = parent.lstat()
        if (not parent.is_absolute() or not stat.S_ISDIR(observed.st_mode)
                or stat.S_ISLNK(observed.st_mode)
                or (observed.st_mode & stat.S_IWOTH and not observed.st_mode & stat.S_ISVTX)):
            raise process_binding.ProcessBindingError("native Darwin owner socket parent is unsafe")
        root = parent / ("astrid-owner-" + hashlib.sha256(instance_id.encode("utf-8")).hexdigest())
        address = str(root / "s")
        if len(os.fsencode(address)) > 103:
            raise process_binding.ProcessBindingError("native Darwin owner socket path is too long")
        return address
    # Abstract Linux names need no durable file and cannot leave stale socket
    # paths. A collision is a refusal, never authority to act on another peer.
    return b"\0astrid-runtime-owner-" + hashlib.sha256(instance_id.encode("utf-8")).hexdigest().encode("ascii")


def _path_identity(path, *, directory):
    observed = path.lstat()
    if (not (stat.S_ISDIR(observed.st_mode) if directory else stat.S_ISSOCK(observed.st_mode))
            or not platform.is_owner_only(observed, directory=directory)):
        raise process_binding.ProcessBindingError("native Darwin owner socket path is not private")
    return observed.st_dev, observed.st_ino


def _append_release_error(primary, cleanup):
    if primary is not cleanup:
        primary.native_release_errors = (*getattr(primary, "native_release_errors", ()), cleanup)
        primary.add_note("Additional native Darwin owner rendezvous release failed: " + str(cleanup))


class OwnerPeerListener:
    """A daemon-created listening socket, never inherited from a launcher."""
    def __init__(self, instance_id: str):
        self._closed = threading.Event()
        if process_binding.backend() == "darwin":
            self._open_darwin(instance_id)
            return
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self._socket.settimeout(0.2)
            self._socket.bind(_address(instance_id))
            self._socket.listen(16)
            self._thread = threading.Thread(target=self._serve, name="runtime-owner-peer", daemon=True)
            self._thread.start()
        except BaseException:
            self._socket.close()
            raise

    def _open_darwin(self, instance_id):
        # A pathname is a rendezvous locator only. Never remove a preexisting
        # directory/socket on startup, even if it looks stale.
        self._darwin_root = Path(_address(instance_id)).parent
        self._darwin_socket_path = self._darwin_root / "s"
        self._darwin_root_identity = self._darwin_socket_identity = None
        self._darwin_released = False
        self._darwin_release_error = None
        self._darwin_connection_error = None
        self._socket = self._thread = None
        self._darwin_root.mkdir(mode=0o700, exist_ok=False)
        try:
            self._darwin_root_identity = _path_identity(self._darwin_root, directory=True)
            self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._socket.set_inheritable(False)
            self._socket.settimeout(0.2)
            self._socket.bind(str(self._darwin_socket_path))
            # Record the created entry before chmod so a refused chmod still
            # has a bounded cleanup obligation. Never follow a replacement.
            observed = self._darwin_socket_path.lstat()
            if not stat.S_ISSOCK(observed.st_mode) or observed.st_uid != platform.current_user():
                raise process_binding.ProcessBindingError("native Darwin owner socket creation changed")
            self._darwin_socket_identity = observed.st_dev, observed.st_ino
            platform.owner_only(self._darwin_socket_path)
            if (_path_identity(self._darwin_root, directory=True) != self._darwin_root_identity
                    or _path_identity(self._darwin_socket_path, directory=False) != self._darwin_socket_identity):
                raise process_binding.ProcessBindingError("native Darwin owner socket changed during setup")
            self._socket.listen(16)
            self._thread = threading.Thread(target=self._serve, name="runtime-owner-peer", daemon=True)
            self._thread.start()
        except BaseException as primary:
            try:
                self._close_darwin()
            except BaseException as cleanup:
                _append_release_error(primary, cleanup)
            raise

    def _close_darwin(self):
        if self._darwin_released:
            if self._darwin_release_error is not None:
                raise self._darwin_release_error
            return
        self._darwin_released = True
        self._closed.set()
        first = None

        def release(action):
            nonlocal first
            try:
                action()
            except BaseException as error:
                if first is None:
                    first = error
                else:
                    _append_release_error(first, error)

        if self._socket is not None:
            release(self._socket.close)
        if self._thread is not None and self._thread.ident is not None:
            def join():
                self._thread.join(timeout=3.0)
                if self._thread.is_alive():
                    raise process_binding.ProcessBindingError("native Darwin Runtime owner listener did not close")
            release(join)
        if self._darwin_connection_error is not None:
            if first is None:
                first = self._darwin_connection_error
            else:
                _append_release_error(first, self._darwin_connection_error)

        def remove_owned_path():
            if self._darwin_root_identity is None:
                raise process_binding.ProcessBindingError("native Darwin owner root creation remains uncertain")
            if _path_identity(self._darwin_root, directory=True) != self._darwin_root_identity:
                raise process_binding.ProcessBindingError("native Darwin owner root was replaced")
            if self._darwin_socket_identity is not None:
                observed = self._darwin_socket_path.lstat()
                if (not stat.S_ISSOCK(observed.st_mode)
                        or (observed.st_dev, observed.st_ino) != self._darwin_socket_identity):
                    raise process_binding.ProcessBindingError("native Darwin owner socket was replaced")
                self._darwin_socket_path.unlink()
            self._darwin_root.rmdir()
        release(remove_owned_path)
        self._darwin_release_error = first
        if first is not None:
            raise first

    def _serve(self):
        while not self._closed.is_set():
            try:
                connection, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            # Darwin captures the peer's Mach right while the connection
            # is live. Hold the accepted endpoint briefly until EOF; no
            # request bytes or server-side RPC can authorize any operation.
            if hasattr(self, "_darwin_root"):
                try:
                    connection.settimeout(0.2)
                    # A fixed transport-ready byte lets the client observe
                    # the actual daemon sender before capturing the native
                    # peer. It carries no identity or authority itself.
                    connection.sendall(b"\0")
                    deadline = time.monotonic() + 2.0
                    while not self._closed.is_set() and time.monotonic() < deadline:
                        try:
                            connection.recv(1)
                            break
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                except OSError:
                    pass
                finally:
                    try:
                        connection.close()
                    except BaseException as error:
                        self._darwin_connection_error = error
                        return
            else:
                # The Linux controller retains the original listening peer.
                connection.close()

    def close(self):
        if hasattr(self, "_darwin_root"):
            return self._close_darwin()
        self._closed.set()
        self._socket.close()
        self._thread.join(timeout=2.0)
        if self._thread.is_alive():
            raise process_binding.ProcessBindingError("native Runtime owner listener did not close")


def retain_owner_peer(instance_id: str, *, expected):
    """Retain the actual daemon-origin peer; a missing channel always refuses."""
    if process_binding.backend() == "darwin":
        return _retain_darwin_owner_peer(instance_id, expected=expected)
    handle = None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(2.0)
            connection.connect(_address(instance_id))
            handle = process_binding.retain_peer(connection, expected=expected)
            # An older kernel's peercred-only result is diagnostic, not custody.
            handle.verify(expected)
        return handle
    except (OSError, process_binding.ProcessBindingError) as exc:
        if handle is not None:
            handle.close()
        raise process_binding.ProcessBindingError(
            f"native Linux Runtime owner authority unavailable: {exc}"
        ) from exc
    except BaseException:
        if handle is not None:
            handle.close()
        raise


def _retain_darwin_owner_peer(instance_id, *, expected):
    handle = None
    try:
        address = Path(_address(instance_id))
        root_identity = _path_identity(address.parent, directory=True)
        socket_identity = _path_identity(address, directory=False)
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(2.0)
            connection.connect(str(address))
            if connection.recv(1) != b"\0":
                raise process_binding.ProcessBindingError("native Darwin owner rendezvous did not acknowledge")
            # The live kernel peer, not the file name or cached identity, is
            # the only source of retained native authority.
            handle = process_binding.retain_peer(connection, expected=expected)
            handle.verify(expected)
            if (_path_identity(address.parent, directory=True) != root_identity
                    or _path_identity(address, directory=False) != socket_identity):
                raise process_binding.ProcessBindingError("native Darwin owner socket was replaced")
        except BaseException as primary:
            try:
                connection.close()
            except BaseException as cleanup:
                _append_release_error(primary, cleanup)
            raise
        # A failed close also prevents transfer of the retained authority.
        connection.close()
        return handle
    except BaseException as primary:
        if handle is not None:
            try:
                handle.close()
            except BaseException as cleanup:
                _append_release_error(primary, cleanup)
        if isinstance(primary, OSError):
            raise process_binding.ProcessBindingError(
                f"native Darwin Runtime owner authority unavailable: {primary}") from primary
        raise
