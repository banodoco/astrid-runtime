"""Linux Runtime owner rendezvous; the address selects a peer, not authority.

Only the daemon itself creates its listening socket. A controller authenticates
the original kernel peer against its selected full process identity and retains
the native reference independently of the connection. There is no server-side
RPC, request payload, or process signal.
"""
from __future__ import annotations

import hashlib
import socket
import threading

from . import process_binding


def _address(instance_id: str) -> bytes:
    if not isinstance(instance_id, str) or not instance_id:
        raise process_binding.ProcessBindingError("native Runtime owner instance is unavailable")
    # Abstract Linux names need no durable file and cannot leave stale socket
    # paths. A collision is a refusal, never authority to act on another peer.
    return b"\0astrid-runtime-owner-" + hashlib.sha256(instance_id.encode("utf-8")).hexdigest().encode("ascii")


class OwnerPeerListener:
    """A daemon-created listening socket, never inherited from a launcher."""
    def __init__(self, instance_id: str):
        self._closed = threading.Event()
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

    def _serve(self):
        while not self._closed.is_set():
            try:
                connection, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            # The controller's endpoint retains the listening peer's kernel
            # identity; closing this accepted endpoint transfers no authority.
            connection.close()

    def close(self):
        self._closed.set()
        self._socket.close()
        self._thread.join(timeout=2.0)
        if self._thread.is_alive():
            raise process_binding.ProcessBindingError("native Runtime owner listener did not close")


def retain_owner_peer(instance_id: str, *, expected):
    """Retain the actual daemon-origin peer; a missing channel always refuses."""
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
