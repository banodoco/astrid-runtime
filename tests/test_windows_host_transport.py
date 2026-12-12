"""38-10W: native one-way observer and exact same-PID isolated dispatch."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import pytest

from runtime_protocol import platform, render_observer as observer
from runtime_protocol import verified_host_launch as launch
from tests.lanes import requires_windows_process_and_lock_apis


pytestmark = requires_windows_process_and_lock_apis


def _close_process(process):
    if process is not None:
        try:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
        finally:
            process._runtime_job.close()


def test_windows_observer_is_one_way_nonblocking_and_bounded():
    reader, writer = observer.open_host_observer()
    try:
        assert not os.get_inheritable(reader) and not os.get_inheritable(writer)
        assert observer._windows_pipe_state(reader)[2].value & 1
        assert observer._windows_pipe_state(writer)[2].value & 1
        launch._validate_timeline_observer_fd(str(writer))
        assert os.write(writer, b"observer") == 8
        assert os.read(reader, 8) == b"observer"
        with pytest.raises(launch.HostLaunchError, match="admitted write pipe"):
            launch._validate_timeline_observer_fd(str(reader))
        # A full best-effort observation pipe must not hold up the host.
        start = time.monotonic()
        total = 0
        for _ in range(128):
            try:
                written = os.write(writer, b"x" * 65536)
            except OSError:
                break
            total += written
            if written < 65536:
                break
        else:
            pytest.fail("observer did not reach its bounded native pipe capacity")
        assert time.monotonic() - start < 5
        assert total < 128 * 65536
    finally:
        observer.close_observer(reader)
        observer.close_observer(writer)


def test_windows_observer_refuses_read_handle_relabelled_as_writable():
    from ctypes import wintypes
    import msvcrt

    reader, writer = observer.open_host_observer()
    relabelled = None
    try:
        kernel = platform._kernel()
        duplicate = wintypes.HANDLE()
        kernel.DuplicateHandle.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
                                          ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                                          wintypes.BOOL, wintypes.DWORD]
        kernel.DuplicateHandle.restype = wintypes.BOOL
        current = kernel.GetCurrentProcess()
        assert kernel.DuplicateHandle(current, msvcrt.get_osfhandle(reader), current,
                                      ctypes.byref(duplicate), 0, False, 2)
        relabelled = msvcrt.open_osfhandle(duplicate.value, os.O_WRONLY | os.O_BINARY)
        with pytest.raises(launch.HostLaunchError, match="admitted write pipe"):
            launch._validate_timeline_observer_fd(str(relabelled))
    finally:
        observer.close_observer(relabelled)
        observer.close_observer(reader)
        observer.close_observer(writer)


def test_windows_observer_refuses_blocking_file_socket_and_closed_descriptors(tmp_path):
    reader, writer = os.pipe()
    file_fd = os.open(tmp_path / "ordinary", os.O_CREAT | os.O_WRONLY, 0o600)
    left, right = socket.socketpair(socket.AF_INET)
    try:
        for descriptor in (writer, file_fd, right.fileno()):
            with pytest.raises(launch.HostLaunchError):
                launch._validate_timeline_observer_fd(str(descriptor))
        os.close(writer)
        with pytest.raises(launch.HostLaunchError):
            launch._validate_timeline_observer_fd(str(writer))
        writer = None
        for value in (None, 3, "03", "-1", "0", ""):
            with pytest.raises(launch.HostLaunchError, match="invalid"):
                launch._validate_timeline_observer_fd(value)
        with pytest.raises(launch.HostLaunchError):
            launch._validate_timeline_observer_fd(str(2 ** 80))
    finally:
        observer.close_observer(reader)
        observer.close_observer(writer)
        os.close(file_fd)
        left.close()
        right.close()


def test_windows_observer_refuses_native_duplex_pipe():
    from ctypes import wintypes
    import msvcrt
    import uuid

    kernel = platform._kernel()
    kernel.CreateNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                       wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                       wintypes.DWORD, ctypes.c_void_p]
    kernel.CreateNamedPipeW.restype = wintypes.HANDLE
    name = r"\\.\pipe\astrid-observer-test-" + uuid.uuid4().hex
    handle = kernel.CreateNamedPipeW(
        name,
        3 | 0x00080000, 1, 1, 4096, 4096, 0, None,
    )
    assert handle != wintypes.HANDLE(-1).value
    descriptor = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
    client = None
    try:
        kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                      ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel.CreateFileW.restype = wintypes.HANDLE
        client = kernel.CreateFileW(name, 0xC0000000, 0, None, 3, 0, None)
        assert client != wintypes.HANDLE(-1).value
        with pytest.raises(launch.HostLaunchError, match="admitted write pipe"):
            launch._validate_timeline_observer_fd(str(descriptor))
    finally:
        if client is not None and client != wintypes.HANDLE(-1).value:
            kernel.CloseHandle(client)
        os.close(descriptor)


def _probe_binding(root):
    mapping = {}
    for package in ("astrid", "astrid.core", "astrid.core.execution"):
        path = root.joinpath(*package.split("."), "__init__.py")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"")
        mapping[package] = {"path": str(path), "sha256": hashlib.sha256(b"").hexdigest(),
                            "package": True, "kind": "source"}
    host = root / "astrid/core/execution/generic_host.py"
    source = ("import json, os, sys\n"
              "fd = int(os.environ['ASTRID_TIMELINE_OBSERVER_FD'])\n"
              "assert not os.get_inheritable(fd)\n"
              "os.write(fd, b'host-observed')\n"
              "print(json.dumps({'pid': os.getpid(), 'python': sys.executable, "
              "'isolated': sys.flags.isolated, 'no_site': sys.flags.no_site, "
              "'utf8': sys.flags.utf8_mode, 'argv': sys.argv[1:]}), flush=True)\n").encode()
    host.write_bytes(source)
    mapping[launch.HOST_MODULE] = {"path": str(host), "sha256": hashlib.sha256(source).hexdigest(),
                                 "package": False, "kind": "source"}
    return launch.canonical({"schema_version": 1, "mode": launch.MODE,
                             "module": launch.HOST_MODULE, "mapping": mapping,
                             "host_argv": ["--native-probe"]})


def test_windows_installed_host_release_maps_native_stdlib_from_selected_root(tmp_path, monkeypatch):
    import _socket
    import _ssl
    import sysconfig
    from types import SimpleNamespace
    from runtime_protocol import local_worker_composition as composition

    assert sysconfig.get_config_var("DESTSHARED") is None
    _probe_binding(tmp_path)
    profile = SimpleNamespace(profile_digest="sha256:" + "1" * 64,
                              release_digest="sha256:" + "2" * 64, host_protocol={})
    config = {"source_checkout": str(tmp_path)}
    checked = []

    # This fixture supplies only the owner record. Inventory measurement,
    # native module locations and the resulting import map remain real.
    def verify_records(selected, selected_config):
        assert selected is profile and selected_config is config
        checked.append(True)

    monkeypatch.setattr(composition, "_verify_installed_host_records", verify_records)
    monkeypatch.setattr(composition, "_selected_profile_payload", lambda selected: {
        "profile_digest": selected.profile_digest,
    })
    monkeypatch.setattr(launch, "source_checkout_closure", lambda source: {"components": {}})
    release = composition._installed_host_release(profile, config)
    assert checked == [True]

    binding = release["import_binding"]
    native_root = Path(_socket.__file__).parent
    assert native_root == Path(_ssl.__file__).parent
    assert native_root == Path(sys.base_exec_prefix) / sys.platlibdir
    assert str(native_root) in [entry["path"] for entry in binding["import_roots"]]
    inventories = release["inventories"]
    runtime = inventories[binding["python_runtime_inventory_digest"]]
    mapping = launch._mapping(binding["import_roots"], inventories, runtime, trusted_local=True)
    native = next(inventories[entry["inventory_digest"]] for entry in binding["import_roots"]
                  if entry["path"] == str(native_root))
    for module in (_socket, _ssl):
        path = Path(module.__file__)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert native["files"][path.name] == digest
        assert mapping[module.__name__] == {"path": str(path), "sha256": digest,
                                            "package": False, "kind": "extension"}


def test_windows_verified_launcher_keeps_pid_interpreter_and_only_declared_writer(tmp_path):
    parent, child = socket.socketpair(socket.AF_INET)
    reader, writer = observer.open_host_observer()
    process = None
    launcher = Path(launch.__file__).absolute()
    argv = [sys.executable, "-X", "utf8", "-I", "-S", str(launcher),
            "--binding-fd", str(child.fileno()), "--launcher-sha256",
            hashlib.sha256(launcher.read_bytes()).hexdigest()]
    try:
        process = platform.spawn_tree(argv, pass_fds=(child.fileno(), writer), close_fds=True,
                                      env={**os.environ, "ASTRID_TIMELINE_OBSERVER_FD": str(writer)},
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        child.close()
        assert not os.get_inheritable(reader) and not os.get_inheritable(writer)
        observer.close_observer(writer)
        writer = None
        parent.settimeout(15)
        assert parent.recv(1) == launch.WINDOWS_BINDING_READY
        parent.sendall(_probe_binding(tmp_path))
        parent.close()
        output, error = process.communicate(timeout=30)
        assert process.returncode == 0, (output, error)
        assert json.loads(output) == {"pid": process.pid, "python": sys.executable,
                                      "isolated": 1, "no_site": 1, "utf8": 1,
                                      "argv": ["--native-probe"]}
        assert os.read(reader, 100) == b"host-observed"
    finally:
        parent.close()
        child.close()
        observer.close_observer(reader)
        observer.close_observer(writer)
        _close_process(process)


@pytest.mark.parametrize("edge", ["path", "digest", "extra", "no_site", "interpreter"])
def test_windows_verified_launcher_refuses_unselected_dispatch(tmp_path, edge):
    parent, child = socket.socketpair(socket.AF_INET)
    process = None
    launcher = Path(launch.__file__).absolute()
    argv = [sys.executable, "-X", "utf8", "-I", "-S", str(launcher),
            "--binding-fd", str(child.fileno()), "--launcher-sha256",
            hashlib.sha256(launcher.read_bytes()).hexdigest()]
    if edge == "path":
        other = tmp_path / "other.py"
        other.write_bytes(launcher.read_bytes())
        argv[5] = str(other)
    elif edge == "digest":
        argv[-1] = "0" * 64
    elif edge == "extra":
        argv.append("--extra")
    elif edge == "no_site":
        argv.remove("-S")
    elif edge == "interpreter":
        # The real bootstrap runs in the selected interpreter; the attempted
        # inner transition names a different one and must not enter the file.
        command = ("from runtime_protocol.windows_handoff import enter_module; "
                   "import json,sys; enter_module(json.loads(sys.argv[1]))")
        argv[0] = str(tmp_path / "other-python.exe")
        argv = [sys.executable, "-X", "utf8", "-I", "-c", command, json.dumps(argv)]
    try:
        process = platform.spawn_tree(argv, pass_fds=(child.fileno(),), close_fds=True,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        child.close()
        output, error = process.communicate(timeout=30)
        assert process.returncode != 0 and not output
        expected = {"path": "requires a Python module or command", "digest": "reviewed pin",
                    "extra": "launcher dispatch is invalid", "no_site": "launcher dispatch is invalid",
                    "interpreter": "requires the selected Python interpreter"}[edge]
        assert expected in error, error
    finally:
        parent.close()
        child.close()
        _close_process(process)


def test_windows_binding_refuses_a_socket_without_bootstrap_authority():
    # A real socket and valid decimal handle cannot manufacture adoption state.
    code = """
import socket
from runtime_protocol import platform
from runtime_protocol.errors import ConflictError
left, right = socket.socketpair(socket.AF_INET)
try:
    platform.handoff_adopt_socket(right.detach())
except ConflictError:
    print('refused')
else:
    raise AssertionError('unbound socket accepted')
finally:
    left.close()
"""
    completed = subprocess.run([sys.executable, "-I", "-c", code],
                               capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "refused"


@pytest.mark.parametrize("reader", [launch.read_source, launch._stream_member_digest])
def test_windows_retained_readers_preserve_binary_bytes(tmp_path, reader):
    path = tmp_path / "binary-member"
    original = b"before\r\nmiddle\x1aafter\r\n\x00\xff"
    path.write_bytes(original)
    expected = hashlib.sha256(original).hexdigest()
    assert reader(path, expected) == (original if reader is launch.read_source else None)

    # CRT text mode both collapses CRLF and treats Ctrl-Z as EOF.
    translated = hashlib.sha256(b"before\nmiddle").hexdigest()
    for wrong in ("0" * 64, translated):
        with pytest.raises(launch.HostLaunchError, match="differs from its reviewed pin"):
            reader(path, wrong)

    # Same-size replacement after the retained digest was measured.
    path.write_bytes(original[:-1] + b"\xfe")
    with pytest.raises(launch.HostLaunchError, match="differs from its reviewed pin"):
        reader(path, expected)


def test_windows_retained_interpreter_image_uses_binary_digest():
    image = Path(sys.executable).resolve(strict=True)
    original = image.read_bytes()
    expected = hashlib.sha256(original).hexdigest()
    assert original.startswith(b"MZ")
    assert launch._local_read(image, expected) == original
    assert launch._local_member_digest(image, expected) is None
    with pytest.raises(launch.HostLaunchError, match="differs from its reviewed pin"):
        launch._local_read(image, "0" * 64)
    with pytest.raises(launch.HostLaunchError, match="differs from its reviewed pin"):
        launch._local_member_digest(image, "0" * 64)
