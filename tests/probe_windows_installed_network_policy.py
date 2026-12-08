"""Proof overlay only: record #682 controls; never alter network policy."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading


CHILD = r'''
import asyncio, json, os, socket, sys
from astrid.core.execution import network_policy as guard
allowed, denied = json.loads(sys.argv[1])
before = socket.socket.connect
os.environ['ASTRID_NETWORK_POLICY'] = json.dumps({
    'allowed_protocols': ['dns', 'tcp'],
    'allowed_destinations': ['127.0.0.1:' + str(allowed)],
})
os.environ['ASTRID_NETWORK_EVIDENCE'] = sys.argv[2]
installed = guard.install_from_environment(strict=True)
report = {'python': sys.executable, 'python_version': sys.version.split()[0],
          'guard_module': guard.__file__, 'guard_installed': bool(installed and guard._INSTALLED),
          'connect_hook_changed': socket.socket.connect is not before}
def synchronous(port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(('127.0.0.1', port))
            client.sendall(b'P')
            return 'exchanged' if client.recv(1) == b'Q' else 'bad_reply'
    except guard.NetworkPolicyError:
        return 'denied'
    except Exception as error:
        return 'error:' + type(error).__name__
async def asynchronous(port):
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection('127.0.0.1', port, family=socket.AF_INET), 5)
        writer.write(b'P')
        await asyncio.wait_for(writer.drain(), 5)
        result = await asyncio.wait_for(reader.readexactly(1), 5)
        return 'exchanged' if result == b'Q' else 'bad_reply'
    except guard.NetworkPolicyError:
        return 'denied'
    except Exception as error:
        return 'error:' + type(error).__name__
    finally:
        if writer is not None:
            writer.close()
            await writer.wait_closed()
async def controls():
    loop = asyncio.get_running_loop()
    report['default_loop'] = type(loop).__module__ + '.' + type(loop).__name__
    report['async_allow'] = await asynchronous(allowed)
    report['async_deny'] = await asynchronous(denied)
report['sync_allow'] = synchronous(allowed)
report['sync_deny'] = synchronous(denied)
try:
    asyncio.run(controls())
except Exception as error:
    report['loop_error'] = type(error).__name__
print(json.dumps(report, sort_keys=True), flush=True)
'''


def main():
    if sys.platform != "win32":
        raise RuntimeError("this proof requires the installed Windows interpreter")
    stopped = threading.Event()
    listeners, threads = [], []
    def serve(listener):
        while not stopped.is_set():
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with client:
                client.settimeout(5)
                try:
                    if client.recv(1) == b"P":
                        client.sendall(b"Q")
                except OSError:
                    pass
    try:
        for _ in range(2):
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen(8)
            listener.settimeout(0.25)
            listeners.append(listener)
            thread = threading.Thread(target=serve, args=(listener,), daemon=True)
            thread.start()
            threads.append(thread)
        ports = [listener.getsockname()[1] for listener in listeners]
        for port in ports:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as control:
                control.sendall(b"P")
                assert control.recv(1) == b"Q"
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("ASTRID_NETWORK_")}
        with tempfile.TemporaryDirectory(prefix="astrid-win-network-control-") as temporary:
            completed = subprocess.run(
                [sys.executable, "-I", "-c", CHILD, json.dumps(ports), str(Path(temporary) / "evidence.json")],
                cwd=temporary, env=environment, capture_output=True, text=True, timeout=40,
            )
        if completed.returncode != 0:
            print(json.dumps({"probe": "682", "control_setup": "child_failed",
                              "exit_code": completed.returncode}))
            return 1
        report = json.loads(completed.stdout)
        report.update(probe="682", both_listener_controls="exchanged",
                      confirmed_bypass=report.get("sync_deny") == "exchanged" or report.get("async_deny") == "exchanged")
        report["controls_complete"] = (
            report.get("guard_installed") is True and report.get("connect_hook_changed") is True
            and report.get("sync_allow") == report.get("async_allow") == "exchanged"
            and report.get("sync_deny") in {"denied", "exchanged"}
            and report.get("async_deny") in {"denied", "exchanged"}
        )
        rendered = json.dumps(report, sort_keys=True)
        print("WINDOWS_NETWORK_POLICY_CONTROL " + rendered, flush=True)
        output = Path(sys.argv[1])
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
        # A recorded bypass is a security finding, never silently a policy pass.
        # This probe's status records completeness only; the card cannot fix policy.
        return 0 if report["controls_complete"] else 1
    finally:
        stopped.set()
        for listener in listeners:
            listener.close()
        for thread in threads:
            thread.join(6)


if __name__ == "__main__":
    raise SystemExit(main())
