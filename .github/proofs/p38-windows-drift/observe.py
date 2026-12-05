"""Opt-in observer for the frozen Plan 38 slice, not a product/test patch.

Loaded only by the separately admitted run.py child. Buffers are bounded and
never wrap. Only scalars/weakrefs survive callbacks; frame inspection, event
allocation and ctypes errcheck installation remain explicit observer effects.
"""
from __future__ import annotations

import ctypes
import gc
import os
from pathlib import Path
import sys
import sysconfig
import threading
import time
import weakref

from .win32 import ErrorState, Native, PTR, INVALID_HANDLE, scalar, unchanged_result


class Buffer:
    def __init__(self, capacity):
        self.slots = [None] * capacity
        self.used = 0
        self.dropped = 0

    def append(self, value):
        if self.used == len(self.slots):
            self.dropped += 1
            return False
        self.slots[self.used] = value
        self.used += 1
        return True

    def values(self):
        return self.slots[:self.used]


class Observer:
    def __init__(self, contract, root, arm):
        if arm not in ("B", "C"):
            raise ValueError("only B/C load the observer")
        self.contract, self.root, self.arm = contract, Path(root).resolve(), arm
        self.errors = ErrorState()  # B also preserves both error stores.
        self.native = Native(contract["bounds"]) if arm == "C" else None
        self.events = Buffer(contract["bounds"]["events"])
        self.censuses = Buffer(contract["bounds"]["censuses"])
        self.issues = set(contract["intrinsic_gaps"])
        self.node, self.phase = "", "bootstrap"
        self.depth, self.gc_epoch = 0, 0
        self.owners, self.locks = {}, {}
        self.serial, self.generation = 0, 0
        self.live, self.bound = {}, []
        self.owner_count = 0
        self.pending_retirements = 0
        self.collection, self.reports = [], []
        self.started = False
        self.main_tid = threading.get_ident()
        self.files = {str((self.root / p).resolve()): p for p in contract["sources"]}
        self.handoff = str((self.root / "runtime_protocol/windows_handoff.py").resolve())
        self.platform = str((self.root / "runtime_protocol/platform.py").resolve())
        self.target_file = str((self.root / "tests/test_windows_process_binding.py").resolve())
        self.subprocess_file = str((Path(sysconfig.get_path("stdlib")) / "subprocess.py").resolve())
        # Bound method objects are created once so identity checks are meaningful.
        self.profile_hook, self.trace_hook, self.gc_hook = self._profile, self._trace, self._gc
        self.saved_hooks = None

    def issue(self, reason):
        self.issues.add(reason)

    def event(self, kind, site=None, **fields):
        row = {"seq": self.events.used, "kind": kind, "arm": self.arm,
            "pid": os.getpid(), "tid": threading.get_native_id(),
            "time_ns": time.perf_counter_ns(), "node": self.node, "phase": self.phase,
            "site": site, "gc_epoch": self.gc_epoch, "probe_depth": self.depth, **fields}
        self.events.append(row)
        return row

    def guarded(self, function, *args):
        saved = self.errors.save()
        self.depth += 1
        try:
            function(*args)
        except Exception as exc:
            self.issue("CALLBACK_ERROR:" + type(exc).__name__)
        finally:
            self.depth -= 1
            self.errors.restore(saved)

    def site(self, frame):
        name = os.path.abspath(frame.f_code.co_filename)
        return {"file": self.files.get(name, "stdlib/subprocess.py" if name == self.subprocess_file else "uncovered"),
                "function": frame.f_code.co_qualname, "line": frame.f_lineno,
                "first_line": frame.f_code.co_firstlineno}

    def census(self, label):
        if not self.native:
            return
        if self.censuses.used >= len(self.censuses.slots):
            self.censuses.dropped += 1
            self.issue("CENSUS_CAPACITY")
            return
        index = self.censuses.used
        self.event("census_begin", label=label, census=index)
        result = self.native.census(label)
        result.update({"index": index, "node": self.node, "phase": self.phase,
                       "gc_epoch": self.gc_epoch, "probe_depth": self.depth})
        self.censuses.append(result)
        for problem in result["issues"]:
            self.issue(problem)
        self.event("census_end", label=label, census=index)

    def watched(self, obj, table, role):
        ident = id(obj)
        existing = table.get(ident)
        if existing and existing[1]() is obj:
            return existing[0]
        if self.serial >= self.contract["bounds"]["owners"]:
            self.issue("WEAKREF_REGISTRY_CAPACITY")
            return None
        self.serial += 1
        serial = self.serial
        def retired(_ref, serial=serial, role=role, ident=ident):
            saved = self.errors.save()
            try:
                self.guarded(self.retired, serial, role, ident)
            finally:
                self.errors.restore(saved)
        try:
            ref = weakref.ref(obj, retired)
        except TypeError:
            self.issue("WEAKREF_UNAVAILABLE:" + role)
            return None
        table[ident] = (serial, ref)
        self.event("owner_seen", owner=serial, role=role)
        return serial

    def retired(self, serial, role, ident):
        self.event("weakref_retired", owner=serial, role=role,
                   native_close_result="UNAVAILABLE" if role == "RLock" else "NOT_INFERRED")
        table = self.locks if role == "RLock" else self.owners
        table.pop(ident, None)
        self.pending_retirements += 1
        # Weakref callback can precede CPython's native semaphore close. A census
        # here would not prove retirement and would reenter object destruction.

    def owner(self, frame, obj, moment):
        if obj is None:
            return None
        owner = self.watched(obj, self.owners, "PeerHandle")
        data = object.__getattribute__(obj, "__dict__")
        handle = data.get("_handle")
        handle = handle if type(handle) is int else None
        lock = data.get("_lock")
        lock_serial = self.watched(lock, self.locks, "RLock") if lock is not None else None
        injected = []
        for name, line in (("_open_process", 60), ("_duplicate_process", 75), ("_handle_api", 43)):
            code = getattr(frame.f_globals.get(name), "__code__", None)
            if code is None or os.path.abspath(code.co_filename) != self.handoff or code.co_firstlineno != line:
                injected.append(name)
        generation = self.live.get(handle)
        provenance = ("observed_native_acquisition" if generation is not None else
                      "synthetic_injection_observed" if injected and handle is not None else "unresolved")
        # No query is issued for an owner's integer: only actual native callback
        # acquisitions and real PSS rows qualify for type queries.
        state = data.get("_close_state")
        self.event("owner_state", self.site(frame), owner=owner, lock=lock_serial,
                   handle=handle, generation=generation, provenance=provenance,
                   injection_names=injected, state=state if type(state) is str else None,
                   moment=moment)
        return owner

    def bind(self, dll, names):
        if not self.native:
            return
        for name in names:
            if len(self.bound) >= self.contract["bounds"]["native_generations"]:
                self.bound = [(ref, cb) for ref, cb in self.bound if ref() is not None]
                if len(self.bound) >= self.contract["bounds"]["native_generations"]:
                    self.issue("BINDING_REGISTRY_CAPACITY")
                    return
            fn = getattr(dll, name)
            if not self.native.matches_export(fn, name):
                self.issue("UNEXPECTED_NATIVE_BINDING:" + name)
                continue
            previous = getattr(fn, "errcheck", None)
            if previous is not None:
                if getattr(previous, "_p38_observer", None) is self:
                    continue
                self.issue("EXISTING_ERRCHECK:" + name)
                continue
            def callback(result, function, args, name=name):
                saved = self.errors.save()
                try:
                    return unchanged_result(result, self.errors,
                        lambda raw, state: self.native_result(name, raw, args, state),
                        lambda error: self.issue("ERRCHECK_ERROR:" + error), saved=saved)
                except Exception as exc:
                    self.issue("ERRCHECK_SETUP_ERROR:" + type(exc).__name__)
                    return result
                finally:
                    self.errors.restore(saved)
            callback._p38_observer = self
            ref = weakref.ref(fn)
            fn.errcheck = callback
            # Keep no product DLL/function object alive after its original owner.
            self.bound.append((ref, callback))
            self.event("binding_attached", api=name)

    def native_result(self, name, result, args, errors):
        self.depth += 1
        try:
            raw = scalar(result)
            frame = sys._getframe(3)  # discover actual product site below, never retain it
            while frame and os.path.abspath(frame.f_code.co_filename) not in self.files:
                frame = frame.f_back
            site = self.site(frame) if frame else None
            handle, source = None, None
            success = bool(raw)
            if name == "CreateToolhelp32Snapshot":
                success = raw not in (0, INVALID_HANDLE)
            if name in ("OpenProcess", "CreateToolhelp32Snapshot"):
                handle = raw if success else None
            elif name == "DuplicateHandle":
                source = scalar(args[1])
                if success:
                    handle = scalar(ctypes.cast(args[3], ctypes.POINTER(PTR))[0])
            elif name == "OpenProcessToken":
                if success:
                    handle = scalar(ctypes.cast(args[2], ctypes.POINTER(PTR))[0])
            elif name == "CloseHandle":
                handle = scalar(args[0])
            generation = self.live.get(handle)
            if name != "CloseHandle" and success:
                if handle in self.live:
                    self.issue("ACQUISITION_OVERLAPS_LIVE_GENERATION")
                if self.generation >= self.contract["bounds"]["native_generations"]:
                    self.issue("NATIVE_GENERATION_CAPACITY")
                    generation = None
                else:
                    self.generation += 1
                    generation = self.generation
                    self.live[handle] = generation
            # Publish the acquisition/close before any query releases the GIL.
            # Later type/object observations have their own timestamps/statuses.
            row = self.event("native_close" if name == "CloseHandle" else "native_acquire", site,
                api=name, result=raw, success=success, ctypes_last_error=errors[0],
                raw_tls_error_at_callback=errors[1], handle=handle, source_handle=source,
                generation=generation, type_query=None, same_object_now=None)
            if name == "CloseHandle" and success:
                self.live.pop(handle, None)
            elif name == "CloseHandle":
                self.issue("NATIVE_CLOSE_FAILED")
            if success and name != "CloseHandle":
                row["type_query"] = self.native.type_of(handle)
                if row["type_query"].get("type") is None:
                    self.issue("ACQUISITION_TYPE_UNRESOLVED")
                if name == "DuplicateHandle":
                    row["same_object_now"] = self.native.same_object_now(source, handle)
                    if not row["same_object_now"]["result"]:
                        self.issue("LIVE_DUPLICATE_OBJECT_RELATION_UNRESOLVED")
        finally:
            self.depth -= 1

    def _profile(self, frame, event, arg):
        saved = self.errors.save()
        try:
            if not self.started:
                # Existing worker-thread hooks cannot be synchronously removed
                # by another thread on 3.11. Remove ours on their next event.
                if sys.getprofile() is self.profile_hook:
                    sys.setprofile(None)
                return
            self.guarded(self.profile, frame, event, arg)
        finally:
            self.errors.restore(saved)

    def profile(self, frame, event, arg):
        filename = os.path.abspath(frame.f_code.co_filename)
        qualname = frame.f_code.co_qualname
        target = self.node == self.contract["target"]
        if self.pending_retirements and target and filename == self.handoff and event == "call":
            pending, self.pending_retirements = self.pending_retirements, 0
            self.event("deferred_retirement_sample", retirements=pending,
                       limitation="not_at_weakref_time_not_checked_native_close")
            self.census("deferred_retirement")
        if filename == self.platform and qualname == "_kernel" and event == "return" and arg is not None:
            self.bind(arg, ("OpenProcess", "DuplicateHandle", "CreateToolhelp32Snapshot", "CloseHandle"))
        if filename == self.target_file and frame.f_code.co_name == "count" and frame.f_code.co_firstlineno == 1657:
            if event == "call":
                self.census("before_original_count")
            elif event == "return":
                self.event("original_count", self.site(frame), value=arg if type(arg) is int else None,
                           caller_line=frame.f_back.f_lineno if frame.f_back and os.path.abspath(frame.f_back.f_code.co_filename) == self.target_file else None)
                self.census("after_original_count")
        if filename == self.handoff and (qualname.startswith("PeerHandle.") or qualname == "pin_peer.<locals>.close_pin"):
            if event in ("call", "return"):
                self.event("python_" + event, self.site(frame))
                owner = self.owner(frame, frame.f_locals.get("self", frame.f_locals.get("peer")), event)
                if target and qualname == "PeerHandle.__init__":
                    self.census(f"owner_{owner}_construction_{event}")
                if target and qualname == "PeerHandle.__exit__" and event == "return":
                    self.census(f"owner_{owner}_context_exit")
        if filename == self.subprocess_file and qualname == "Handle.Close":
            value = frame.f_locals.get("self")
            handle = int(value) if isinstance(value, int) else None
            if event in ("call", "return"):
                self.event("subprocess_handle_" + event, self.site(frame), handle=handle)
            elif event in ("c_return", "c_exception") and getattr(arg, "__name__", None) == "CloseHandle" and getattr(arg, "__module__", None) == "_winapi":
                self.event("subprocess_checked_close", self.site(frame), handle=handle,
                           success=event == "c_return", raw_bool="UNAVAILABLE",
                           evidence="_winapi raises on failure; closed flag is not evidence")
        if filename == self.subprocess_file and qualname == "Popen.__init__" and event == "return":
            obj = frame.f_locals.get("self")
            if obj is not None:
                owner = self.watched(obj, self.owners, "Popen")
                data = object.__getattribute__(obj, "__dict__")
                handle = data.get("_handle")
                self.event("popen_owner", self.site(frame), owner=owner,
                           handle=int(handle) if isinstance(handle, int) else None,
                           pid=data.get("pid") if type(data.get("pid")) is int else None)

    def _trace(self, frame, event, arg):
        if not self.started:
            if sys.gettrace() is self.trace_hook:
                sys.settrace(None)
            return None
        # Windows path normalization itself can call Win32. Save errors before
        # any source filtering, including rejected/unrelated frames.
        saved = self.errors.save()
        self.depth += 1
        try:
            filename = os.path.abspath(frame.f_code.co_filename)
            if filename not in (self.handoff, self.platform, self.target_file, self.subprocess_file):
                return None
            self.trace(frame, event, arg)
            return self.trace_hook
        except Exception as exc:
            self.issue("TRACE_ERROR:" + type(exc).__name__)
            return None
        finally:
            self.depth -= 1
            self.errors.restore(saved)

    def trace(self, frame, event, arg):
        filename = os.path.abspath(frame.f_code.co_filename)
        if filename == self.platform and frame.f_code.co_name == "_windows_user" and event == "line" and frame.f_lineno == 446:
            self.bind(frame.f_locals["advapi"], ("OpenProcessToken",))
        if filename == self.target_file and self.node == self.contract["target"] and event == "line":
            if frame.f_code.co_name == self.contract["target"].split("::")[-1]:
                self.event("target_line", self.site(frame), line=frame.f_lineno)
        if event == "exception" and (filename == self.handoff or
              filename == self.subprocess_file and frame.f_code.co_qualname == "Handle.Close"):
            self.event("python_exception", self.site(frame), exception_type=arg[0].__name__)

    def _gc(self, phase, info):
        saved = self.errors.save()
        try:
            self.guarded(self.gc_event, phase, info)
        finally:
            self.errors.restore(saved)

    def gc_event(self, phase, info):
        if phase == "start":
            self.gc_epoch += 1
        self.event("gc_" + phase, generation=info.get("generation"),
                   collected=info.get("collected"), uncollectable=info.get("uncollectable"))

    def hook_integrity(self):
        if (sys.getprofile() is not self.profile_hook or sys.gettrace() is not self.trace_hook
                or threading.getprofile() is not self.profile_hook
                or threading.gettrace() is not self.trace_hook or self.gc_hook not in gc.callbacks):
            self.issue("OBSERVER_HOOK_REPLACED")

    def start(self):
        if any((sys.getprofile(), sys.gettrace(), threading.getprofile(), threading.gettrace())):
            raise RuntimeError("INCOMPLETE: preexisting trace/profile hook; not overwritten")
        threads = [t.ident for t in threading.enumerate() if t.ident != self.main_tid]
        if threads:
            self.issue("PREEXISTING_PYTHON_THREADS_UNCOVERED")
        self.event("observer_start", existing_thread_ids=threads,
                   gc_threshold=list(gc.get_threshold()),
                   effects=["Python profile/trace", "f_locals reads", "weakrefs", "scalar allocations",
                            "private/raw error preservation", "ctypes errcheck and PSS" if self.native else "no native result hooks/census"])
        self.saved_hooks = (sys.getprofile(), sys.gettrace(), threading.getprofile(), threading.gettrace())
        self.started = True
        gc.callbacks.append(self.gc_hook)
        threading.setprofile(self.profile_hook)
        threading.settrace(self.trace_hook)
        sys.setprofile(self.profile_hook)
        sys.settrace(self.trace_hook)

    def stop(self):
        if not self.started:
            return
        self.guarded(self.hook_integrity)
        live_threads = [t.ident for t in threading.enumerate() if t.ident != self.main_tid]
        if live_threads:
            self.issue("WORKER_HOOK_REMOVAL_DEFERRED_UNTIL_NEXT_EVENT_OR_EXIT")
        self.event("observer_stop", live_thread_ids=live_threads)
        self.started = False
        # Do not replace a hook installed by someone else during the run.
        for get, set_, own, prior in ((sys.getprofile, sys.setprofile, self.profile_hook, self.saved_hooks[0]),
                (sys.gettrace, sys.settrace, self.trace_hook, self.saved_hooks[1]),
                (threading.getprofile, threading.setprofile, self.profile_hook, self.saved_hooks[2]),
                (threading.gettrace, threading.settrace, self.trace_hook, self.saved_hooks[3])):
            if get() is own:
                set_(prior)
        if self.gc_hook in gc.callbacks:
            gc.callbacks.remove(self.gc_hook)
        for ref, callback in self.bound:
            fn = ref()
            if fn is not None:
                if getattr(fn, "errcheck", None) is callback:
                    del fn.errcheck
                else:
                    self.issue("NATIVE_ERRCHECK_REPLACED")
        self.owners.clear()
        self.locks.clear()

    def pytest_collection_finish(self, session):
        self.collection = [item.nodeid for item in session.items]
        if self.collection != self.contract["ordered_ids"]:
            self.issue("COLLECTION_MISMATCH")
            import pytest
            pytest.exit("INCOMPLETE: original ordered collection mismatch", returncode=4)

    def pytest_runtest_logstart(self, nodeid, location):
        self.node, self.phase = nodeid, "setup"
        self.guarded(self.hook_integrity)
        if nodeid == self.contract["target"]:
            self.guarded(self.census, "target_fixture_setup_before")

    def pytest_runtest_setup(self, item):
        self.phase = "setup"

    def pytest_runtest_call(self, item):
        self.phase = "call"
        if item.nodeid == self.contract["target"]:
            self.guarded(self.census, "target_call_before")

    def pytest_runtest_teardown(self, item, nextitem):
        self.phase = "teardown"
        if item.nodeid == self.contract["target"]:
            self.guarded(self.census, "target_teardown_before")

    def pytest_runtest_logreport(self, report):
        self.reports.append({"node": report.nodeid, "phase": report.when,
                             "outcome": report.outcome, "wasxfail": hasattr(report, "wasxfail")})
        self.guarded(self.hook_integrity)
        if report.nodeid == self.contract["target"] and report.when == "teardown":
            self.guarded(self.census, "target_teardown_after")

    def finish(self, exit_code):
        self.stop()
        if self.events.dropped:
            self.issue("EVENT_CAPACITY")
        if self.censuses.dropped:
            self.issue("CENSUS_CAPACITY")
        if self.native and self.reports:
            seen = {e.get("api") for e in self.events.values() if e.get("kind") in ("native_acquire", "native_close")}
            for name in ("OpenProcess", "DuplicateHandle", "OpenProcessToken", "CreateToolhelp32Snapshot", "CloseHandle"):
                if name not in seen:
                    self.issue("NATIVE_CALL_COVERAGE_ABSENT:" + name)
        origins = {}
        for name, module in tuple(sys.modules.items()):
            if name.startswith(("runtime_protocol", "astrid_runtime", "astrid_agent")):
                origin = getattr(module, "__file__", None)
                origins[name] = os.path.abspath(origin) if type(origin) is str else None
                if name.startswith(("runtime_protocol", "astrid_runtime")) and type(origin) is str:
                    try:
                        Path(origin).resolve().relative_to(self.root)
                    except ValueError:
                        self.issue("RUNTIME_IMPORT_ORIGIN_OUTSIDE_FROZEN_CHECKOUT")
        for name in ("runtime_protocol.windows_handoff", "runtime_protocol.platform"):
            expected = str(self.root / (name.replace(".", "/") + ".py"))
            if self.reports and origins.get(name) != expected:
                self.issue("FROZEN_MODULE_ORIGIN_UNVERIFIED:" + name)
        return {"schema": 1, "arm": self.arm, "pid": os.getpid(), "exit": exit_code,
                "status": "INCOMPLETE", "issues": sorted(self.issues),
                "collection": self.collection, "reports": self.reports,
                "events": self.events.values(), "censuses": self.censuses.values(),
                "events_dropped": self.events.dropped, "censuses_dropped": self.censuses.dropped,
                "origins": origins, "coverage": "source-selected native bindings, not all process calls",
                "remaining_observed_generations": dict(self.live)}
