"""Bounded, current-process, documented native probes; importing loads no DLL.

PSS uses PSS_CAPTURE_HANDLES only. ObjectTypeInformation is the sole NT query.
No fallback, duplicated handle, name query, reserved creation-time identity,
remote process, debugger, ETW, privilege adjustment, or native close detour.
See Microsoft processsnapshot.h and winternl/NtQueryObject documentation.
"""
from __future__ import annotations

import ctypes as C
import os
import sys
import threading
import time

U32, I32, U16, PTR = C.c_uint32, C.c_int32, C.c_uint16, C.c_void_p
OK, NO_MORE_ITEMS = 0, 259
INVALID_HANDLE = PTR(-1).value


class FileTime(C.Structure):
    _fields_ = [("low", U32), ("high", U32)]


class ThreadInfo(C.Structure):
    _fields_ = [("exit_status", U32), ("teb", PTR), ("pid", U32),
                ("tid", U32), ("affinity", C.c_size_t), ("priority", I32),
                ("base_priority", I32), ("start", PTR)]


class TypeSpecific(C.Union):
    # The other documented union members fit inside ThreadInfo on Windows x64.
    # HANDLE-only capture does not populate any type-specific union member.
    _fields_ = [("thread", ThreadInfo), ("raw", C.c_ubyte * 48)]


class HandleEntry(C.Structure):
    _fields_ = [("handle", PTR), ("flags", U32), ("object_type", U32),
                ("capture_time", FileTime), ("attributes", U32),
                ("granted_access", U32), ("handle_count", U32),
                ("pointer_count", U32), ("paged_charge", U32),
                ("nonpaged_charge", U32), ("reserved_creation_time", FileTime),
                ("type_name_length", U16), ("type_name", PTR),
                ("object_name_length", U16), ("object_name", PTR),
                ("type_specific", TypeSpecific)]


class UnicodeString(C.Structure):
    _fields_ = [("length", U16), ("maximum_length", U16), ("buffer", PTR)]


class PublicObjectType(C.Structure):
    _fields_ = [("type_name", UnicodeString), ("reserved", U32 * 22)]


def layout_checks():
    """Pure ABI structure checks. This is not a native API qualification."""
    observed = {"pointer": C.sizeof(PTR), "thread": C.sizeof(ThreadInfo),
                "entry": C.sizeof(HandleEntry), "unicode": C.sizeof(UnicodeString),
                "public_type": C.sizeof(PublicObjectType),
                "type_name_offset": HandleEntry.type_name.offset,
                "union_offset": HandleEntry.type_specific.offset}
    expected = {"pointer": 8, "thread": 48, "entry": 136, "unicode": 16,
                "public_type": 104, "type_name_offset": 64, "union_offset": 88}
    if observed != expected:
        raise ValueError(f"unsupported structure layout: {observed}")
    return observed


def scalar(value):
    raw = value.value if hasattr(value, "value") else value
    return int(raw or 0)


class ErrorState:
    """Preserve ctypes' private copy AND the actual thread-local Win32 error.

    Raw Get/SetLastError are deliberately bound with use_last_error=False.
    A use_last_error=True product call has already swapped back the native TLS
    error before its errcheck runs: the two saved values need not be equal.
    No Win32 call may follow raw SetLastError during restoration.
    """
    def __init__(self):
        if sys.platform != "win32":
            raise RuntimeError("native ErrorState requires admitted Windows execution")
        raw = C.WinDLL("kernel32", use_last_error=False)
        self.raw_get = raw.GetLastError
        self.raw_get.argtypes, self.raw_get.restype = [], U32
        self.raw_set = raw.SetLastError
        self.raw_set.argtypes, self.raw_set.restype = [U32], None
        self.private_get, self.private_set = C.get_last_error, C.set_last_error

    def save(self):
        private = self.private_get()
        return private, int(self.raw_get())

    def restore(self, state):
        self.private_set(state[0])
        self.raw_set(state[1])


def unchanged_result(result, errors, observe, fail, saved=None):
    """The errcheck primitive; also exercised with fake error stores offline."""
    saved = errors.save() if saved is None else saved
    try:
        try:
            observe(result, saved)
        except Exception as exc:
            fail(type(exc).__name__)
    finally:
        errors.restore(saved)
    return result


class Native:
    def __init__(self, bounds):
        if sys.platform != "win32":
            raise RuntimeError("native APIs unavailable; no substitute admitted")
        layout_checks()
        self.errors = ErrorState()
        self.bounds = bounds
        self.active_tid = None
        self.active_depth = 0
        self.probe_failure = False
        saved = self.errors.save()
        try:
            self.kernel = C.WinDLL("kernel32", use_last_error=True)
            self.advapi = C.WinDLL("advapi32", use_last_error=True)
            self.ntdll = C.WinDLL("ntdll", use_last_error=True)
            signatures = {
                "GetCurrentProcess": ([], PTR),
                "GetProcessHandleCount": ([PTR, C.POINTER(U32)], I32),
                "PssCaptureSnapshot": ([PTR, U32, U32, C.POINTER(PTR)], U32),
                "PssWalkMarkerCreate": ([PTR, C.POINTER(PTR)], U32),
                "PssWalkMarkerFree": ([PTR], U32),
                "PssWalkSnapshot": ([PTR, I32, PTR, PTR, U32], U32),
                "PssFreeSnapshot": ([PTR, PTR], U32),
                "CompareObjectHandles": ([PTR, PTR], I32),
            }
            for name, (args, ret) in signatures.items():
                fn = getattr(self.kernel, name)  # absent export is a blocker
                fn.argtypes, fn.restype = args, ret
            self.query = self.ntdll.NtQueryObject
            self.query.argtypes = [PTR, I32, PTR, U32, C.POINTER(U32)]
            self.query.restype = I32
            self.current = self.kernel.GetCurrentProcess()
            self.entry = HandleEntry()
            self.type_buffer = C.create_string_buffer(bounds["type_buffer_bytes"])
            self.addresses = {
                name: C.cast(getattr(dll, name), PTR).value
                for dll, names in ((self.kernel, ("OpenProcess", "DuplicateHandle",
                    "CreateToolhelp32Snapshot", "CloseHandle")),
                    (self.advapi, ("OpenProcessToken",))) for name in names
            }
        finally:
            self.errors.restore(saved)

    def matches_export(self, function, name):
        # Version-frozen ctypes function introspection; never changes signatures.
        return (isinstance(function, C._CFuncPtr)
                and C.cast(function, PTR).value == self.addresses[name]
                and bool(function._flags_ & C._FUNCFLAG_USE_LASTERROR))

    def enter(self):
        # A nonblocking GIL-protected guard, not a new native lock. ctypes calls
        # release the GIL: another thread must not reuse the shared PSS/type
        # buffers. Refuse that probe and report the gap, never wait or retry.
        tid = threading.get_ident()
        if self.active_tid not in (None, tid):
            return False
        self.active_tid = tid
        self.active_depth += 1
        return True

    def leave(self):
        self.active_depth -= 1
        if not self.active_depth:
            self.active_tid = None

    def count(self):
        saved = self.errors.save()
        try:
            value = U32()
            result = self.kernel.GetProcessHandleCount(self.current, C.byref(value))
            return {"result": int(result), "last_error": C.get_last_error(),
                    "value": int(value.value) if result else None,
                    "time_ns": time.perf_counter_ns()}
        finally:
            self.errors.restore(saved)

    def type_of(self, handle):
        saved = self.errors.save()
        if self.probe_failure or not self.enter():
            self.errors.restore(saved)
            return {"status": None, "type": None, "issue": "NATIVE_PROBE_DISABLED_OR_CONCURRENT"}
        try:
            start = time.perf_counter_ns()
            size = U32()
            status = int(self.query(PTR(handle), 2, self.type_buffer,
                                    len(self.type_buffer), C.byref(size)))
            out = {"status": status, "returned_bytes": int(size.value),
                   "query_start_ns": start, "query_end_ns": time.perf_counter_ns(),
                   "type": None, "identity": "type_at_live_query_only"}
            if status != 0:
                return out
            if size.value < C.sizeof(PublicObjectType) or size.value > len(self.type_buffer):
                out["malformed"] = True
                return out
            info = PublicObjectType.from_buffer(self.type_buffer).type_name
            length, maximum, pointer = int(info.length), int(info.maximum_length), info.buffer
            base, end = C.addressof(self.type_buffer), C.addressof(self.type_buffer) + len(self.type_buffer)
            if (not pointer or not length or length % 2 or length > maximum
                    or pointer < base + C.sizeof(PublicObjectType) or pointer + length > end):
                out["malformed"] = True
                return out
            out["type"] = C.string_at(pointer, length).decode("utf-16-le", errors="strict")
            return out
        finally:
            self.leave()
            self.errors.restore(saved)

    def same_object_now(self, first, second):
        saved = self.errors.save()
        try:
            result = int(self.kernel.CompareObjectHandles(PTR(first), PTR(second)))
            return {"result": result, "last_error": C.get_last_error(),
                    "time_ns": time.perf_counter_ns(), "scope": "two_live_values_only"}
        finally:
            self.errors.restore(saved)

    def census(self, label):
        """One attempt, fixed buffer/row bounds. Always free marker and snapshot.

        PSS entries contain handle VALUES, not a retained per-object reference.
        NtQueryObject may race with close/reuse. No type is claimed at capture.
        Snapshot/marker values are recorded as opaque observer resources, never
        subtracted from the table as if they were known kernel handle identities.
        """
        saved = self.errors.save()
        snapshot, marker = PTR(), PTR()
        snapshot_owned = marker_owned = False
        out = {"label": label, "start_ns": time.perf_counter_ns(), "pid": os.getpid(),
               "rows": [], "statuses": {}, "issues": [], "observer_resources": {}}
        if self.probe_failure or not self.enter():
            out.update(issues=["NATIVE_PROBE_DISABLED_OR_CONCURRENT"], end_ns=time.perf_counter_ns(),
                       count_before={"value": None, "result": 0},
                       count_after_cleanup={"value": None, "result": 0})
            self.errors.restore(saved)
            return out
        try:
            out["count_before"] = self.count()
            status = int(self.kernel.PssCaptureSnapshot(self.current, 4, 0, C.byref(snapshot)))
            out["statuses"]["capture"] = status
            out["observer_resources"]["snapshot_opaque"] = snapshot.value
            if status != OK or not snapshot.value:
                out["issues"].append("PSS_CAPTURE_FAILED")
                return out
            snapshot_owned = True
            status = int(self.kernel.PssWalkMarkerCreate(None, C.byref(marker)))
            out["statuses"]["marker_create"] = status
            out["observer_resources"]["marker_opaque"] = marker.value
            if status != OK or not marker.value:
                out["issues"].append("PSS_MARKER_FAILED")
                return out
            marker_owned = True
            seen = set()
            for _ in range(self.bounds["handles_per_census"] + 1):
                status = int(self.kernel.PssWalkSnapshot(snapshot, 2, marker,
                                      C.byref(self.entry), C.sizeof(self.entry)))
                if status != OK:
                    out["statuses"]["walk_end"] = status
                    if status != NO_MORE_ITEMS:
                        out["issues"].append("PSS_WALK_FAILED")
                    break
                if len(out["rows"]) >= self.bounds["handles_per_census"]:
                    out["issues"].append("CENSUS_ROW_CAPACITY")
                    break
                handle = scalar(self.entry.handle)
                if handle in seen:
                    out["issues"].append("DUPLICATE_CENSUS_HANDLE")
                seen.add(handle)
                typ = self.type_of(handle)
                if typ.get("type") is None:
                    out["issues"].append("TYPE_QUERY_UNRESOLVED")
                out["rows"].append({"handle": handle, "type_query": typ})
            out["table_rows"] = len(out["rows"])
        except Exception as exc:
            out["issues"].append("CENSUS_EXCEPTION:" + type(exc).__name__)
        finally:
            try:
                for label, owned, release in (("marker_free", marker_owned, lambda: self.kernel.PssWalkMarkerFree(marker)),
                        ("snapshot_free", snapshot_owned, lambda: self.kernel.PssFreeSnapshot(self.current, snapshot))):
                    if owned:
                        try:
                            status = int(release())
                            out["statuses"][label] = status
                            if status != OK:
                                self.probe_failure = True
                                out["issues"].append("PSS_" + label.upper() + "_FAILED")
                        except Exception as exc:
                            self.probe_failure = True
                            out["issues"].append("PSS_" + label.upper() + "_EXCEPTION:" + type(exc).__name__)
                out["count_after_cleanup"] = self.count()
                if (not out.get("count_before", {}).get("result") or not out["count_after_cleanup"]["result"]):
                    out["issues"].append("OBSERVER_COUNT_FAILED")
                out["end_ns"] = time.perf_counter_ns()
            finally:
                self.leave()
                self.errors.restore(saved)
        return out
