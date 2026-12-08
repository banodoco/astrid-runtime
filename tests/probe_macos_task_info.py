"""38-10M: test-only self-task availability, before any host discovery."""
import ctypes
import sys


def availability():
    if sys.platform != "darwin":
        return "not_macos"
    try:
        from runtime_protocol import darwin_process_binding as darwin

        library, self_task = darwin._mach_library()
        if not self_task:
            return "probe_error"
        value = darwin._AuditToken()
        count = ctypes.c_uint32(darwin.TASK_AUDIT_TOKEN_COUNT)
        # Borrow the process's own task port; no task_name_for_pid or discovery.
        result = library.task_info(
            self_task,
            darwin.TASK_AUDIT_TOKEN,
            ctypes.cast(ctypes.byref(value), ctypes.POINTER(ctypes.c_int32)),
            ctypes.byref(count),
        )
        if result == 0 and count.value == darwin.TASK_AUDIT_TOKEN_COUNT:
            return "available"
        return "unavailable"
    except Exception:
        # Never disclose native contents, paths or exception details.
        return "probe_error"


def test_self_task_info_availability():
    if sys.platform != "darwin":
        import pytest
        pytest.skip("macOS-only diagnostic")
    category = availability()
    print("task_info_availability: " + category)
    assert category in ("available", "unavailable"), "macOS probe did not complete"


if __name__ == "__main__":
    category = availability()
    print("task_info_availability: " + category)
    sys.exit(0 if category in ("available", "unavailable") else 1)
