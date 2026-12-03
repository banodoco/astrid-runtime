"""Kernel-backed custody for Linux workloads.

The release acceptance claim is "custody closure is guaranteed against
accidental escape within a delegated cgroup; deliberate same-UID tampering
with cgroup control files is out of scope for Release 16 (#2684)".

Qualification is pending. If a host manager moves a live descendant to
another scope, the original cgroup can report empty while that process lives.
Workload execution follows durable publication of the initial binding.
"""
from .linux_process_binding import CgroupError, CgroupWorkload, launch, recover

__all__ = ["CgroupError", "CgroupWorkload", "launch", "recover"]
