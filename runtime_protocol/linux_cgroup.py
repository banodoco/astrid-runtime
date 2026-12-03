"""Kernel-backed custody for Linux workloads.

Custody closure is guaranteed against accidental escape within a delegated
cgroup; deliberate same-UID tampering with cgroup control files is out of
scope for Release 16 (#2684). Workload code only starts after an exclusive
durable binding has been published for its newly created cgroup.
"""
from .linux_process_binding import CgroupError, CgroupWorkload, launch, recover

__all__ = ["CgroupError", "CgroupWorkload", "launch", "recover"]
