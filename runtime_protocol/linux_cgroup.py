"""Kernel-backed custody for Linux workloads.

The qualification claim is "custody closure is guaranteed against accidental
escape inside a root-provisioned Astrid delegation root; delegation via a
systemd user scope is refused; deliberate same-UID tampering with cgroup
control files is out of scope for Release 16 (#2684)".

Qualification is pending. Install the Runtime from a trusted source, then run
sudo "$(command -v astrid-custody-setup)" --uid "$(id -u)" from the nonroot
workload account. Setup requires a C compiler and a writable host cgroup v2
hierarchy. It provisions the root and installs the per-UID admission helper.
Systemd desktops restore the delegation during boot. Private cgroup namespaces
refuse because they can conceal host placement and migration authority.
Workload execution follows durable publication of the initial binding.
"""
from .linux_process_binding import CgroupError, CgroupWorkload, launch, recover

__all__ = ["CgroupError", "CgroupWorkload", "launch", "recover"]
