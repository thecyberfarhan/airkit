"""Preflight: an honest readout of what this box and adapter can actually do.

The web GUI shows the preflight before any action is enabled, and every active
step stays locked until ``PreflightReport.active_ready`` is true. The checks are
built from read-only command output (via a ``Runner``) plus two injectable
facts: which CLI tools exist and whether we are root. Making those injectable
keeps the whole thing testable against fixtures with no radio and no privileges.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from typing import Callable

from . import ops as ops_mod
from . import parsers


# Tools airkit relies on, split by what they are needed for.
PASSIVE_TOOLS = ["iw", "ip", "nmcli"]
ACTIVE_TOOLS = ["airmon-ng", "airodump-ng", "aireplay-ng", "aircrack-ng"]

FIX_HINTS = {
    "iw": "install the 'iw' package (e.g. pacman -S iw / apt install iw)",
    "ip": "install iproute2 (e.g. pacman -S iproute2 / apt install iproute2)",
    "nmcli": "install NetworkManager (e.g. pacman -S networkmanager / apt install network-manager)",
    "airmon-ng": "install the aircrack-ng suite (e.g. pacman -S aircrack-ng / apt install aircrack-ng)",
    "airodump-ng": "install the aircrack-ng suite (e.g. pacman -S aircrack-ng / apt install aircrack-ng)",
    "aireplay-ng": "install the aircrack-ng suite (e.g. pacman -S aircrack-ng / apt install aircrack-ng)",
    "aircrack-ng": "install the aircrack-ng suite (e.g. pacman -S aircrack-ng / apt install aircrack-ng)",
}


@dataclass
class Check:
    """One preflight line: did it pass, what did we see, how to fix it."""

    name: str
    passed: bool
    detail: str
    fix: str = ""
    # "blocking" means the whole active workflow stays locked without it;
    # non-blocking checks (e.g. a passive-only setup) are informational.
    blocking: bool = True

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "passed": self.passed,
            "detail": self.detail,
            "fix": self.fix,
            "blocking": self.blocking,
        }


@dataclass
class PreflightReport:
    checks: list[Check] = field(default_factory=list)
    interfaces: list[parsers.Interface] = field(default_factory=list)
    monitor_capable_phys: list[str] = field(default_factory=list)
    is_root: bool = False
    missing_passive_tools: list[str] = field(default_factory=list)
    missing_active_tools: list[str] = field(default_factory=list)

    @property
    def wireless_interfaces(self) -> list[str]:
        return [i.name for i in self.interfaces]

    @property
    def passive_ready(self) -> bool:
        """Can we at least run a passive scan (interface + a scan tool)?"""
        has_iface = bool(self.interfaces)
        has_tool = "nmcli" not in self.missing_passive_tools or \
                   "iw" not in self.missing_passive_tools
        return has_iface and has_tool

    @property
    def active_ready(self) -> bool:
        """Every condition for enabling the active, radio-touching steps."""
        return (
            bool(self.interfaces)
            and bool(self.monitor_capable_phys)
            and self.is_root
            and not self.missing_active_tools
        )

    @property
    def blockers(self) -> list[str]:
        return [c.name for c in self.checks if c.blocking and not c.passed]

    def to_dict(self) -> dict:
        return {
            "checks": [c.to_dict() for c in self.checks],
            "interfaces": [
                {"name": i.name, "phy": i.phy, "type": i.type, "addr": i.addr}
                for i in self.interfaces
            ],
            "monitor_capable_phys": self.monitor_capable_phys,
            "is_root": self.is_root,
            "passive_ready": self.passive_ready,
            "active_ready": self.active_ready,
            "missing_active_tools": self.missing_active_tools,
        }


def _discover_interfaces(ops: ops_mod.Ops) -> list[parsers.Interface]:
    """Find wireless interfaces via iw dev, falling back to ip link names."""

    result = ops.iw_dev()
    interfaces = parsers.parse_iw_dev(result.stdout) if result.ok else []
    if interfaces:
        return interfaces

    # Fallback: ip link cannot tell wireless from wired, so we only treat a
    # name as wireless if a phy exists for it under /sys. On a box with no iw
    # output this will usually be empty, which is the honest answer.
    link = ops.ip_link()
    candidates: list[parsers.Interface] = []
    if link.ok:
        for name in parsers.parse_ip_link(link.stdout):
            if name in ("lo",):
                continue
            if os.path.isdir(f"/sys/class/net/{name}/phy80211"):
                candidates.append(parsers.Interface(name=name))
    return candidates


def run_preflight(
    ops: ops_mod.Ops | None = None,
    which: Callable[[str], str | None] | None = None,
    geteuid: Callable[[], int] | None = None,
) -> PreflightReport:
    """Build the full preflight report.

    ``ops`` supplies the read-only command output. ``which`` and ``geteuid`` are
    injectable so tests can simulate a capable, rooted box or a degraded one.
    """

    ops = ops or ops_mod.Ops()
    which = which or shutil.which
    geteuid = geteuid or (getattr(os, "geteuid", lambda: 1000))

    report = PreflightReport()
    report.is_root = geteuid() == 0

    # --- tool presence -----------------------------------------------------
    report.missing_passive_tools = [t for t in PASSIVE_TOOLS if which(t) is None]
    report.missing_active_tools = [t for t in ACTIVE_TOOLS if which(t) is None]

    present_passive = [t for t in PASSIVE_TOOLS if t not in report.missing_passive_tools]
    report.checks.append(Check(
        name="Passive tools",
        passed=not report.missing_passive_tools,
        detail=(
            "found " + ", ".join(present_passive)
            if present_passive else "none found"
        ) + (
            "; missing " + ", ".join(report.missing_passive_tools)
            if report.missing_passive_tools else ""
        ),
        fix="; ".join(FIX_HINTS[t] for t in report.missing_passive_tools),
        blocking=False,
    ))

    present_active = [t for t in ACTIVE_TOOLS if t not in report.missing_active_tools]
    report.checks.append(Check(
        name="Active tools (aircrack-ng suite)",
        passed=not report.missing_active_tools,
        detail=(
            "found " + ", ".join(present_active)
            if present_active else "none found"
        ) + (
            "; missing " + ", ".join(report.missing_active_tools)
            if report.missing_active_tools else ""
        ),
        fix="; ".join(sorted({FIX_HINTS[t] for t in report.missing_active_tools})),
    ))

    # --- wireless interface ------------------------------------------------
    report.interfaces = _discover_interfaces(ops)
    report.checks.append(Check(
        name="Wireless interface",
        passed=bool(report.interfaces),
        detail=(
            "detected " + ", ".join(
                f"{i.name} (type {i.type or 'unknown'})" for i in report.interfaces)
            if report.interfaces else "no wireless interface found"
        ),
        fix="connect a Wi-Fi adapter, or one that is driver-bound and visible to 'iw dev'",
    ))

    # --- monitor-mode capability ------------------------------------------
    if "iw" not in report.missing_passive_tools:
        phys = sorted({i.phy for i in report.interfaces if i.phy})
        for phy in phys:
            phy_result = ops.iw_phy(phy)
            caps = parsers.parse_iw_phy(phy_result.stdout, phy=phy)
            if caps.supports_monitor:
                report.monitor_capable_phys.append(phy)
        if report.interfaces:
            report.checks.append(Check(
                name="Monitor-mode support",
                passed=bool(report.monitor_capable_phys),
                detail=(
                    "supported on " + ", ".join(report.monitor_capable_phys)
                    if report.monitor_capable_phys
                    else "no detected phy advertises monitor mode"
                ),
                fix="use an adapter whose driver supports monitor mode (check 'iw phy')",
            ))
        else:
            report.checks.append(Check(
                name="Monitor-mode support",
                passed=False,
                detail="cannot check without a wireless interface",
                fix="connect a monitor-capable Wi-Fi adapter",
            ))
    else:
        report.checks.append(Check(
            name="Monitor-mode support",
            passed=False,
            detail="cannot check: 'iw' is not installed",
            fix=FIX_HINTS["iw"],
        ))

    # --- root --------------------------------------------------------------
    report.checks.append(Check(
        name="Root privileges",
        passed=report.is_root,
        detail="running as root" if report.is_root
               else "not running as root (monitor mode, capture and deauth need it)",
        fix="run airkit with sudo for the active steps (passive scanning does not need root)",
    ))

    return report
