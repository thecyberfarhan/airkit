"""Preflight logic against three scenarios: capable, degraded, no-monitor."""

from __future__ import annotations

from airkit import preflight as pf
from conftest import capable_outputs, degraded_outputs, no_monitor_outputs, make_ops


ALL_TOOLS = pf.PASSIVE_TOOLS + pf.ACTIVE_TOOLS


def which_all(_name):
    return "/usr/bin/" + _name


def which_none(_name):
    return None


def which_passive_only(name):
    return "/usr/bin/" + name if name in pf.PASSIVE_TOOLS else None


# -- capable, rooted box ----------------------------------------------------

def test_capable_box_is_active_ready():
    report = pf.run_preflight(
        ops=make_ops(capable_outputs()),
        which=which_all,
        geteuid=lambda: 0,
    )
    assert report.wireless_interfaces == ["wlan0"]
    assert report.monitor_capable_phys == ["phy0"]
    assert report.is_root is True
    assert report.active_ready is True
    assert report.passive_ready is True
    assert report.blockers == []
    names = {c.name: c for c in report.checks}
    assert names["Wireless interface"].passed is True
    assert names["Monitor-mode support"].passed is True
    assert names["Root privileges"].passed is True


# -- degraded box (this dev machine: no wifi, not root) ---------------------

def test_degraded_box_not_active_ready_but_honest():
    report = pf.run_preflight(
        ops=make_ops(degraded_outputs()),
        which=which_all,            # tools installed, just no adapter
        geteuid=lambda: 1000,
    )
    assert report.wireless_interfaces == []
    assert report.monitor_capable_phys == []
    assert report.is_root is False
    assert report.active_ready is False
    assert report.passive_ready is False
    names = {c.name: c for c in report.checks}
    assert names["Wireless interface"].passed is False
    assert "no wireless interface" in names["Wireless interface"].detail
    assert names["Active tools (aircrack-ng suite)"].passed is True
    # Blockers name exactly what stands in the way.
    assert "Wireless interface" in report.blockers
    assert "Root privileges" in report.blockers


def test_degraded_box_missing_tools_reported_with_fix():
    report = pf.run_preflight(
        ops=make_ops(degraded_outputs()),
        which=which_none,
        geteuid=lambda: 1000,
    )
    assert set(report.missing_active_tools) == set(pf.ACTIVE_TOOLS)
    active_check = {c.name: c for c in report.checks}["Active tools (aircrack-ng suite)"]
    assert active_check.passed is False
    assert "aircrack-ng" in active_check.fix


# -- adapter present but no monitor-mode support ----------------------------

def test_adapter_without_monitor_mode_blocks_active():
    report = pf.run_preflight(
        ops=make_ops(no_monitor_outputs()),
        which=which_all,
        geteuid=lambda: 0,
    )
    assert report.wireless_interfaces == ["wlan0"]
    assert report.monitor_capable_phys == []     # phy does not advertise monitor
    assert report.active_ready is False
    assert report.passive_ready is True          # passive scan still works
    mon = {c.name: c for c in report.checks}["Monitor-mode support"]
    assert mon.passed is False


# -- passive-only box can still scan ---------------------------------------

def test_passive_only_tools_allow_scanning():
    report = pf.run_preflight(
        ops=make_ops(capable_outputs()),
        which=which_passive_only,
        geteuid=lambda: 1000,
    )
    assert report.passive_ready is True
    assert report.active_ready is False
    assert set(report.missing_active_tools) == set(pf.ACTIVE_TOOLS)


def test_report_serialises_to_dict():
    report = pf.run_preflight(
        ops=make_ops(capable_outputs()), which=which_all, geteuid=lambda: 0)
    d = report.to_dict()
    assert d["active_ready"] is True
    assert isinstance(d["checks"], list) and d["checks"]
    assert d["interfaces"][0]["name"] == "wlan0"
