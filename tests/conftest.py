"""Shared test helpers: load captured command output and build fake runners."""

from __future__ import annotations

import pathlib

import pytest

from airkit import ops as ops_mod

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def load(name: str) -> str:
    return (FIXTURES / name).read_text()


@pytest.fixture
def fx():
    return load


def capable_outputs() -> dict[str, str]:
    """Command output for a laptop with a monitor-capable adapter."""
    return {
        "iw dev": load("iw_dev.txt"),
        "ip link show": load("ip_link.txt"),
        "iw phy phy0 info": load("iw_phy_monitor.txt"),
        "nmcli": load("nmcli_wifi.txt"),
        "iw dev wlan0 scan": load("iw_scan.txt"),
    }


def degraded_outputs() -> dict[str, str]:
    """Command output for a box with no wireless interface (this dev box)."""
    return {
        "iw dev": "",
        "ip link show": load("ip_link_wired_only.txt"),
        "nmcli": "",
    }


def no_monitor_outputs() -> dict[str, str]:
    """An adapter exists but its phy does not advertise monitor mode."""
    return {
        "iw dev": load("iw_dev.txt"),
        "ip link show": load("ip_link.txt"),
        "iw phy phy0 info": load("iw_phy_no_monitor.txt"),
        "nmcli": load("nmcli_wifi.txt"),
        "iw dev wlan0 scan": load("iw_scan.txt"),
    }


def make_ops(outputs: dict[str, str], active=None) -> ops_mod.Ops:
    return ops_mod.Ops(
        ro=ops_mod.FakeRunner(outputs),
        active=active or ops_mod.DryRunRunner(),
    )
