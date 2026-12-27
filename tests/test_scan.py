"""Passive scan orchestration tests."""

from __future__ import annotations

from airkit import scan as scan_mod
from conftest import capable_outputs, degraded_outputs, make_ops


def test_scan_prefers_nmcli_and_enriches_wps_from_iw():
    ops = make_ops(capable_outputs())
    result = scan_mod.scan(ops=ops, iface="wlan0", have_nmcli=True, have_iw=True)
    assert result.method == "nmcli"
    assert len(result.access_points) == 8
    by_ssid = {ap.ssid: ap for ap in result.access_points}
    # WPS is not in nmcli output; it must be merged from the iw scan by BSSID.
    assert by_ssid["MixedMode"].wps is True
    assert by_ssid["HomeNet-5G"].wps is False


def test_scan_falls_back_to_iw_when_no_nmcli():
    ops = make_ops(capable_outputs())
    result = scan_mod.scan(ops=ops, iface="wlan0", have_nmcli=False, have_iw=True)
    assert result.method == "iw"
    assert len(result.access_points) == 7
    assert any(ap.security == "WPA3" for ap in result.access_points)


def test_scan_degraded_returns_empty_honestly():
    ops = make_ops(degraded_outputs())
    # No interface to hand to iw, nmcli returns nothing.
    result = scan_mod.scan(ops=ops, iface=None, have_nmcli=True, have_iw=True)
    assert result.access_points == []
    assert result.method in ("nmcli", "none")


def test_scan_no_tools_reports_clearly():
    ops = make_ops(degraded_outputs())
    result = scan_mod.scan(ops=ops, iface=None, have_nmcli=False, have_iw=False)
    assert result.access_points == []
    assert result.method == "none"
    assert "nmcli" in result.note or "interface" in result.note
