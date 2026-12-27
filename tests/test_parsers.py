"""Parser tests against captured sample output.

These cover the layer that would otherwise only be exercised by real radio
traffic, so the RF-dependent code paths are still verified at the point where
text becomes typed records.
"""

from __future__ import annotations

import pytest

from airkit import parsers
from conftest import load


# -- iw dev -----------------------------------------------------------------

def test_parse_iw_dev_single():
    ifaces = parsers.parse_iw_dev(load("iw_dev.txt"))
    assert len(ifaces) == 1
    iface = ifaces[0]
    assert iface.name == "wlan0"
    assert iface.phy == "phy0"
    assert iface.type == "managed"
    assert iface.addr == "00:11:22:33:44:55"
    assert iface.channel == 6


def test_parse_iw_dev_two_interfaces_keep_phy_grouping():
    ifaces = parsers.parse_iw_dev(load("iw_dev_two.txt"))
    names = {i.name: i for i in ifaces}
    assert set(names) == {"wlan0", "wlan1"}
    assert names["wlan1"].phy == "phy1"
    assert names["wlan1"].type == "monitor"
    assert names["wlan0"].phy == "phy0"


def test_parse_iw_dev_empty():
    assert parsers.parse_iw_dev("") == []


# -- ip link ----------------------------------------------------------------

def test_parse_ip_link_names():
    names = parsers.parse_ip_link(load("ip_link.txt"))
    assert names == ["lo", "enp3s0", "wlan0"]


def test_parse_ip_link_wired_only_has_no_wlan():
    names = parsers.parse_ip_link(load("ip_link_wired_only.txt"))
    assert "wlan0" not in names
    assert "enp1s0" in names


# -- iw phy -----------------------------------------------------------------

def test_parse_iw_phy_monitor_supported():
    caps = parsers.parse_iw_phy(load("iw_phy_monitor.txt"))
    assert caps.supports_monitor is True
    assert "managed" in caps.supported_modes
    assert "AP" in caps.supported_modes
    assert caps.phy == "phy0"


def test_parse_iw_phy_no_monitor():
    caps = parsers.parse_iw_phy(load("iw_phy_no_monitor.txt"))
    assert caps.supports_monitor is False
    assert "managed" in caps.supported_modes


# -- nmcli security classification -----------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("", "Open"),
    ("--", "Open"),
    ("WEP", "WEP"),
    ("WPA1", "WPA"),
    ("WPA2", "WPA2"),
    ("WPA3", "WPA3"),
    ("WPA2 WPA3", "WPA2/WPA3"),
    ("WPA2 802.1X", "WPA2-Enterprise"),
])
def test_classify_nmcli_security(raw, expected):
    assert parsers.classify_nmcli_security(raw) == expected


# -- nmcli wifi list --------------------------------------------------------

def test_parse_nmcli_wifi_escaped_bssid_and_fields():
    aps = parsers.parse_nmcli_wifi(load("nmcli_wifi.txt"))
    assert len(aps) == 8
    first = aps[0]
    # The backslash-escaped colons in the BSSID must reassemble correctly.
    assert first.bssid == "00:11:22:AA:BB:CC"
    assert first.ssid == "HomeNet-5G"
    assert first.channel == 36
    assert first.signal == 78
    assert first.security == "WPA2"

    by_ssid = {ap.ssid: ap for ap in aps}
    assert by_ssid["CoffeeShop Free"].security == "Open"   # SSID with a space
    assert by_ssid["LegacyAP"].security == "WEP"
    assert by_ssid["SecureCorp"].security == "WPA3"
    assert by_ssid["MixedMode"].security == "WPA2/WPA3"
    assert by_ssid["OfficeEnterprise"].security == "WPA2-Enterprise"
    # One AP has an empty (hidden) SSID.
    assert any(ap.hidden for ap in aps)


# -- iw scan ----------------------------------------------------------------

def test_parse_iw_scan_security_and_wps():
    aps = parsers.parse_iw_scan(load("iw_scan.txt"))
    assert len(aps) == 7
    by_bssid = {ap.bssid: ap for ap in aps}

    home = by_bssid["00:11:22:AA:BB:CC"]
    assert home.ssid == "HomeNet"
    assert home.security == "WPA2"
    assert home.channel == 6
    assert home.signal == -42
    assert home.wps is False

    assert by_bssid["DE:AD:BE:EF:00:03"].security == "WPA3"       # SAE only
    assert by_bssid["DE:AD:BE:EF:00:03"].channel == 40
    mixed = by_bssid["DE:AD:BE:EF:00:04"]
    assert mixed.security == "WPA2/WPA3"                          # PSK + SAE
    assert mixed.wps is True
    assert by_bssid["DE:AD:BE:EF:00:07"].security == "WPA"        # WPA1 IE
    assert by_bssid["DE:AD:BE:EF:00:02"].security == "WEP"        # privacy only
    coffee = by_bssid["DE:AD:BE:EF:00:01"]
    assert coffee.security == "Open"                             # no privacy
    assert coffee.wps is True
    assert by_bssid["DE:AD:BE:EF:00:05"].hidden is True           # empty SSID


# -- airodump csv -----------------------------------------------------------

def test_parse_airodump_csv_aps_and_clients():
    aps, clients = parsers.parse_airodump_csv(load("airodump.csv"))
    assert len(aps) == 2
    by_bssid = {ap.bssid: ap for ap in aps}
    assert by_bssid["00:11:22:AA:BB:CC"].ssid == "HomeNet"
    assert by_bssid["00:11:22:AA:BB:CC"].channel == 6

    # Two stations are associated to HomeNet; the "(not associated)" one is skipped.
    assert set(clients["00:11:22:AA:BB:CC"]) == {"AA:BB:CC:DD:EE:F1", "AA:BB:CC:DD:EE:F2"}
    assert clients["DE:AD:BE:EF:00:03"] == ["99:88:77:66:55:44"]
    # Clients are attached to their AP record too.
    assert len(by_bssid["00:11:22:AA:BB:CC"].clients) == 2
