"""Pure parsers for the output of the system Wi-Fi command-line tools.

Nothing here runs a command. Each function takes the text a tool printed and
returns typed records, so the whole discovery and scan layer can be tested
against captured sample output with no radio present. The command output comes
from ``ops``; this module only reads it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------


@dataclass
class Interface:
    """A wireless interface as reported by ``iw dev``."""

    name: str
    phy: str = ""
    type: str = ""
    addr: str = ""
    channel: int | None = None


@dataclass
class PhyCapabilities:
    """The subset of ``iw phy info`` that airkit cares about."""

    phy: str = ""
    supported_modes: list[str] = field(default_factory=list)

    @property
    def supports_monitor(self) -> bool:
        return "monitor" in self.supported_modes


@dataclass
class AccessPoint:
    """One access point, normalised across nmcli and iw scan."""

    bssid: str = ""
    ssid: str = ""
    channel: int | None = None
    signal: int | None = None       # dBm where known
    security: str = "Open"          # Open / WEP / WPA / WPA2 / WPA3 / WPA2/WPA3 / Enterprise
    wps: bool = False
    clients: list[str] = field(default_factory=list)

    @property
    def hidden(self) -> bool:
        return self.ssid == ""


# ---------------------------------------------------------------------------
# iw dev
# ---------------------------------------------------------------------------


def parse_iw_dev(text: str) -> list[Interface]:
    """Parse ``iw dev``. Interfaces are grouped under ``phy#N`` headers."""

    interfaces: list[Interface] = []
    current_phy = ""
    current: Interface | None = None

    for raw in text.splitlines():
        line = raw.strip()
        phy_match = re.match(r"phy#(\d+)", line)
        if phy_match:
            current_phy = f"phy{phy_match.group(1)}"
            continue
        iface_match = re.match(r"Interface\s+(\S+)", line)
        if iface_match:
            current = Interface(name=iface_match.group(1), phy=current_phy)
            interfaces.append(current)
            continue
        if current is None:
            continue
        type_match = re.match(r"type\s+(\S+)", line)
        if type_match:
            current.type = type_match.group(1)
            continue
        addr_match = re.match(r"addr\s+(\S+)", line)
        if addr_match:
            current.addr = addr_match.group(1)
            continue
        chan_match = re.match(r"channel\s+(\d+)", line)
        if chan_match:
            current.channel = int(chan_match.group(1))

    return interfaces


# ---------------------------------------------------------------------------
# ip link (fallback interface discovery)
# ---------------------------------------------------------------------------


def parse_ip_link(text: str) -> list[str]:
    """Return every interface name ``ip link`` lists (wireless or not)."""

    names: list[str] = []
    for line in text.splitlines():
        m = re.match(r"\d+:\s+([^:@]+)[:@]", line)
        if m:
            names.append(m.group(1).strip())
    return names


# ---------------------------------------------------------------------------
# iw phy info
# ---------------------------------------------------------------------------


def parse_iw_phy(text: str, phy: str = "") -> PhyCapabilities:
    """Pull the 'Supported interface modes' list out of ``iw phy info``.

    airkit also treats the 'software interface modes (can always be added)'
    block as a source of modes, because that is where monitor often appears.
    """

    caps = PhyCapabilities(phy=phy)
    lines = text.splitlines()
    collecting = False
    base_indent = 0

    for raw in lines:
        stripped = raw.strip()
        if re.match(r"(Supported interface modes|software interface modes)",
                    stripped):
            collecting = True
            base_indent = len(raw) - len(raw.lstrip())
            continue
        if collecting:
            indent = len(raw) - len(raw.lstrip())
            star = re.match(r"\*\s+(\S+)", stripped)
            if stripped.startswith("*") and star:
                mode = star.group(1)
                if mode not in caps.supported_modes:
                    caps.supported_modes.append(mode)
            elif stripped and indent <= base_indent:
                # A new, less-indented section header ends the block.
                collecting = False

    if not caps.phy:
        m = re.search(r"Wiphy\s+(\S+)", text)
        if m:
            caps.phy = m.group(1)
    return caps


# ---------------------------------------------------------------------------
# Security classification
# ---------------------------------------------------------------------------


def classify_nmcli_security(field_value: str) -> str:
    """Map an nmcli SECURITY field to airkit's normalised posture string."""

    value = (field_value or "").strip()
    if value in ("", "--"):
        return "Open"
    tokens = value.replace("/", " ").split()
    upper = " ".join(tokens).upper()
    has_wpa3 = any(t.upper() in ("WPA3", "SAE") for t in tokens)
    has_wpa2 = "WPA2" in upper
    has_wpa1 = ("WPA1" in upper) or re.search(r"\bWPA\b", upper) is not None
    enterprise = "802.1X" in upper or "EAP" in upper

    if "WEP" in upper:
        return "WEP"
    if has_wpa3 and has_wpa2:
        return "WPA2/WPA3"
    if has_wpa3:
        return "WPA3"
    if has_wpa2:
        return "WPA2-Enterprise" if enterprise else "WPA2"
    if has_wpa1:
        return "WPA-Enterprise" if enterprise else "WPA"
    if enterprise:
        return "Enterprise"
    return value  # unknown, surfaced verbatim rather than guessed


# ---------------------------------------------------------------------------
# nmcli device wifi list  (-t terse mode, ':' separated, '\:' escaped)
# ---------------------------------------------------------------------------


def _split_terse(line: str) -> list[str]:
    """Split an nmcli ``-t`` line on ':' while honouring '\\:' escapes."""

    fields: list[str] = []
    current: list[str] = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            current.append(line[i + 1])
            i += 2
            continue
        if ch == ":":
            fields.append("".join(current))
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    fields.append("".join(current))
    return fields


def parse_nmcli_wifi(text: str) -> list[AccessPoint]:
    """Parse ``nmcli -t -f IN-USE,BSSID,SSID,CHAN,FREQ,SIGNAL,SECURITY ...``.

    nmcli gives a 0-100 signal quality rather than dBm, which we keep as the
    signal value but label as quality in the UI. WPS is not reported by nmcli,
    so it stays False here; an iw scan fills it in.
    """

    aps: list[AccessPoint] = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        parts = _split_terse(raw)
        if len(parts) < 7:
            continue
        in_use, bssid, ssid, chan, _freq, signal, security = parts[:7]
        ap = AccessPoint(
            bssid=bssid.upper(),
            ssid=ssid,
            channel=int(chan) if chan.strip().isdigit() else None,
            signal=int(signal) if signal.strip().lstrip("-").isdigit() else None,
            security=classify_nmcli_security(security),
        )
        aps.append(ap)
    return aps


# ---------------------------------------------------------------------------
# iw dev <iface> scan  (rich: RSN/WPA IEs, WPS, channel, signal)
# ---------------------------------------------------------------------------


def _classify_iw_bss(block: str, has_privacy: bool) -> str:
    rsn = "RSN:" in block
    wpa = re.search(r"WPA:\s", block) is not None or "WPA:\t" in block
    sae = "SAE" in block and rsn
    if rsn and sae:
        # Transition APs advertise both PSK and SAE AKMs.
        if re.search(r"Authentication suites:.*PSK", block):
            return "WPA2/WPA3"
        return "WPA3"
    if rsn:
        return "WPA2"
    if wpa:
        return "WPA"
    if has_privacy:
        return "WEP"
    return "Open"


def parse_iw_scan(text: str) -> list[AccessPoint]:
    """Parse ``iw dev <iface> scan`` into access points with security + WPS."""

    aps: list[AccessPoint] = []
    # Split into per-BSS blocks. Each starts at a line like "BSS 00:11:..".
    blocks = re.split(r"(?m)^BSS\s+", text)
    for block in blocks[1:]:
        bssid_match = re.match(r"([0-9a-fA-F:]{17})", block)
        if not bssid_match:
            continue
        ap = AccessPoint(bssid=bssid_match.group(1).upper())

        signal_match = re.search(r"signal:\s*(-?\d+(?:\.\d+)?)\s*dBm", block)
        if signal_match:
            ap.signal = int(round(float(signal_match.group(1))))

        chan_match = re.search(r"(?:DS Parameter set: channel|primary channel:)\s*(\d+)",
                               block)
        if not chan_match:
            chan_match = re.search(r"\bchannel\s+(\d+)", block)
        if chan_match:
            ap.channel = int(chan_match.group(1))

        # Keep the match on the SSID line itself: a hidden network prints an
        # empty value, and a greedy \s* would otherwise swallow the newline and
        # capture the following line.
        ssid_match = re.search(r"(?m)^[ \t]*SSID:[ \t]*(.*)$", block)
        if ssid_match:
            ap.ssid = ssid_match.group(1).rstrip()

        has_privacy = "Privacy" in block
        ap.security = _classify_iw_bss(block, has_privacy)
        ap.wps = "WPS:" in block or "WPS version" in block
        aps.append(ap)
    return aps


# ---------------------------------------------------------------------------
# airodump-ng CSV (used to read associated clients during a capture)
# ---------------------------------------------------------------------------


def parse_airodump_csv(text: str) -> tuple[list[AccessPoint], dict[str, list[str]]]:
    """Parse airodump-ng CSV into APs and a bssid -> [client macs] map.

    airodump writes two CSV tables separated by a blank line: access points,
    then stations (clients) with the BSSID each is associated to.
    """

    lines = text.splitlines()
    aps: list[AccessPoint] = []
    clients: dict[str, list[str]] = {}

    # Find the two section header rows.
    ap_start = station_start = None
    for idx, line in enumerate(lines):
        low = line.strip().lower()
        if low.startswith("bssid,") and ap_start is None:
            ap_start = idx
        elif low.startswith("station mac,"):
            station_start = idx

    if ap_start is not None:
        end = station_start if station_start is not None else len(lines)
        for line in lines[ap_start + 1:end]:
            if not line.strip():
                continue
            cols = [c.strip() for c in line.split(",")]
            if len(cols) < 14 or not re.match(r"[0-9A-Fa-f:]{17}", cols[0]):
                continue
            bssid = cols[0].upper()
            try:
                channel = int(cols[3]) if cols[3].strip().lstrip("-").isdigit() else None
            except (ValueError, IndexError):
                channel = None
            security = (cols[5] or "Open").strip() or "Open"
            ssid = cols[13] if len(cols) > 13 else ""
            aps.append(AccessPoint(bssid=bssid, ssid=ssid, channel=channel,
                                   security=security))

    if station_start is not None:
        for line in lines[station_start + 1:]:
            if not line.strip():
                continue
            cols = [c.strip() for c in line.split(",")]
            if len(cols) < 6 or not re.match(r"[0-9A-Fa-f:]{17}", cols[0]):
                continue
            station = cols[0].upper()
            bssid = cols[5].upper()
            if re.match(r"[0-9A-Fa-f:]{17}", bssid):
                clients.setdefault(bssid, []).append(station)

    # Attach clients to their AP for convenience.
    for ap in aps:
        ap.clients = clients.get(ap.bssid, [])

    return aps, clients
