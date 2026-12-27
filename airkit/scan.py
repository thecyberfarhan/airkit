"""Passive access-point discovery.

Scanning is deliberately read-only and prefers nmcli, so it works on an ordinary
managed-mode adapter without monitor mode or root. If nmcli is unavailable it
falls back to ``iw dev <iface> scan`` (which usually needs root but still does
not touch the air offensively). On a box with no wireless interface this returns
an empty list, honestly, rather than inventing results.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import ops as ops_mod
from . import parsers


@dataclass
class ScanResult:
    access_points: list[parsers.AccessPoint]
    method: str              # "nmcli", "iw", or "none"
    note: str = ""


def _merge_wps(primary: list[parsers.AccessPoint],
               extra: list[parsers.AccessPoint]) -> None:
    """Copy WPS flags from an iw scan onto nmcli results keyed by BSSID."""

    by_bssid = {ap.bssid: ap for ap in extra}
    for ap in primary:
        other = by_bssid.get(ap.bssid)
        if other and other.wps:
            ap.wps = True


def scan(ops: ops_mod.Ops | None = None,
         iface: str | None = None,
         prefer: str = "nmcli",
         have_nmcli: bool = True,
         have_iw: bool = True) -> ScanResult:
    """Run one passive scan and return normalised access points.

    ``have_nmcli`` / ``have_iw`` let the caller (and tests) reflect what the
    preflight already learned about tool presence, so we do not shell out to a
    tool that is not installed.
    """

    ops = ops or ops_mod.Ops()

    use_nmcli = prefer == "nmcli" and have_nmcli
    if use_nmcli:
        result = ops.nmcli_scan()
        aps = parsers.parse_nmcli_wifi(result.stdout) if result.ok else []
        if aps:
            # Enrich with WPS from an iw scan when we have an interface + iw.
            if iface and have_iw:
                iw_result = ops.iw_scan(iface)
                if iw_result.ok:
                    _merge_wps(aps, parsers.parse_iw_scan(iw_result.stdout))
            return ScanResult(access_points=aps, method="nmcli")
        # nmcli produced nothing; fall through to iw if we can.

    if iface and have_iw:
        iw_result = ops.iw_scan(iface)
        if iw_result.ok:
            aps = parsers.parse_iw_scan(iw_result.stdout)
            note = "" if aps else "iw scan returned no access points"
            return ScanResult(access_points=aps, method="iw", note=note)
        return ScanResult(access_points=[], method="iw",
                          note=iw_result.stderr.strip() or iw_result.error
                          or "iw scan failed")

    note = "no wireless interface available for scanning"
    if not have_nmcli and not have_iw:
        note = "neither nmcli nor iw is installed"
    return ScanResult(access_points=[], method="none", note=note)
