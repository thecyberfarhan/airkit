"""Command-line entry point for airkit.

With no subcommand it launches the loopback web control panel. ``--preflight``
and ``--scan`` give a quick console readout without the GUI, which is handy on a
headless box or for a sanity check.
"""

from __future__ import annotations

import argparse
import sys
import webbrowser

from . import __version__
from . import preflight as preflight_mod
from . import scan as scan_mod
from .server import AppState, build_server, validate_host


SCOPE_NOTICE = (
    "airkit is for networks you own or have explicit written authorization to "
    "test. Permission to use a network is not permission to attack it."
)


def _print_preflight(report: preflight_mod.PreflightReport) -> None:
    print("airkit preflight")
    print("=" * 52)
    for check in report.checks:
        mark = "PASS" if check.passed else ("WARN" if not check.blocking else "FAIL")
        print(f"[{mark}] {check.name}")
        print(f"       {check.detail}")
        if not check.passed and check.fix:
            print(f"       fix: {check.fix}")
    print("-" * 52)
    print(f"passive scan ready : {report.passive_ready}")
    print(f"active steps ready : {report.active_ready}")
    if not report.active_ready:
        print("       active steps will run as DRY-RUN (commands printed, not executed)")


def _print_scan(result: scan_mod.ScanResult) -> None:
    print(f"scan via {result.method}" + (f" ({result.note})" if result.note else ""))
    if not result.access_points:
        print("no access points found")
        return
    print(f"{'SSID':24} {'BSSID':18} {'SEC':12} {'CH':>3} {'SIG':>5} WPS")
    for ap in result.access_points:
        print(f"{(ap.ssid or '<hidden>'):24} {ap.bssid:18} {ap.security:12} "
              f"{str(ap.channel or '?'):>3} {str(ap.signal or '?'):>5} "
              f"{'yes' if ap.wps else '-'}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="airkit",
        description="Loopback-only Wi-Fi security auditor and pentest workflow.",
        epilog=SCOPE_NOTICE,
    )
    p.add_argument("--version", action="version", version=f"airkit {__version__}")
    p.add_argument("--host", default="127.0.0.1",
                   help="loopback host to bind (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=8777,
                   help="port to bind (default 8777)")
    p.add_argument("--allow-active", action="store_true",
                   help="permit real execution of active steps when the box is "
                        "active-ready (default: dry-run only). Verify on hardware.")
    p.add_argument("--no-browser", action="store_true",
                   help="do not open a web browser on launch")
    p.add_argument("--preflight", action="store_true",
                   help="print the preflight report and exit")
    p.add_argument("--scan", action="store_true",
                   help="run a passive scan, print the result and exit")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.preflight:
        _print_preflight(preflight_mod.run_preflight())
        return 0

    if args.scan:
        report = preflight_mod.run_preflight()
        have_nmcli = "nmcli" not in report.missing_passive_tools
        have_iw = "iw" not in report.missing_passive_tools
        iface = report.interfaces[0].name if report.interfaces else None
        _print_scan(scan_mod.scan(iface=iface, have_nmcli=have_nmcli, have_iw=have_iw))
        return 0

    if not validate_host(args.host):
        print(f"error: {args.host!r} is not a loopback address; airkit is loopback only",
              file=sys.stderr)
        return 2

    state = AppState(allow_active=args.allow_active)
    try:
        httpd = build_server(args.host, args.port, state)
    except OSError as exc:
        print(f"error: could not bind {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 1

    url = f"http://{args.host}:{args.port}/"
    print(SCOPE_NOTICE)
    print(f"airkit {__version__} serving on {url} (loopback only; Ctrl-C to stop)")
    if not state.preflight.active_ready:
        print("active steps are in DRY-RUN mode (no capable adapter / not root / "
              "tools missing); commands are printed, not executed")
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
