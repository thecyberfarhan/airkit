"""CLI console-path tests (no server, no real radio commands)."""

from __future__ import annotations

from airkit import cli
from airkit import preflight as pf
from airkit import scan as scan_mod
from airkit.parsers import AccessPoint, Interface


def test_preflight_command_prints_report(monkeypatch, capsys):
    report = pf.PreflightReport(
        checks=[pf.Check("Wireless interface", False, "no wireless interface found",
                         fix="connect an adapter")],
        interfaces=[],
        is_root=False,
    )
    monkeypatch.setattr(cli.preflight_mod, "run_preflight", lambda: report)
    rc = cli.main(["--preflight"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "airkit preflight" in out
    assert "[FAIL] Wireless interface" in out
    assert "active steps ready : False" in out
    assert "DRY-RUN" in out


def test_scan_command_prints_access_points(monkeypatch, capsys):
    report = pf.PreflightReport(interfaces=[Interface(name="wlan0")], is_root=True)
    monkeypatch.setattr(cli.preflight_mod, "run_preflight", lambda: report)
    monkeypatch.setattr(
        cli.scan_mod, "scan",
        lambda **kw: scan_mod.ScanResult(
            access_points=[AccessPoint(bssid="AA:BB:CC:DD:EE:FF", ssid="HomeNet",
                                       channel=6, signal=-42, security="WPA2", wps=True)],
            method="nmcli"),
    )
    rc = cli.main(["--scan"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "scan via nmcli" in out
    assert "HomeNet" in out
    assert "WPA2" in out


def test_rejects_non_loopback_host(capsys):
    rc = cli.main(["--host", "0.0.0.0"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "loopback only" in err


def test_parser_has_expected_flags():
    args = cli.build_parser().parse_args(["--allow-active", "--port", "9000"])
    assert args.allow_active is True
    assert args.port == 9000
