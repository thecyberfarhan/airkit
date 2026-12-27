"""Server tests: loopback enforcement and the JSON API end to end."""

from __future__ import annotations

import http.client
import json
import threading

import pytest

from airkit import ops as ops_mod
from airkit import preflight as pf
from airkit import scan as scan_mod
from airkit import server as server_mod
from airkit import workflow as wf
from airkit.parsers import AccessPoint
from conftest import capable_outputs, make_ops


# -- loopback enforcement ---------------------------------------------------

@pytest.mark.parametrize("host,ok", [
    ("127.0.0.1", True), ("::1", True), ("localhost", True),
    ("0.0.0.0", False), ("192.168.1.10", False), ("example.com", False),
    ("[::1]", True),
])
def test_validate_host(host, ok):
    assert server_mod.validate_host(host) is ok


def test_build_server_refuses_non_loopback():
    state = _state()
    with pytest.raises(ValueError):
        server_mod.build_server("0.0.0.0", 0, state)


# -- a server wired with fakes ----------------------------------------------

def _state():
    report = pf.run_preflight(ops=make_ops(capable_outputs()),
                              which=lambda n: "/usr/bin/" + n, geteuid=lambda: 0)
    aps = [
        AccessPoint(bssid="AA:BB:CC:DD:EE:FF", ssid="HomeNet", channel=6,
                    security="WPA2", wps=True),
        AccessPoint(bssid="DE:AD:BE:EF:00:03", ssid="SecureCorp", channel=40,
                    security="WPA3"),
    ]
    scanner = lambda: scan_mod.ScanResult(access_points=aps, method="nmcli")
    # Dry active runner: active steps print commands, never execute.
    ops = ops_mod.Ops(ro=ops_mod.FakeRunner(capable_outputs()),
                      active=ops_mod.DryRunRunner())
    return server_mod.AppState(preflight_report=report, ops=ops, scanner=scanner)


@pytest.fixture
def live_server():
    state = _state()
    httpd = server_mod.build_server("127.0.0.1", 0, state)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        httpd.shutdown()
        httpd.server_close()


def _req(port, method, path, body=None, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Content-Type": "application/json"}
    if host:
        headers["Host"] = host
    conn.request(method, path, body=json.dumps(body) if body is not None else None,
                 headers=headers)
    resp = conn.getresponse()
    data = resp.read().decode()
    conn.close()
    parsed = json.loads(data) if data and resp.getheader("Content-Type", "").startswith(
        "application/json") else data
    return resp.status, parsed


def test_index_served(live_server):
    status, body = _req(live_server, "GET", "/")
    assert status == 200
    assert "airkit control panel" in body


def test_non_loopback_host_header_rejected(live_server):
    status, body = _req(live_server, "GET", "/", host="evil.example.com")
    assert status == 403
    assert body["error"] == "loopback only"


def test_preflight_endpoint(live_server):
    status, body = _req(live_server, "GET", "/api/preflight")
    assert status == 200
    assert body["active_ready"] is True
    assert any(c["name"] == "Monitor-mode support" for c in body["checks"])


def test_scan_then_select_then_dry_run_action(live_server):
    status, scan = _req(live_server, "POST", "/api/scan", {})
    assert status == 200
    assert len(scan["access_points"]) == 2

    status, state = _req(live_server, "POST", "/api/select", {"index": 0})
    assert status == 200
    assert state["target"]["ssid"] == "HomeNet"

    # Authorizing with the wrong phrase is refused with a clear message.
    status, err = _req(live_server, "POST", "/api/authorize",
                       {"step": "monitor", "acknowledge": True, "confirm": "nope"})
    assert status == 400
    assert "AUTHORIZED" in err["error"]

    # Correct authorization, then run: dry-run because the active runner is dry.
    status, _ = _req(live_server, "POST", "/api/authorize",
                     {"step": "monitor", "acknowledge": True,
                      "confirm": wf.CONFIRM_PHRASE})
    assert status == 200
    status, state = _req(live_server, "POST", "/api/action", {"step": "monitor"})
    assert status == 200
    monitor_step = next(s for s in state["steps"] if s["name"] == "monitor")
    assert monitor_step["status"] == "dry_run"
    assert "airmon-ng start" in monitor_step["command"]


def test_select_out_of_range_is_a_clean_error(live_server):
    _req(live_server, "POST", "/api/scan", {})
    status, err = _req(live_server, "POST", "/api/select", {"index": 99})
    assert status == 400
    assert "no such access point" in err["error"]


def test_action_before_target_is_refused(live_server):
    status, err = _req(live_server, "POST", "/api/action", {"step": "monitor"})
    assert status == 400
    assert "target" in err["error"].lower()
