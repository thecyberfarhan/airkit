"""The loopback-only web control panel.

A tiny stdlib HTTP server (ThreadingHTTPServer) that serves the single-page UI
and a small JSON API over it. Two safety properties are enforced here:

* It binds only to a loopback address. ``validate_host`` refuses anything else,
  so the panel is never exposed on the network.
* It also checks the Host header on every request and rejects non-loopback
  values, which blunts DNS-rebinding attempts from a browser.

The server owns an ``AppState`` that wires the preflight, the ops facade (with a
dry runner for the active steps unless the box is active-ready and the operator
passed --allow-active), the scanner and the workflow session together. Keeping
that in one object makes the whole server constructible with fakes in tests.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from . import ops as ops_mod
from . import preflight as preflight_mod
from . import scan as scan_mod
from . import webui
from .parsers import AccessPoint
from .workflow import Session, WorkflowError

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost", "ip6-localhost"}


def validate_host(host: str) -> bool:
    """True only for loopback hostnames/addresses."""
    h = (host or "").strip().strip("[]").lower()
    if "%" in h:  # strip IPv6 zone id
        h = h.split("%", 1)[0]
    return h in LOOPBACK_HOSTS


class AppState:
    """Everything the handlers act on, assembled so it can be faked in tests."""

    def __init__(
        self,
        allow_active: bool = False,
        preflight_report: preflight_mod.PreflightReport | None = None,
        ops: ops_mod.Ops | None = None,
        scanner: Callable[[], scan_mod.ScanResult] | None = None,
    ) -> None:
        self.allow_active = allow_active
        self.preflight = preflight_report or preflight_mod.run_preflight()

        if ops is None:
            active_runner: ops_mod.Runner = ops_mod.DryRunRunner()
            if allow_active and self.preflight.active_ready:
                active_runner = ops_mod.SubprocessRunner()
            ops = ops_mod.Ops(ro=ops_mod.SubprocessRunner(), active=active_runner)
        self.ops = ops

        self.session = Session(preflight=self.preflight, ops=self.ops)
        self._scanner = scanner or self._default_scan
        self.last_scan: list[AccessPoint] = []

    def _default_scan(self) -> scan_mod.ScanResult:
        have_nmcli = "nmcli" not in self.preflight.missing_passive_tools
        have_iw = "iw" not in self.preflight.missing_passive_tools
        return scan_mod.scan(
            ops=self.ops,
            iface=self.session.iface,
            have_nmcli=have_nmcli,
            have_iw=have_iw,
        )

    # -- API operations ---------------------------------------------------

    def api_preflight(self) -> dict:
        return self.preflight.to_dict()

    def api_scan(self) -> dict:
        result = self._scanner()
        self.last_scan = result.access_points
        return {
            "method": result.method,
            "note": result.note,
            "access_points": [
                {
                    "bssid": ap.bssid, "ssid": ap.ssid, "channel": ap.channel,
                    "signal": ap.signal, "security": ap.security, "wps": ap.wps,
                    "clients": ap.clients,
                }
                for ap in result.access_points
            ],
        }

    def api_select(self, index: int) -> dict:
        if not (0 <= index < len(self.last_scan)):
            raise WorkflowError("no such access point in the last scan")
        self.session.select_target(self.last_scan[index])
        return self.session.state()

    def api_authorize(self, step: str, acknowledge: bool, confirm: str) -> dict:
        self.session.authorize(step, acknowledge, confirm)
        return self.session.state()

    def api_action(self, step: str, **kwargs) -> dict:
        if step == "monitor":
            self.session.run_monitor()
        elif step == "capture":
            self.session.run_capture()
        elif step == "deauth":
            self.session.run_deauth(
                count=int(kwargs.get("count", 5)),
                client=kwargs.get("client") or None,
            )
        elif step == "crack":
            wordlist = kwargs.get("wordlist") or "/usr/share/wordlists/rockyou.txt"
            self.session.run_crack(wordlist)
        else:
            raise WorkflowError(f"unknown step: {step}")
        return self.session.state()

    def api_state(self) -> dict:
        return self.session.state()


def make_handler(state: AppState):
    class Handler(BaseHTTPRequestHandler):
        server_version = "airkit"
        protocol_version = "HTTP/1.1"

        def log_message(self, *args) -> None:  # keep stdout clean
            pass

        # -- helpers ------------------------------------------------------
        def _loopback_ok(self) -> bool:
            host = self.headers.get("Host", "")
            hostname = host.rsplit(":", 1)[0] if host else ""
            return validate_host(hostname or "localhost")

        def _send_json(self, obj: dict, code: int = 200) -> None:
            payload = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(payload)

        def _send_html(self, html: str) -> None:
            payload = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length", 0) or 0)
            if not length:
                return {}
            raw = self.rfile.read(length)
            try:
                return json.loads(raw.decode("utf-8")) if raw else {}
            except (ValueError, UnicodeDecodeError):
                return {}

        # -- routing ------------------------------------------------------
        def do_GET(self) -> None:
            if not self._loopback_ok():
                self._send_json({"error": "loopback only"}, 403)
                return
            if self.path == "/" or self.path.startswith("/index"):
                self._send_html(webui.render_page())
            elif self.path == "/api/preflight":
                self._send_json(state.api_preflight())
            elif self.path == "/api/state":
                self._send_json(state.api_state())
            else:
                self._send_json({"error": "not found"}, 404)

        def do_POST(self) -> None:
            if not self._loopback_ok():
                self._send_json({"error": "loopback only"}, 403)
                return
            body = self._body()
            try:
                if self.path == "/api/scan":
                    self._send_json(state.api_scan())
                elif self.path == "/api/select":
                    self._send_json(state.api_select(int(body.get("index", -1))))
                elif self.path == "/api/authorize":
                    self._send_json(state.api_authorize(
                        str(body.get("step", "")),
                        bool(body.get("acknowledge", False)),
                        str(body.get("confirm", "")),
                    ))
                elif self.path == "/api/action":
                    self._send_json(state.api_action(**body))
                else:
                    self._send_json({"error": "not found"}, 404)
            except WorkflowError as exc:
                self._send_json({"error": str(exc)}, 400)
            except Exception as exc:  # noqa: BLE001 - surface, do not crash
                self._send_json({"error": f"{type(exc).__name__}: {exc}"}, 500)

    return Handler


def build_server(host: str, port: int, state: AppState) -> ThreadingHTTPServer:
    if not validate_host(host):
        raise ValueError(
            f"refusing to bind non-loopback host {host!r}; airkit is loopback only"
        )
    bind_host = "127.0.0.1" if host in ("localhost",) else host
    return ThreadingHTTPServer((bind_host, port), make_handler(state))
