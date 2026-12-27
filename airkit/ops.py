"""The single place where airkit touches (or declines to touch) the radio.

Two ideas live here and nowhere else:

1. Command construction. Every shell command airkit may run is built by a small
   pure function (``cmd_*``) that takes typed arguments and returns an argv list.
   These are trivial to unit test and leave no room for string-interpolation
   mistakes or shell injection, because nothing is ever passed to a shell.

2. Execution policy. A ``Runner`` decides whether an argv list is actually run.
   ``SubprocessRunner`` runs it. ``DryRunRunner`` never runs anything: it records
   the argv and hands back a result flagged ``dry_run=True`` carrying the exact
   command it would have run. Read-only discovery (iw, ip, nmcli) uses a real
   runner; the active, radio-touching steps use whichever runner the caller
   chose, which is the dry runner unless the hardware is capable and the operator
   has opted in.
"""

from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass, field
from typing import Sequence


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------


@dataclass
class CommandResult:
    """The outcome of a command, whether it ran or was only described."""

    argv: list[str]
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""
    dry_run: bool = False
    timed_out: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.error

    @property
    def command_line(self) -> str:
        """The command as a copy-pasteable shell string (for display only)."""
        return " ".join(shlex.quote(part) for part in self.argv)


# ---------------------------------------------------------------------------
# Runners
# ---------------------------------------------------------------------------


class Runner:
    """A thing that can run (or refuse to run) an argv list."""

    def run(self, argv: Sequence[str], timeout: float = 30.0) -> CommandResult:
        raise NotImplementedError


class SubprocessRunner(Runner):
    """Actually executes commands. Used for read-only discovery and scans."""

    def run(self, argv: Sequence[str], timeout: float = 30.0) -> CommandResult:
        argv = list(argv)
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            return CommandResult(argv=argv, returncode=127, error="command not found")
        except subprocess.TimeoutExpired:
            return CommandResult(argv=argv, returncode=124, timed_out=True,
                                 error=f"timed out after {timeout}s")
        except OSError as exc:  # pragma: no cover - defensive
            return CommandResult(argv=argv, returncode=1, error=str(exc))
        return CommandResult(
            argv=argv,
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )


class DryRunRunner(Runner):
    """Never executes. Records the argv and returns it as the result.

    This is the default engine for every active step, so that on a box with no
    capable adapter the tool shows exactly what it *would* have run and changes
    nothing on the radio.
    """

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], timeout: float = 30.0) -> CommandResult:
        argv = list(argv)
        self.calls.append(argv)
        return CommandResult(
            argv=argv,
            returncode=0,
            stdout="",
            stderr="",
            dry_run=True,
        )


class FakeRunner(Runner):
    """A runner that replays canned output. Used by the test suite only.

    ``outputs`` maps a key to the text that a matching command returns. The key
    is matched against the whole command line and against ``argv[0]`` plus the
    first argument, so a test can key on just ``"iw dev"`` or ``"nmcli"``.
    """

    def __init__(self, outputs: dict[str, str] | None = None,
                 returncode: int = 0) -> None:
        self.outputs = outputs or {}
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def run(self, argv: Sequence[str], timeout: float = 30.0) -> CommandResult:
        argv = list(argv)
        self.calls.append(argv)
        line = " ".join(argv)
        # Pick the most specific (longest) key the command line matches, so
        # "iw dev wlan0 scan" never collides with a shorter "iw dev" key.
        best_key = None
        for key in self.outputs:
            if line == key or line.startswith(key + " ") or line == key:
                if best_key is None or len(key) > len(best_key):
                    best_key = key
        if best_key is not None:
            return CommandResult(argv=argv, returncode=self.returncode,
                                 stdout=self.outputs[best_key])
        return CommandResult(argv=argv, returncode=self.returncode, stdout="")


# ---------------------------------------------------------------------------
# Command builders (pure, typed, shell-free)
# ---------------------------------------------------------------------------

# Read-only discovery and passive scan.

def cmd_iw_dev() -> list[str]:
    return ["iw", "dev"]


def cmd_ip_link() -> list[str]:
    return ["ip", "link", "show"]


def cmd_iw_phy(phy: str) -> list[str]:
    # ``phy`` is a kernel phy name such as "phy0".
    return ["iw", "phy", phy, "info"]


def cmd_nmcli_scan() -> list[str]:
    fields = "IN-USE,BSSID,SSID,CHAN,FREQ,SIGNAL,SECURITY"
    return ["nmcli", "-t", "-f", fields, "device", "wifi", "list", "--rescan", "yes"]


def cmd_iw_scan(iface: str) -> list[str]:
    return ["iw", "dev", iface, "scan"]


# Active, radio-touching steps. Built here, gated by the caller's runner.

def cmd_monitor_start(iface: str) -> list[str]:
    return ["airmon-ng", "start", iface]


def cmd_monitor_stop(iface: str) -> list[str]:
    return ["airmon-ng", "stop", iface]


def cmd_check_kill() -> list[str]:
    # Stops NetworkManager/wpa_supplicant processes that fight monitor mode.
    return ["airmon-ng", "check", "kill"]


def cmd_capture(iface: str, bssid: str, channel: int, write_prefix: str) -> list[str]:
    return [
        "airodump-ng",
        "--bssid", bssid,
        "--channel", str(channel),
        "--write", write_prefix,
        "--output-format", "pcap,csv",
        iface,
    ]


def cmd_deauth(iface: str, bssid: str, count: int = 5,
               client: str | None = None) -> list[str]:
    argv = ["aireplay-ng", "--deauth", str(count), "-a", bssid]
    if client:
        argv += ["-c", client]
    argv.append(iface)
    return argv


def cmd_crack(cap_file: str, wordlist: str, bssid: str) -> list[str]:
    return ["aircrack-ng", "-w", wordlist, "-b", bssid, cap_file]


# ---------------------------------------------------------------------------
# Ops facade
# ---------------------------------------------------------------------------


@dataclass
class Ops:
    """Routes read-only work to one runner and active work to another.

    ``ro`` runs discovery and scans (real on a live box, faked in tests).
    ``active`` runs the radio-touching steps, and defaults to a dry runner so
    nothing on the air is ever touched by accident.
    """

    ro: Runner = field(default_factory=SubprocessRunner)
    active: Runner = field(default_factory=DryRunRunner)

    # read-only
    def iw_dev(self) -> CommandResult:
        return self.ro.run(cmd_iw_dev())

    def ip_link(self) -> CommandResult:
        return self.ro.run(cmd_ip_link())

    def iw_phy(self, phy: str) -> CommandResult:
        return self.ro.run(cmd_iw_phy(phy))

    def nmcli_scan(self) -> CommandResult:
        return self.ro.run(cmd_nmcli_scan(), timeout=60.0)

    def iw_scan(self, iface: str) -> CommandResult:
        return self.ro.run(cmd_iw_scan(iface), timeout=60.0)

    # active
    def monitor_start(self, iface: str) -> CommandResult:
        return self.active.run(cmd_monitor_start(iface))

    def monitor_stop(self, iface: str) -> CommandResult:
        return self.active.run(cmd_monitor_stop(iface))

    def capture(self, iface: str, bssid: str, channel: int,
                write_prefix: str) -> CommandResult:
        # A real capture is open-ended; the server launches it and stops it on
        # the operator's command. The dry runner ignores the timeout.
        return self.active.run(cmd_capture(iface, bssid, channel, write_prefix),
                               timeout=120.0)

    def deauth(self, iface: str, bssid: str, count: int = 5,
               client: str | None = None) -> CommandResult:
        return self.active.run(cmd_deauth(iface, bssid, count, client))

    def crack(self, cap_file: str, wordlist: str, bssid: str) -> CommandResult:
        return self.active.run(cmd_crack(cap_file, wordlist, bssid), timeout=600.0)

    @property
    def active_is_dry(self) -> bool:
        return isinstance(self.active, DryRunRunner)
