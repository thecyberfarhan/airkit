"""The operator-driven state machine for the active audit steps.

The workflow is a short, ordered path the operator walks against one selected
target: enable monitor mode, capture a handshake, optionally deauth a client to
speed the capture, then hand the capture to a cracking step. Three rules are
enforced here, in one place:

* Ordering. Each step has prerequisites (you cannot capture before monitor mode,
  cannot crack before a capture exists).
* Authorization. Every active step requires an explicit per-action confirmation
  (a ticked acknowledgement plus a typed phrase) tied to the current target.
  Changing the target clears all authorizations.
* Execution policy. The step runs through the Ops active runner. When that is
  the dry runner (no capable adapter, or active execution not enabled), the step
  does not touch the radio: it records the exact command it would have run and
  is marked as a dry run. Real execution additionally requires that the preflight
  reports the box as active-ready.

The server is a thin layer over this: it turns HTTP requests into these calls.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import ops as ops_mod
from .parsers import AccessPoint
from .preflight import PreflightReport


# The operator types this exactly to authorize an active step. It is intentionally
# plain and unmistakable; the UI pairs it with a tick box and the target's name.
CONFIRM_PHRASE = "AUTHORIZED"


class WorkflowError(Exception):
    """Base class for refusals the UI should show the operator verbatim."""


class NoTarget(WorkflowError):
    pass


class StepLocked(WorkflowError):
    pass


class NotAuthorized(WorkflowError):
    pass


# Step identifiers and their human titles / prerequisites.
MONITOR = "monitor"
CAPTURE = "capture"
DEAUTH = "deauth"
CRACK = "crack"

STEP_ORDER = [MONITOR, CAPTURE, DEAUTH, CRACK]
STEP_TITLES = {
    MONITOR: "Enable monitor mode",
    CAPTURE: "Capture handshake",
    DEAUTH: "Deauth to speed capture (optional)",
    CRACK: "Crack the captured handshake",
}
# What must be done before a step may run. DEAUTH needs a running capture;
# we model that as "capture attempted".
PREREQUISITES = {
    MONITOR: [],
    CAPTURE: [MONITOR],
    DEAUTH: [CAPTURE],
    CRACK: [CAPTURE],
}


@dataclass
class StepState:
    name: str
    title: str
    status: str = "locked"          # locked / ready / done / dry_run / failed
    authorized: bool = False
    command: list[str] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "title": self.title,
            "status": self.status,
            "authorized": self.authorized,
            "command": " ".join(self.command) if self.command else "",
            "detail": self.detail,
        }


@dataclass
class Session:
    preflight: PreflightReport
    ops: ops_mod.Ops = field(default_factory=ops_mod.Ops)
    iface: str | None = None
    target: AccessPoint | None = None
    monitor_iface: str | None = None
    capture_prefix: str | None = None
    steps: dict[str, StepState] = field(init=False)

    def __post_init__(self) -> None:
        self.steps = {
            name: StepState(name=name, title=STEP_TITLES[name])
            for name in STEP_ORDER
        }
        if self.iface is None and self.preflight.interfaces:
            self.iface = self.preflight.interfaces[0].name
        self._recompute_locks()

    # -- target -----------------------------------------------------------

    def select_target(self, ap: AccessPoint) -> None:
        """Choose the AP to audit. Resets every authorization and step state."""
        self.target = ap
        self.monitor_iface = None
        self.capture_prefix = None
        for step in self.steps.values():
            step.authorized = False
            step.command = []
            step.detail = ""
            step.status = "locked"
        self._recompute_locks()

    # -- authorization ----------------------------------------------------

    def authorize(self, step_name: str, acknowledge: bool,
                  confirm: str) -> None:
        """Authorize one active step for the current target.

        Requires the tick box and the exact typed phrase. Refuses if no target
        is selected, so an authorization is always bound to a named network.
        """
        if step_name not in self.steps:
            raise WorkflowError(f"unknown step: {step_name}")
        if self.target is None:
            raise NoTarget("select a target network before authorizing any step")
        if not acknowledge:
            raise NotAuthorized("you must tick the authorization acknowledgement")
        if (confirm or "").strip() != CONFIRM_PHRASE:
            raise NotAuthorized(
                f'type {CONFIRM_PHRASE!r} exactly to confirm you are authorized '
                f'to test "{self.target.ssid or self.target.bssid}"'
            )
        self.steps[step_name].authorized = True
        self._recompute_locks()

    # -- guards -----------------------------------------------------------

    def _prereqs_met(self, step_name: str) -> bool:
        for req in PREREQUISITES[step_name]:
            if self.steps[req].status not in ("done", "dry_run"):
                return False
        return True

    def _recompute_locks(self) -> None:
        for name, step in self.steps.items():
            if step.status in ("done", "dry_run", "failed"):
                continue
            if self.target is None or not self._prereqs_met(name):
                step.status = "locked"
            else:
                step.status = "ready"

    def _require_runnable(self, step_name: str) -> None:
        if self.target is None:
            raise NoTarget("select a target network first")
        if not self._prereqs_met(step_name):
            missing = [r for r in PREREQUISITES[step_name]
                       if self.steps[r].status not in ("done", "dry_run")]
            raise StepLocked(
                f"{STEP_TITLES[step_name]} is locked: finish {', '.join(missing)} first"
            )
        if not self.steps[step_name].authorized:
            raise NotAuthorized(
                f"{STEP_TITLES[step_name]} is not authorized for this target"
            )

    @property
    def active_dry(self) -> bool:
        return self.ops.active_is_dry

    def _record(self, step_name: str, result: ops_mod.CommandResult,
                detail_ok: str) -> StepState:
        step = self.steps[step_name]
        step.command = result.argv
        if result.dry_run:
            step.status = "dry_run"
            step.detail = ("DRY RUN (no capable adapter / active execution off). "
                           "Would run: " + result.command_line)
        elif result.ok:
            step.status = "done"
            step.detail = detail_ok
        else:
            step.status = "failed"
            step.detail = (result.stderr.strip() or result.error
                           or f"exit code {result.returncode}")
        self._recompute_locks()
        return step

    # -- steps ------------------------------------------------------------

    def run_monitor(self) -> StepState:
        self._require_runnable(MONITOR)
        iface = self.iface or "wlan0"
        result = self.ops.monitor_start(iface)
        # On real hardware airmon-ng typically renames wlanN -> wlanNmon.
        self.monitor_iface = iface if result.dry_run else f"{iface}mon"
        return self._record(
            MONITOR, result,
            f"monitor mode requested on {iface} (interface now {self.monitor_iface})",
        )

    def run_capture(self) -> StepState:
        self._require_runnable(CAPTURE)
        assert self.target is not None
        iface = self.monitor_iface or self.iface or "wlan0"
        channel = self.target.channel or 1
        safe_bssid = self.target.bssid.replace(":", "")
        self.capture_prefix = f"airkit-{safe_bssid}"
        result = self.ops.capture(iface, self.target.bssid, channel,
                                  self.capture_prefix)
        return self._record(
            CAPTURE, result,
            f"capturing on {iface} ch {channel} to {self.capture_prefix}-01.cap",
        )

    def run_deauth(self, count: int = 5, client: str | None = None) -> StepState:
        self._require_runnable(DEAUTH)
        assert self.target is not None
        iface = self.monitor_iface or self.iface or "wlan0"
        result = self.ops.deauth(iface, self.target.bssid, count, client)
        who = client if client else "broadcast (all clients)"
        return self._record(
            DEAUTH, result,
            f"sent {count} deauth frame bursts at {self.target.bssid} -> {who}",
        )

    def run_crack(self, wordlist: str) -> StepState:
        self._require_runnable(CRACK)
        assert self.target is not None
        prefix = self.capture_prefix or f"airkit-{self.target.bssid.replace(':', '')}"
        cap_file = f"{prefix}-01.cap"
        result = self.ops.crack(cap_file, wordlist, self.target.bssid)
        return self._record(
            CRACK, result,
            f"running dictionary attack on {cap_file} with {wordlist}",
        )

    # -- serialisation ----------------------------------------------------

    def state(self) -> dict:
        return {
            "iface": self.iface,
            "active_dry": self.active_dry,
            "confirm_phrase": CONFIRM_PHRASE,
            "target": None if self.target is None else {
                "bssid": self.target.bssid,
                "ssid": self.target.ssid,
                "channel": self.target.channel,
                "security": self.target.security,
                "wps": self.target.wps,
            },
            "monitor_iface": self.monitor_iface,
            "capture_prefix": self.capture_prefix,
            "steps": [self.steps[name].to_dict() for name in STEP_ORDER],
        }
