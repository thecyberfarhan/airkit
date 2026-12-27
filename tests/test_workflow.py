"""State-machine tests: ordering, authorization, dry-run vs real execution."""

from __future__ import annotations

import pytest

from airkit import ops as ops_mod
from airkit import preflight as pf
from airkit import workflow as wf
from airkit.parsers import AccessPoint
from conftest import capable_outputs, degraded_outputs, make_ops


TARGET = AccessPoint(bssid="AA:BB:CC:DD:EE:FF", ssid="HomeNet",
                     channel=6, security="WPA2")


def _capable_report():
    return pf.run_preflight(ops=make_ops(capable_outputs()),
                            which=lambda n: "/usr/bin/" + n, geteuid=lambda: 0)


def _degraded_report():
    return pf.run_preflight(ops=make_ops(degraded_outputs()),
                            which=lambda n: "/usr/bin/" + n, geteuid=lambda: 1000)


def dry_session():
    """Capable preflight but a dry active runner (the build-without-hardware case)."""
    return wf.Session(preflight=_capable_report(), ops=ops_mod.Ops())


def real_session():
    """A fake 'real' active runner that reports success without touching a radio."""
    ops = ops_mod.Ops(ro=ops_mod.FakeRunner(capable_outputs()),
                      active=ops_mod.FakeRunner({}))  # returns ok, not dry_run
    return wf.Session(preflight=_capable_report(), ops=ops)


def _authorize_ok(sess, step):
    sess.authorize(step, acknowledge=True, confirm=wf.CONFIRM_PHRASE)


# -- authorization gating ---------------------------------------------------

def test_authorize_requires_a_target_first():
    sess = dry_session()
    with pytest.raises(wf.NoTarget):
        sess.authorize(wf.MONITOR, acknowledge=True, confirm=wf.CONFIRM_PHRASE)


def test_authorize_requires_ack_and_exact_phrase():
    sess = dry_session()
    sess.select_target(TARGET)
    with pytest.raises(wf.NotAuthorized):
        sess.authorize(wf.MONITOR, acknowledge=False, confirm=wf.CONFIRM_PHRASE)
    with pytest.raises(wf.NotAuthorized):
        sess.authorize(wf.MONITOR, acknowledge=True, confirm="authorized")  # wrong case
    with pytest.raises(wf.NotAuthorized):
        sess.authorize(wf.MONITOR, acknowledge=True, confirm="")
    _authorize_ok(sess, wf.MONITOR)
    assert sess.steps[wf.MONITOR].authorized is True


def test_cannot_run_step_without_target():
    sess = dry_session()
    with pytest.raises(wf.NoTarget):
        sess.run_monitor()


def test_cannot_run_step_without_authorization():
    sess = dry_session()
    sess.select_target(TARGET)
    with pytest.raises(wf.NotAuthorized):
        sess.run_monitor()


# -- ordering ---------------------------------------------------------------

def test_capture_locked_until_monitor_done():
    sess = dry_session()
    sess.select_target(TARGET)
    assert sess.steps[wf.CAPTURE].status == "locked"
    _authorize_ok(sess, wf.CAPTURE)
    # Authorized, but monitor has not run, so it is still locked.
    with pytest.raises(wf.StepLocked):
        sess.run_capture()


def test_crack_requires_capture_not_deauth():
    sess = real_session()
    sess.select_target(TARGET)
    _authorize_ok(sess, wf.MONITOR); sess.run_monitor()
    _authorize_ok(sess, wf.CAPTURE); sess.run_capture()
    # Deauth is optional; crack should be runnable straight after capture.
    _authorize_ok(sess, wf.CRACK)
    step = sess.run_crack("/usr/share/wordlists/rockyou.txt")
    assert step.status == "done"


def test_selecting_new_target_resets_authorization_and_steps():
    sess = real_session()
    sess.select_target(TARGET)
    _authorize_ok(sess, wf.MONITOR); sess.run_monitor()
    assert sess.steps[wf.MONITOR].status == "done"
    sess.select_target(AccessPoint(bssid="11:22:33:44:55:66", ssid="Other", channel=1))
    assert sess.steps[wf.MONITOR].status in ("ready",)  # reset, target present
    assert sess.steps[wf.MONITOR].authorized is False
    assert sess.monitor_iface is None


# -- dry-run path (no capable adapter) --------------------------------------

def test_dry_run_prints_exact_command_and_touches_nothing():
    sess = dry_session()
    assert sess.active_dry is True
    sess.select_target(TARGET)
    _authorize_ok(sess, wf.MONITOR)
    step = sess.run_monitor()
    assert step.status == "dry_run"
    assert step.command == ["airmon-ng", "start", "wlan0"]
    assert "DRY RUN" in step.detail
    assert "airmon-ng start wlan0" in step.detail


def test_dry_run_deauth_shows_full_command():
    sess = dry_session()
    sess.select_target(TARGET)
    _authorize_ok(sess, wf.MONITOR); sess.run_monitor()
    _authorize_ok(sess, wf.CAPTURE); sess.run_capture()
    _authorize_ok(sess, wf.DEAUTH)
    step = sess.run_deauth(count=10)
    assert step.status == "dry_run"
    assert step.command[:3] == ["aireplay-ng", "--deauth", "10"]
    assert "-a AA:BB:CC:DD:EE:FF" in " ".join(step.command)


def test_dry_run_capture_builds_channel_from_target():
    sess = dry_session()
    sess.select_target(TARGET)
    _authorize_ok(sess, wf.MONITOR); sess.run_monitor()
    _authorize_ok(sess, wf.CAPTURE)
    step = sess.run_capture()
    assert step.status == "dry_run"
    assert "--channel 6" in " ".join(step.command)
    assert "--bssid AA:BB:CC:DD:EE:FF" in " ".join(step.command)


# -- real path (simulated success) ------------------------------------------

def test_real_path_runs_full_sequence():
    sess = real_session()
    assert sess.active_dry is False
    sess.select_target(TARGET)
    _authorize_ok(sess, wf.MONITOR)
    assert sess.run_monitor().status == "done"
    assert sess.monitor_iface == "wlan0mon"          # airmon-ng renames the iface
    _authorize_ok(sess, wf.CAPTURE)
    assert sess.run_capture().status == "done"
    _authorize_ok(sess, wf.DEAUTH)
    assert sess.run_deauth().status == "done"
    _authorize_ok(sess, wf.CRACK)
    assert sess.run_crack("/w/list.txt").status == "done"


def test_real_path_failure_is_reported_not_hidden():
    ops = ops_mod.Ops(ro=ops_mod.FakeRunner(capable_outputs()),
                      active=ops_mod.FakeRunner({}, returncode=1))
    sess = wf.Session(preflight=_capable_report(), ops=ops)
    sess.select_target(TARGET)
    _authorize_ok(sess, wf.MONITOR)
    step = sess.run_monitor()
    assert step.status == "failed"


# -- serialisation ----------------------------------------------------------

def test_state_serialises_steps_and_phrase():
    sess = dry_session()
    sess.select_target(TARGET)
    state = sess.state()
    assert state["confirm_phrase"] == wf.CONFIRM_PHRASE
    assert state["active_dry"] is True
    assert [s["name"] for s in state["steps"]] == wf.STEP_ORDER
    assert state["target"]["ssid"] == "HomeNet"
