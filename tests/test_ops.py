"""Tests for command construction and the execution-policy runners."""

from __future__ import annotations

from airkit import ops as ops_mod


# -- command builders are exact and shell-free ------------------------------

def test_cmd_builders_exact_argv():
    assert ops_mod.cmd_iw_dev() == ["iw", "dev"]
    assert ops_mod.cmd_ip_link() == ["ip", "link", "show"]
    assert ops_mod.cmd_iw_phy("phy0") == ["iw", "phy", "phy0", "info"]
    assert ops_mod.cmd_iw_scan("wlan0") == ["iw", "dev", "wlan0", "scan"]
    assert ops_mod.cmd_monitor_start("wlan0") == ["airmon-ng", "start", "wlan0"]
    assert ops_mod.cmd_monitor_stop("wlan0mon") == ["airmon-ng", "stop", "wlan0mon"]
    assert ops_mod.cmd_check_kill() == ["airmon-ng", "check", "kill"]


def test_cmd_capture_argv():
    argv = ops_mod.cmd_capture("wlan0mon", "AA:BB:CC:DD:EE:FF", 6, "airkit-x")
    assert argv == [
        "airodump-ng", "--bssid", "AA:BB:CC:DD:EE:FF", "--channel", "6",
        "--write", "airkit-x", "--output-format", "pcap,csv", "wlan0mon",
    ]


def test_cmd_deauth_broadcast_and_targeted():
    assert ops_mod.cmd_deauth("wlan0mon", "AA:BB:CC:DD:EE:FF", 5) == [
        "aireplay-ng", "--deauth", "5", "-a", "AA:BB:CC:DD:EE:FF", "wlan0mon",
    ]
    assert ops_mod.cmd_deauth("wlan0mon", "AA:BB:CC:DD:EE:FF", 3, "11:22:33:44:55:66") == [
        "aireplay-ng", "--deauth", "3", "-a", "AA:BB:CC:DD:EE:FF",
        "-c", "11:22:33:44:55:66", "wlan0mon",
    ]


def test_cmd_crack_argv():
    assert ops_mod.cmd_crack("cap-01.cap", "/w/rockyou.txt", "AA:BB:CC:DD:EE:FF") == [
        "aircrack-ng", "-w", "/w/rockyou.txt", "-b", "AA:BB:CC:DD:EE:FF", "cap-01.cap",
    ]


# -- dry runner never executes ---------------------------------------------

def test_dry_runner_records_and_flags_without_executing():
    runner = ops_mod.DryRunRunner()
    # A command that would be destructive on real hardware.
    result = runner.run(ops_mod.cmd_deauth("wlan0mon", "AA:BB:CC:DD:EE:FF", 100))
    assert result.dry_run is True
    assert result.returncode == 0
    assert result.stdout == ""
    assert runner.calls == [["aireplay-ng", "--deauth", "100", "-a",
                             "AA:BB:CC:DD:EE:FF", "wlan0mon"]]
    assert "aireplay-ng --deauth 100" in result.command_line


def test_ops_active_defaults_to_dry():
    ops = ops_mod.Ops()
    assert ops.active_is_dry is True
    result = ops.monitor_start("wlan0")
    assert result.dry_run is True
    assert result.argv == ["airmon-ng", "start", "wlan0"]


# -- subprocess runner actually runs a harmless real command ----------------

def test_subprocess_runner_runs_true():
    runner = ops_mod.SubprocessRunner()
    result = runner.run(["true"])
    assert result.dry_run is False
    assert result.ok is True
    assert result.returncode == 0


def test_subprocess_runner_reports_missing_command():
    runner = ops_mod.SubprocessRunner()
    result = runner.run(["this-command-does-not-exist-airkit"])
    assert result.returncode == 127
    assert "not found" in result.error


def test_subprocess_runner_captures_stdout():
    runner = ops_mod.SubprocessRunner()
    result = runner.run(["printf", "hello"])
    assert result.stdout == "hello"


def test_command_line_quotes_arguments():
    r = ops_mod.CommandResult(argv=["aircrack-ng", "-w", "/path with space/list.txt",
                                    "cap.cap"])
    assert "'/path with space/list.txt'" in r.command_line
