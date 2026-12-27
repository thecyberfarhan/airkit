# airkit

A loopback-only Wi-Fi security auditor and pentest-workflow control panel. It
tells you honestly what your adapter and your box can do, scans the air around
you and reads off each access point's security posture, then walks the active
audit steps (monitor mode, handshake capture, optional deauth, cracking) behind
an explicit, per-action authorization gate.

airkit is built for the operator who wants the aircrack-ng workflow organised
and guarded, not hidden. Every radio-touching command is constructed in one
place and shown to you before it runs, and on a machine without a capable
adapter the active steps run as a dry run: they print the exact command they
would have run and change nothing on the air.

## At a glance

| | |
|---|---|
| Kind | Original |
| Status | Active |
| Language | Python |
| Requires | Python 3.10+ on Linux, plus the system Wi-Fi tools |
| Skill area | Tooling and automation |
| Scope | Authorized testing only |
| License | MIT |

## Authorization and scope

**Use airkit only on networks you own, or networks you have explicit written
authorization to test.** Someone saying "sure, use our wifi" is permission to
*use* the network, not permission to attack, deauthenticate, capture or crack
it. Capturing handshakes, sending deauthentication frames and cracking keys
against a network you are not authorized to test is very likely illegal where
you live. You are responsible for staying inside your authorization.

airkit enforces this in two ways, but it cannot know what you are authorized to
do, so the final responsibility is yours:

- The passive, read-only parts (preflight, scanning) are always available.
- Every active step is disabled until you select a target, tick an
  acknowledgement that you are authorized to test *that* network, and type a
  confirmation phrase. Changing the target clears every authorization.

## How it works

1. **Preflight.** On launch airkit checks, and shows pass or fail with a fix for
   each: the wireless interfaces present (parsed from `iw dev`, falling back to
   `ip link`), whether any adapter's phy advertises monitor mode (`iw phy`), which
   CLI tools are installed (`iw`, `ip`, `nmcli`, and the aircrack-ng suite:
   `airmon-ng`, `airodump-ng`, `aireplay-ng`, `aircrack-ng`), and whether it is
   running as root. The active steps stay locked until the box is "active ready"
   (adapter present, monitor capable, root, and the aircrack-ng tools installed).

2. **Scan.** A passive, read-only scan enumerates nearby access points with their
   security posture (Open, WEP, WPA, WPA2, WPA3, mixed WPA2/WPA3, and Enterprise),
   WPS state, channel and signal, plus associated clients where available. It
   prefers `nmcli` so it works on an ordinary managed-mode adapter without monitor
   mode or root, and falls back to `iw dev <iface> scan` for the richer details
   (WPS, exact AKM suites).

3. **Workflow.** You pick a target access point, then drive the active steps in
   order: enable monitor mode, capture the handshake, optionally send a few deauth
   frames to make a client reconnect and speed the capture, then hand the capture
   to a dictionary attack. Each step is authorized on its own and shows you the
   exact command, its status, and the result.

## Install

airkit is pure Python standard library with no runtime dependencies. It shells
out to the system Wi-Fi tools, so install those separately (see Requirements).

```
pipx install .
```

or, for development:

```
python -m pip install -e ".[dev]"
```

Either way you get an `airkit` command.

### Requirements

- Python 3.10 or newer.
- `iw`, `ip` and `nmcli` for discovery and passive scanning.
- The aircrack-ng suite (`airmon-ng`, `airodump-ng`, `aireplay-ng`,
  `aircrack-ng`) for the active steps.
- A wireless adapter whose driver supports monitor mode, and root, for the
  active steps. None of these are needed to run the preflight or a passive scan.

On Arch: `sudo pacman -S iw iproute2 networkmanager aircrack-ng`.
On Debian/Ubuntu: `sudo apt install iw iproute2 network-manager aircrack-ng`.

## Usage

Launch the control panel (binds `127.0.0.1:8777` by default and opens a browser):

```
airkit
```

For the active steps to run for real you need an active-ready box and must opt
in explicitly:

```
sudo airkit --allow-active
```

Without `--allow-active`, or on a box that is not active-ready, the active steps
run as a dry run and print the command they would have run.

Quick console checks without the GUI:

```
airkit --preflight
airkit --scan
```

Other flags: `--host` (loopback only), `--port`, `--no-browser`, `--version`.

## Dry run and the "verify on hardware" note

airkit was built and tested on a machine with no monitor-mode wireless adapter.
The safe, parseable parts are fully implemented and covered by tests: the
preflight detection and its parsers, the scan-output parsers (nmcli, iw scan,
airodump CSV), the security classification, the workflow state machine, the
command construction, and the web server and its API.

The radio-touching steps (monitor mode, capture, deauth, crack) are implemented
as command construction plus guards, and are routed through an ops layer that
runs them only when the box is active-ready and you pass `--allow-active`.
Everywhere else they are a dry run. The command strings and the guard logic are
unit tested, but end-to-end execution against a real adapter is **pending
verification on hardware**. When you run airkit on a capable adapter, treat the
first live run of each active step as something to confirm, not assume.

## Development

```
python -m pip install -e ".[dev]"
python -m pytest
```

The test suite drives every parser and the preflight logic against captured
sample command output under `tests/fixtures/`, exercises the state machine for
both the dry-run and a simulated real-execution path, and spins up the server on
loopback to check the API and the loopback enforcement. CI runs the suite and
`pyflakes` on Python 3.10 through 3.13.

## Limitations

- Linux only. It depends on `iw`, `nmcli` and the aircrack-ng suite.
- Live execution of the active steps is pending verification on real hardware,
  as described above.
- Passive scanning reports what the system tools report; a hidden SSID shows as
  hidden, and nmcli does not report WPS (an iw scan fills that in).
- It is single-user and loopback only by design. It never binds a public
  address and rejects non-loopback Host headers.

## License

MIT. See [LICENSE](LICENSE).
