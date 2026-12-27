"""airkit: a loopback-only Wi-Fi security auditor and pentest-workflow tool.

airkit inspects the wireless environment the way a careful operator does: it
runs a preflight that tells you honestly what the adapter and the box can do,
scans nearby access points and reads off their security posture, and then walks
the active audit steps (monitor mode, handshake capture, optional deauth,
cracking) behind explicit per-action authorization.

Every radio-touching operation goes through the ops module, so the offensive
commands are built and guarded in one place and never run unless the hardware
is capable and the operator has confirmed authorization. Where no capable
adapter is present, the active steps run as a dry run: they print the exact
command they would have run instead of running it.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
