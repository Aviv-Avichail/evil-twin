"""
setup.py — Hardware and environment preparation.

Two classes:
  - InterfaceManager: owns a single wireless adapter; root check, listing,
    mode switching, NetworkManager handoff.
  - ChannelHopper: cycles the adapter through channels for the duration of a
    scan; usable as a context manager.

We deliberately use legacy `iwconfig` (wireless-tools) instead of `iw` —
`iwconfig` is present on virtually every Linux distro that supports Wi-Fi,
whereas `iw` is missing on some minimal installs (we hit this empirically).
"""

import logging
import os
import subprocess
import sys
import threading
import time
from typing import Optional

log = logging.getLogger("scanner")


class InterfaceManager:
    """Wraps one wireless interface: root check, mode switching, NM handoff."""

    def __init__(self, interface: str):
        self.interface = interface

    # --- privilege & enumeration ------------------------------------------------

    @staticmethod
    def check_root() -> None:
        """Abort if not root. Monitor mode and injection both require it."""
        if os.geteuid() != 0:
            log.error("This script must be run as root (try: sudo python3 scanner.py)")
            sys.exit(1)

    @staticmethod
    def list_wireless() -> list:
        """Return all wireless interface names by probing /sys/class/net.

        A 'wireless' subdirectory under /sys/class/net/<iface> only exists for
        interfaces with a wireless driver attached — far more reliable than
        parsing iwconfig output.
        """
        interfaces = []
        try:
            for iface in os.listdir("/sys/class/net"):
                if os.path.exists(f"/sys/class/net/{iface}/wireless"):
                    interfaces.append(iface)
        except OSError as e:
            log.error(f"Could not list interfaces: {e}")
        log.debug(f"detected wireless interfaces: {interfaces}")
        return interfaces

    @classmethod
    def from_user_selection(cls) -> "InterfaceManager":
        """Factory: pick an interface interactively (auto-selects if only one)."""
        interfaces = cls.list_wireless()
        if not interfaces:
            log.error("No wireless interfaces found. Make sure your adapter is connected.")
            sys.exit(1)

        if len(interfaces) == 1:
            log.info(f"Using interface: {interfaces[0]}")
            return cls(interfaces[0])

        print("\nAvailable wireless interfaces:")
        print("-" * 30)
        for i, iface in enumerate(interfaces):
            print(f"  {i}  {iface}")
        print("-" * 30)

        while True:
            try:
                raw = input(f"Select interface [0-{len(interfaces) - 1}]: ").strip()
                idx = int(raw)
                if 0 <= idx < len(interfaces):
                    return cls(interfaces[idx])
                print(f"  Enter a number between 0 and {len(interfaces) - 1}.")
            except ValueError:
                print("  Invalid input — enter a number.")
            except (KeyboardInterrupt, EOFError):
                log.info("Aborted.")
                sys.exit(0)

    # --- shell helper -----------------------------------------------------------

    @staticmethod
    def _run(cmd: list) -> int:
        """Shell out, log stdout/stderr/exit code, return exit code.

        Uses argv lists so interface names never pass through a root shell.
        """
        log.debug(f"$ {' '.join(str(part) for part in cmd)}")
        try:
            result = subprocess.run(cmd, capture_output=True, text=True)
        except FileNotFoundError as e:
            log.debug(f"command not found: {e}")
            return 127
        if result.stdout.strip():
            log.debug(f"stdout: {result.stdout.strip()}")
        if result.stderr.strip():
            log.debug(f"stderr: {result.stderr.strip()}")
        log.debug(f"exit code: {result.returncode}")
        return result.returncode

    # --- mode queries & transitions --------------------------------------------

    def get_mode(self) -> str:
        """Query current mode by parsing `iwconfig` (Mode:Monitor / Mode:Managed)."""
        try:
            result = subprocess.run(
                ["iwconfig", self.interface],
                capture_output=True, text=True, timeout=3,
            )
            for token in result.stdout.split():
                if token.startswith("Mode:"):
                    return token.split(":", 1)[1].lower()
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            log.debug(f"iwconfig query failed: {e}")
        return "unknown"

    def release_from_nm(self) -> None:
        """Mark the interface unmanaged so NetworkManager stops touching it.

        Without this, NM sees the link bounce and tries to reconnect to a saved
        SSID, which silently kicks the adapter out of monitor mode.
        """
        try:
            result = subprocess.run(
                ["nmcli", "device", "set", self.interface, "managed", "no"],
                capture_output=True, text=True, timeout=3,
            )
            log.debug(f"nmcli unmanage rc={result.returncode} stderr={result.stderr.strip()}")
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            # nmcli isn't always installed (DragonOS / minimal distros). Harmless.
            log.debug(f"nmcli not available: {e}")

    def restore_to_nm(self) -> None:
        """Hand the interface back to NetworkManager (cleanup)."""
        try:
            subprocess.run(
                ["nmcli", "device", "set", self.interface, "managed", "yes"],
                capture_output=True, text=True, timeout=3,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

    def set_monitor_mode(self) -> bool:
        """Put the adapter into 802.11 monitor mode.

        Drivers refuse to change mode while the interface is up, hence the
        down -> set type -> up sequence. We then verify via iwconfig — some
        adapters return success but silently stay in managed mode.
        """
        log.debug(f"setting {self.interface} to monitor mode (current: {self.get_mode()})")

        # Release from NM *before* the link bounce, or NM "fixes" it back on up.
        self.release_from_nm()

        self._run(["ip", "link", "set", self.interface, "down"])
        self._run(["iwconfig", self.interface, "mode", "monitor"])
        self._run(["ip", "link", "set", self.interface, "up"])

        mode = self.get_mode()
        log.debug(f"mode after change: {mode}")
        if mode != "monitor":
            log.error(f"Failed to set {self.interface} to monitor mode (mode={mode}).")
            log.error("Adapter may not support monitor mode.")
            return False

        log.debug(f"{self.interface} is now in monitor mode.")
        return True

    def set_channel(self, channel) -> bool:
        """Tune the adapter to a fixed channel.

        Used in Phase 3 (victim ID): once we know the target's channel we stop
        hopping and lock here, so we capture every frame the target exchanges.
        Assumes the adapter is already in monitor mode.
        """
        rc = self._run(["iwconfig", self.interface, "channel", str(channel)])
        return rc == 0

    def prepare_for_ap_mode(self) -> bool:
        """Reset the adapter to a state hostapd can take over from.

        Used between Phase 3 (monitor) and Phase 4 (AP). hostapd switches
        the interface to AP mode itself via nl80211, but it can't transition
        directly from monitor — and `iwconfig mode managed` requires the link
        be down. We also release from NM so it doesn't interfere once hostapd
        brings the link back up.

        We deliberately leave the interface DOWN: hostapd brings it up in AP mode.
        """
        log.debug(f"preparing {self.interface} for AP mode")
        self.release_from_nm()
        down_rc = self._run(["ip", "link", "set", self.interface, "down"])
        mode_rc = self._run(["iwconfig", self.interface, "mode", "managed"])
        return down_rc == 0 and mode_rc == 0

    def set_managed_mode(self) -> bool:
        """Restore the adapter to normal managed mode (post-attack cleanup)."""
        log.debug(f"restoring {self.interface} to managed mode")
        self._run(["ip", "link", "set", self.interface, "down"])
        self._run(["iwconfig", self.interface, "mode", "managed"])
        self._run(["ip", "link", "set", self.interface, "up"])
        self.restore_to_nm()

        mode = self.get_mode()
        log.debug(f"mode after restore: {mode}")
        return mode == "managed"


class ChannelHopper:
    """Background channel-hopper for the duration of a scan.

    A monitor-mode adapter only sees beacons on its currently-tuned channel,
    so to discover APs across the whole band we cycle through channels.
    Usable as a context manager — auto-stops on __exit__.
    """

    DEFAULT_CHANNELS = list(range(1, 14))  # 2.4 GHz channels 1-13 (14 is Japan-only)

    def __init__(self, interface: str, channels: Optional[list] = None, dwell: float = 0.5):
        self.interface = interface
        self.channels = channels if channels is not None else self.DEFAULT_CHANNELS
        self.dwell = dwell  # seconds per channel
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("ChannelHopper already started")
        self._stop.clear()
        # daemon=True so this thread doesn't keep the process alive at exit
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.dwell + 0.2)
            self._thread = None

    def __enter__(self) -> "ChannelHopper":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    def _loop(self) -> None:
        log.debug(f"channel hopper started on {self.interface}")
        while not self._stop.is_set():
            for ch in self.channels:
                if self._stop.is_set():
                    break
                try:
                    result = subprocess.run(
                        ["iwconfig", self.interface, "channel", str(ch)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                except FileNotFoundError:
                    log.debug("iwconfig not found; channel hopper stopped")
                    return
                rc = result.returncode
                if rc != 0:
                    log.debug(f"iwconfig channel {ch} failed rc={rc}")
                else:
                    log.debug(f"hopped to channel {ch}")
                time.sleep(self.dwell)
        log.debug("channel hopper stopped")
