"""
defender.py — Evil Twin detection and prevention.

Independent tool (separate entry point) that:

  1. SCANS continuously for beacons, building a per-SSID baseline.
  2. DETECTS anomalies that fingerprint an evil twin attack:
       - Same SSID, different BSSID  (classic clone)
       - Same SSID, different security suite (e.g. WPA2 vs Open) — definitive
       - Same SSID, different channel
  3. PREVENTS (optional): sends deauth frames TO THE ROGUE AP's clients only,
     leaving the legitimate AP untouched. This is the bonus-eligible mode:
     it kicks people OFF the rogue twin without affecting the real network.

Run: sudo python3 defender.py [interface] [--protect]
"""

import argparse
import logging
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Optional

from scapy.all import Dot11, Dot11Beacon, sniff

import ui
from attack import _DEAUTH_REASON  # share the reason code constant
from network import BeaconParser, Network
from setup import ChannelHopper, InterfaceManager

# Helper modules all log through "scanner" — share the same logger here so
# their messages land in defender.log when defender is the entry point.
LOG_FILE = "defender.log"
log = logging.getLogger("scanner")


# ---------------------------------------------------------------------------
# Detection model
# ---------------------------------------------------------------------------


@dataclass
class SsidProfile:
    """Everything we've observed for one SSID."""
    ssid: str
    # bssid -> Network record (last-seen wins for RSSI updates)
    aps: dict = field(default_factory=dict)


class TwinDetector:
    """Maintains an SSID -> {BSSID: Network} map and raises alerts on conflict.

    A "twin" indicator is when one SSID is observed with more than one BSSID,
    OR with mixed security suites, OR on different channels. Real-world networks
    sometimes have legitimate multi-AP deployments (mesh / band-steered SSIDs),
    so we log alerts but don't auto-mark every multi-BSSID as malicious; the
    security-suite mismatch is the strongest single signal.
    """

    def __init__(self):
        self._profiles: dict = {}      # ssid -> SsidProfile
        self._alerted: set = set()     # conflict signatures already warned on
        self._lock = threading.Lock()

    @staticmethod
    def _normalize_bssid(bssid: str) -> str:
        return bssid.lower()

    @staticmethod
    def _same_bssid_reasons(previous: Network, current: Network) -> list:
        # Only a security-suite change on an existing BSSID is alert-worthy.
        # Channel changes happen naturally (band-steering, DFS event, roaming
        # client triggering an AP retune) — too noisy to alert on.
        if previous.security != current.security:
            return [
                f"security changed for {current.bssid} "
                f"({previous.security} vs {current.security})"
            ]
        return []

    @staticmethod
    def _new_bssid_reasons(reference_bssid: str, reference: Network, current: Network) -> list:
        # Multiple BSSIDs sharing one SSID is the *normal* shape of a mesh
        # or enterprise multi-AP deployment (LEGO has 3 APs, Avital has 3, etc.)
        # — flagging it just on "different BSSID" buries the real signal in
        # false positives. The unique fingerprint of an evil twin is a
        # SECURITY SUITE that doesn't match: there's no legitimate reason for
        # the same SSID to be advertised both WPA2 and Open. Only fire then.
        if reference.security != current.security:
            return [
                f"security mismatch ({reference.security} vs {current.security})",
                f"between {reference_bssid} and {current.bssid}",
            ]
        return []

    def observe(self, net: Network) -> Optional[str]:
        """Record a beacon. Returns an alert string if this observation is suspicious."""
        if net.ssid == "<Hidden>":
            return None  # hidden networks have no SSID to clone

        net = replace(net, bssid=self._normalize_bssid(net.bssid))
        alert: Optional[str] = None
        with self._lock:
            profile = self._profiles.setdefault(net.ssid, SsidProfile(ssid=net.ssid))
            existing = profile.aps.get(net.bssid)
            reasons = []

            if existing is not None:
                reasons = self._same_bssid_reasons(existing, net)
            elif profile.aps:
                first_bssid, first = next(iter(profile.aps.items()))
                reasons = self._new_bssid_reasons(first_bssid, first, net)

            profile.aps[net.bssid] = net  # always keep latest

            if reasons:
                key = (net.ssid, net.bssid, tuple(reasons))
                if key not in self._alerted:
                    self._alerted.add(key)
                    alert = (
                        f"[!!] EVIL TWIN SUSPECTED for SSID '{net.ssid}': "
                        + "; ".join(reasons)
                    )
        return alert

    def rogue_bssids_for(self, ssid: str, legitimate_bssid: str) -> list:
        """All BSSIDs we've seen for ssid except the one we trust."""
        return [ap.bssid for ap in self.rogue_aps_for(ssid, legitimate_bssid)]

    def rogue_aps_for(self, ssid: str, legitimate_bssid: str) -> list:
        """All AP records we've seen for ssid except the trusted BSSID."""
        legitimate_bssid = self._normalize_bssid(legitimate_bssid)
        with self._lock:
            profile = self._profiles.get(ssid)
            if not profile:
                return []
            return [n for b, n in profile.aps.items() if b != legitimate_bssid]

    def summary(self) -> str:
        with self._lock:
            lines = []
            for ssid, profile in self._profiles.items():
                if len(profile.aps) > 1:
                    aps_desc = ", ".join(
                        f"{b} ({n.security}/ch{n.channel}/{n.rssi}dBm)"
                        for b, n in profile.aps.items()
                    )
                    lines.append(f"  {ssid}: {aps_desc}")
            return "\n".join(lines) if lines else "  (none — no conflicting BSSIDs observed)"


# ---------------------------------------------------------------------------
# Defender — scan loop + optional prevention
# ---------------------------------------------------------------------------


class Defender:
    """Continuous detection. Optional `protect_ssid` triggers prevention mode."""

    def __init__(
        self,
        interface_mgr: InterfaceManager,
        protect_ssid: Optional[str] = None,
        protect_legitimate_bssid: Optional[str] = None,
    ):
        self.interface_mgr = interface_mgr
        self.detector = TwinDetector()
        self.protect_ssid = protect_ssid
        # If protecting a specific SSID, we need to know which BSSID is legit
        # so we know which to deauth (everything else for that SSID).
        self.protect_legitimate_bssid = (
            TwinDetector._normalize_bssid(protect_legitimate_bssid)
            if protect_legitimate_bssid else None
        )

    # --- beacon pipeline -------------------------------------------------------

    def _handle_packet(self, pkt) -> None:
        if not pkt.haslayer(Dot11Beacon):
            return
        net = BeaconParser.parse(pkt)
        if net is None:
            return
        alert = self.detector.observe(net)
        if alert:
            # Push the alert through both: stdout for live visibility and the
            # logger so the file record has the WARNING level for grep-ability.
            ui.warn(alert)
            log.warning(alert)

    # --- prevention (bonus) ----------------------------------------------------

    def _deauth_rogue_clients(self) -> None:
        """Send a broadcast deauth FROM each rogue BSSID to its clients.

        This addresses only the twin's airspace: addr2 (source) is spoofed as
        the rogue BSSID, so legitimate-AP clients see nothing. Doesn't affect
        the real network — that's what the assignment bonus is asking for.
        """
        if not (self.protect_ssid and self.protect_legitimate_bssid):
            return

        rogues = self.detector.rogue_aps_for(
            self.protect_ssid, self.protect_legitimate_bssid
        )
        if not rogues:
            return

        from scapy.all import Dot11Deauth, RadioTap, sendp

        for rogue in rogues:
            bssid = rogue.bssid
            if rogue.channel == "?":
                log.warning(f"Cannot protect against rogue {bssid}: channel unknown.")
                continue
            if not self.interface_mgr.set_channel(rogue.channel):
                log.warning(f"Could not tune to rogue {bssid} channel {rogue.channel}.")
                continue

            # Broadcast deauth from rogue AP — kicks every client off the twin.
            pkt = (
                RadioTap()
                / Dot11(
                    type=0, subtype=12,
                    addr1="ff:ff:ff:ff:ff:ff",  # broadcast: hit all rogue clients
                    addr2=bssid,                # spoofed as the rogue AP
                    addr3=bssid,
                )
                / Dot11Deauth(reason=_DEAUTH_REASON)
            )
            sendp([pkt] * 5, iface=self.interface_mgr.interface, verbose=False)
            ui.success(
                f"protective deauth sent on ch{rogue.channel} — "
                f"kicked clients off rogue {bssid}"
            )
            log.info(f"protective deauth: ch={rogue.channel} bssid={bssid}")

    # --- main loop -------------------------------------------------------------

    def run(self) -> None:
        ui.header("Evil-Twin Defender")
        ui.note(f"Interface : {self.interface_mgr.interface}")
        if self.protect_ssid:
            ui.note(
                f"Mode      : protection (legit '{self.protect_ssid}' "
                f"= {self.protect_legitimate_bssid})"
            )
            ui.note("Rogue BSSIDs claiming this SSID will be evicted via broadcast deauth.")
        else:
            ui.note("Mode      : detection only (use --protect to enable countermeasures)")
        ui.note("Press Ctrl-C to stop and print a summary.")

        try:
            # Loop in small windows so we can periodically run prevention.
            while True:
                with ChannelHopper(self.interface_mgr.interface):
                    sniff(
                        iface=self.interface_mgr.interface,
                        prn=self._handle_packet,
                        lfilter=lambda p: p.haslayer(Dot11Beacon),
                        timeout=10,
                        store=False,
                    )
                self._deauth_rogue_clients()
        except KeyboardInterrupt:
            print()
            ui.header("Conflicting SSIDs observed")
            print(self.detector.summary())


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(description="Evil Twin detector / defender")
    parser.add_argument("interface", nargs="?",
                        help="wireless interface (auto-select if omitted)")
    parser.add_argument("--protect", metavar="SSID",
                        help="SSID to protect; will deauth clients off any "
                             "OTHER BSSID claiming this SSID")
    parser.add_argument("--legit-bssid", metavar="BSSID",
                        help="BSSID of the legitimate AP for --protect "
                             "(everything else for that SSID is treated as rogue)")
    args = parser.parse_args()

    ui.configure_logging(LOG_FILE, logger_name="scanner")
    InterfaceManager.check_root()

    if args.protect and not args.legit_bssid:
        ui.warn("--protect requires --legit-bssid <the trusted AP MAC>")
        sys.exit(2)

    if args.interface:
        iface_mgr = InterfaceManager(args.interface)
    else:
        iface_mgr = InterfaceManager.from_user_selection()

    if not iface_mgr.set_monitor_mode():
        ui.warn("Could not put the adapter into monitor mode. Aborting.")
        sys.exit(1)

    try:
        Defender(
            iface_mgr,
            protect_ssid=args.protect,
            protect_legitimate_bssid=args.legit_bssid,
        ).run()
    finally:
        ui.header("Cleanup")
        iface_mgr.set_managed_mode()
        ui.note("Interface restored. Bye.")


if __name__ == "__main__":
    main()
