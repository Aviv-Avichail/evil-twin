"""
client.py — Domain model for wireless clients (stations) associated with a target AP.

Three classes, parallel to network.py but for clients instead of APs:
  - Client: data record for a single STA.
  - ClientFrameParser: identifies a STA from any 802.11 frame addressed
    to/from a given BSSID.
  - ClientRegistry: thread-safe dedup store keyed by client MAC.

This module is I/O free — VictimFinder is the orchestrator that drives it.
"""

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from scapy.all import Dot11, Dot11Elt, Dot11ProbeReq

log = logging.getLogger("scanner")


@dataclass
class Client:
    """A single observed wireless station talking to the target AP."""
    mac: str
    ap_bssid: str               # the BSSID this station is communicating with
    rssi: Optional[int] = None  # best observed signal
    packets: int = 0            # frames seen involving this client
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)


class ClientFrameParser:
    """Identifies the client MAC in an 802.11 frame addressed to/from a target BSSID.

    Address roles in infrastructure data frames:
      - client -> AP   : addr1=BSSID, addr2=client
      - AP   -> client : addr1=client, addr2=BSSID
    So if exactly one of addr1/addr2 is the target BSSID, the other is the client
    (as long as it's a unicast MAC and not the BSSID itself).
    """

    # All-zero MAC shows up in malformed/control frames where addresses aren't
    # actually meaningful. Treat as invalid so it doesn't pollute the victim list.
    _NULL_MAC = "00:00:00:00:00:00"

    @staticmethod
    def _normalize_mac(mac: Optional[str]) -> Optional[str]:
        return mac.lower() if isinstance(mac, str) else mac

    @staticmethod
    def is_group_address(mac: Optional[str]) -> bool:
        """True for broadcast/multicast (I/G bit, the low bit of the first octet)."""
        mac = ClientFrameParser._normalize_mac(mac)
        if not mac:
            return True
        try:
            # Group bit set => multicast (01:..., 33:..., ff:ff:ff:ff:ff:ff, etc.)
            return bool(int(mac.split(":")[0], 16) & 0x01)
        except (ValueError, IndexError):
            return True

    @classmethod
    def _is_valid_client(cls, mac: Optional[str], target_bssid: str) -> bool:
        """A client MAC must be unicast, non-null, and not the AP itself."""
        mac = cls._normalize_mac(mac)
        target_bssid = cls._normalize_mac(target_bssid) or ""
        if not mac or mac == cls._NULL_MAC:
            return False
        if mac == target_bssid:
            return False
        return not cls.is_group_address(mac)

    @classmethod
    def extract_client(cls, pkt, target_bssid: str) -> Optional[str]:
        """Return the client MAC if pkt is between target_bssid and a unicast peer."""
        if not pkt.haslayer(Dot11):
            return None

        target_bssid = cls._normalize_mac(target_bssid) or ""
        a1 = cls._normalize_mac(pkt[Dot11].addr1)
        a2 = cls._normalize_mac(pkt[Dot11].addr2)
        a3 = cls._normalize_mac(pkt[Dot11].addr3)

        # client -> AP : addr1 is the AP (BSSID), addr2 is the client.
        if a1 == target_bssid and cls._is_valid_client(a2, target_bssid):
            return a2

        # AP -> client : addr2 is the AP (BSSID), addr1 is the client.
        if a2 == target_bssid and cls._is_valid_client(a1, target_bssid):
            return a1

        # AP -> multicast/broadcast : addr1 is a group address, addr2 is the AP,
        # and addr3 is the original source address. When the AP is relaying a
        # multicast packet sent by a wireless station (mDNS/SSDP/ARP/etc.),
        # addr3 is the client MAC we need for Phase 3.
        if (
            a2 == target_bssid
            and cls.is_group_address(a1)
            and cls._is_valid_client(a3, target_bssid)
        ):
            return a3

        # Some management/data frames carry the BSSID in addr3. In those cases
        # addr2 is usually the station; fall back to addr1 if addr2 is not usable.
        if a3 == target_bssid:
            if cls._is_valid_client(a2, target_bssid):
                return a2
            if cls._is_valid_client(a1, target_bssid):
                return a1

        return None

    @classmethod
    def probe_ssid(cls, pkt) -> Optional[str]:
        """Return the SSID from a probe request.

        Returns "" for wildcard probes, None when the frame has no parseable SSID
        element, and the decoded SSID string for directed probes.
        """
        if not pkt.haslayer(Dot11ProbeReq) or not pkt.haslayer(Dot11Elt):
            return None

        elt = pkt.getlayer(Dot11Elt)
        while elt and isinstance(elt, Dot11Elt):
            if elt.ID == 0:
                if not elt.info:
                    return ""
                try:
                    return elt.info.decode(errors="ignore")
                except Exception:
                    return None
            elt = elt.payload.getlayer(Dot11Elt) if elt.payload else None
        return None

    @classmethod
    def extract_probing_client(cls, pkt, target_ssid: str) -> Optional[str]:
        """If pkt is a probe request asking for target_ssid, return the prober MAC.

        Phones with a saved SSID broadcast directed probe requests for that
        SSID, even when associated to a different AP or idle. Catching these
        widens Phase 3 from "active data sender" to "any device that's saved
        this network" — and those are exactly the right victims for an evil
        twin, because they'll auto-join the clone.
        """
        if target_ssid == "<Hidden>":
            return None
        probed_ssid = cls.probe_ssid(pkt)

        if probed_ssid != target_ssid:
            return None

        # The prober's MAC is addr2 (transmitter). addr1 is broadcast.
        client_mac = cls._normalize_mac(pkt[Dot11].addr2)
        return client_mac if cls._is_valid_client(client_mac, "") else None


class ClientRegistry:
    """Thread-safe MAC-keyed store of observed clients."""

    def __init__(self):
        self._clients: dict = {}
        self._lock = threading.Lock()

    def observe(self, mac: str, ap_bssid: str, rssi: Optional[int]) -> bool:
        """Record one observation of a client frame. Returns True if MAC is new.

        Keeps the best (highest) RSSI seen and bumps the packet count — packet
        count is the best heuristic for "how active is this client right now",
        which is what we want to pick a juicy victim.
        """
        now = time.time()
        with self._lock:
            existing = self._clients.get(mac)
            if existing is None:
                self._clients[mac] = Client(
                    mac=mac, ap_bssid=ap_bssid, rssi=rssi,
                    packets=1, first_seen=now, last_seen=now,
                )
                return True

            existing.packets += 1
            existing.last_seen = now
            if rssi is not None and (existing.rssi is None or rssi > existing.rssi):
                existing.rssi = rssi
            return False

    def all_sorted(self) -> list:
        """Clients sorted by activity (packet count) descending — most active first."""
        with self._lock:
            items = list(self._clients.values())
        items.sort(key=lambda c: c.packets, reverse=True)
        return items

    def clear(self) -> None:
        with self._lock:
            self._clients.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._clients)
