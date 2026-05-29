"""
network.py — Domain model for discovered Wi-Fi networks.

Three classes:
  - Network: immutable record of a single discovered AP.
  - BeaconParser: turns a Scapy 802.11 beacon frame into a Network.
  - NetworkRegistry: thread-safe dedup store keyed by BSSID.

Kept free of any I/O or UI concerns — Scanner is responsible for that.
"""

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

from scapy.all import Dot11, Dot11Beacon, Dot11Elt

log = logging.getLogger("scanner")


@dataclass
class Network:
    """Single discovered Wi-Fi network. Plain data, no behaviour."""
    ssid: str
    bssid: str
    rssi: Optional[int]
    security: str   # "WPA2" / "WPA" / "WEP" / "Open"
    channel: str    # string, since some beacons omit DS Param Set ("?")
    last_seen: float = field(default_factory=time.time)


class BeaconParser:
    """Converts Scapy beacon packets into Network instances.

    Stateless namespace — all methods are static. Subclassing/swapping would
    let us support a different frame source (e.g. file-based replay) later.
    """

    # 802.11 Information Element IDs we care about:
    _IE_SSID = 0
    _IE_DS_PARAM = 3      # Carries channel number
    _IE_RSN = 48          # WPA2 / 802.11i Robust Security Network
    _IE_VENDOR = 221      # Vendor-specific (WPA1 lives here)

    # Microsoft OUI + WPA type byte — identifies a WPA1 IE inside a vendor IE.
    _WPA_OUI_TYPE = b'\x00\x50\xf2\x01'

    @classmethod
    def parse(cls, pkt) -> Optional[Network]:
        """Parse a beacon packet into a Network, or None if not parseable."""
        if not pkt.haslayer(Dot11Beacon) or not pkt.haslayer(Dot11Elt):
            return None
        try:
            # addr2 = source (transmitter) MAC; for a beacon this is the AP BSSID.
            bssid = pkt[Dot11].addr2
            if not bssid:
                return None
            bssid = bssid.lower()

            # The first Dot11Elt in a beacon is always the SSID IE (ID 0).
            ssid_raw = pkt[Dot11Elt].info
            ssid = (
                ssid_raw.decode(errors='ignore')
                if isinstance(ssid_raw, bytes)
                else str(ssid_raw)
            )
            ssid = ssid if ssid != "" else "<Hidden>"

            return Network(
                ssid=ssid,
                bssid=bssid,
                rssi=getattr(pkt, 'dBm_AntSignal', None),
                security=cls._security(pkt),
                channel=cls._channel(pkt),
            )
        except Exception as e:
            log.debug(f"parse error: {e}")
            return None

    @classmethod
    def _security(cls, pkt) -> str:
        """Walk the IE chain and decide security suite."""
        has_rsn = False
        has_wpa = False

        elt = pkt.getlayer(Dot11Elt)
        while elt and isinstance(elt, Dot11Elt):
            if elt.ID == cls._IE_RSN:
                has_rsn = True
            elif elt.ID == cls._IE_VENDOR and isinstance(elt.info, bytes) \
                    and elt.info[:4] == cls._WPA_OUI_TYPE:
                has_wpa = True
            # Walk to next Dot11Elt by descending into payload.
            elt = elt.payload.getlayer(Dot11Elt) if elt.payload else None

        if has_rsn:
            return "WPA2"
        if has_wpa:
            return "WPA"
        # Privacy bit set without RSN/WPA IEs means legacy WEP.
        if pkt[Dot11Beacon].cap.privacy:
            return "WEP"
        return "Open"

    @classmethod
    def _channel(cls, pkt) -> str:
        """Read channel from DS Parameter Set IE.

        We trust the beacon's stated channel rather than the receive-channel,
        because beacons leak across adjacent channels.
        """
        elt = pkt.getlayer(Dot11Elt)
        while elt and isinstance(elt, Dot11Elt):
            if elt.ID == cls._IE_DS_PARAM and elt.info:
                return str(elt.info[0])
            elt = elt.payload.getlayer(Dot11Elt) if elt.payload else None
        return "?"


class NetworkRegistry:
    """Thread-safe BSSID-keyed store of discovered networks."""

    # RSSI fallback for sorting when an adapter doesn't expose dBm_AntSignal.
    _RSSI_FLOOR = -999

    def __init__(self):
        self._networks: dict = {}
        self._lock = threading.Lock()

    def add_or_update(self, network: Network) -> bool:
        """Store the network. Update only if the new RSSI is better.

        Returns True if this BSSID was previously unseen.

        Keeping the strongest-RSSI sample gives more reliable readings — that
        observation came from the antenna being best-positioned for this AP.
        """
        with self._lock:
            existing = self._networks.get(network.bssid)
            is_new = existing is None
            should_update = is_new or (
                network.rssi is not None
                and (existing.rssi is None or network.rssi > existing.rssi)
            )
            if should_update:
                self._networks[network.bssid] = network
            return is_new

    def all_sorted(self) -> list:
        """All networks, strongest signal first."""
        with self._lock:
            items = list(self._networks.values())
        items.sort(
            key=lambda n: n.rssi if n.rssi is not None else self._RSSI_FLOOR,
            reverse=True,
        )
        return items

    def clear(self) -> None:
        with self._lock:
            self._networks.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._networks)
