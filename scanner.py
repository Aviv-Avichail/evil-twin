import os
import threading
import time

from scapy.all import sniff
from scapy.layers.l2 import Ether


def change_channels(interface:str):
        for i in range(1,14):
                time.sleep(5)
                print("yes")
                os.system(f"sudo iwconfig {interface} channel {i}")

def beacon_sniffing(interface:str):
        t = threading.Thread(target=change_channels,args=interface)
        packets = sniff(iface=interface, filter="type mgt subtype beacon", timeout=60)
        t.start()
        for pkt in packets:
                ssid = pkt.info.decode(errors="ignore") or "Hidden SSID"
                capability = pkt.cap
                bssid = pkt.addr2
                rssi = getattr(pkt, 'dBm_AntSignal', "N/A")
                print(f"{ssid} - {bssid} - {rssi}")