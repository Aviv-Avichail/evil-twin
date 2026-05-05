import os
import threading
import time

from scapy.all import sniff

def change_channels(interface:str):
        for i in range(1,14):
                time.sleep(5)
                os.system(f"sudo iwconfig {interface} channel {i}")

def beacon_sniffing(interface:str):
        t = threading.Thread(target=change_channels,args=interface)
        packets = sniff(iface=interface, filter="type mgt subtype beacon", timeout=60)
        t.start()
        for pkt in packets:
                bssid = pkt.addr2
                rssi = -(256-ord(pkt.notdecoded[-2:-1]))
