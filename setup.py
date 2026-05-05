import os


def set_monitor_mode(interface: str):
    os.system(f"sudo ip link set {interface} down")
    os.system(f"sudo iwconfig {interface} mode monitor")
    os.system(f"sudo ip link set {interface} up")
    print("success")