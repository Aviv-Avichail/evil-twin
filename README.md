# Evil Twin Attack — Assignment 1

Wireless and Mobile Network Security — Ariel University, course 2-7038910-1.

A from-scratch implementation of the six-stage Evil Twin attack plus a
companion defence tool. No use of Aircrack/Wifite/Fluxion or any other
pre-built attack framework — only standard Linux utilities (`iwconfig`,
`ip`, `hostapd`, `dnsmasq`) for hardware/service plumbing.

> **Authorisation:** these tools may only be run against networks and clients
> you own or have explicit written permission to test. Unauthorised use is
> illegal under most jurisdictions and against course policy.

## Contributors

<!-- fill in before submission -->
- Name 1 — ID
- Name 2 — ID

## What's here

### Attack tool — `scanner.py`

Runs all six phases of the attack end to end:

| Phase | Stage | Where it lives |
|------:|-------|----------------|
| 1 | Network discovery (beacon sniff, channel hopping) | `Scanner` in `scanner.py` |
| 2 | Target selection (sorted list, confirmation, rescan) | `Scanner._prompt_selection` |
| 3 | Victim identification (data-frame parsing on locked channel) | `VictimFinder` in `scanner.py` |
| 4 | Evil twin creation (hostapd + dnsmasq) | `EvilTwin` in `scanner.py`, services in `services.py` |
| 5 | Targeted disconnection (spoofed deauth) | `Deauthenticator` in `attack.py` |
| 6 | Credential capture (captive portal) | `CaptivePortal` in `captive_portal.py` |

### Defence tool — `defender.py`

Detects evil twins by watching for SSID/BSSID/security conflicts in the air.
Optional `--protect <SSID>` mode sends broadcast deauths spoofed from the
rogue BSSIDs only, so it kicks clients off the twin **without** touching the
legitimate network (the assignment bonus).

## Architecture

Six modules, each with a single responsibility:

```
setup.py          InterfaceManager, ChannelHopper       hardware/env
network.py        Network, BeaconParser, NetworkRegistry domain (AP side)
client.py         Client, ClientFrameParser, ClientRegistry domain (STA side)
services.py       ManagedService -> Hostapd / Dnsmasq    long-lived daemons
attack.py         Deauthenticator                        Phase 5
captive_portal.py CaptivePortal (stdlib http.server)     Phase 6
scanner.py        Discoverer -> Scanner / VictimFinder   Phase 1-3
                  EvilTwin + main()                      Phase 4 + entry
defender.py       TwinDetector, Defender + main()        defence tool
```

Design follows SOLID:
- Composition over inheritance throughout
- Template Method (`Discoverer`, `ManagedService`) where two classes share lifecycle
- Constructor injection (`Scanner(registry=..., parser_cls=...)`) so swapping
  implementations doesn't require modifying classes

## Hardware

A single wireless adapter that supports both **monitor mode** + **packet
injection** AND **AP mode** (master). All three adapters listed in the
assignment work:

- EDUP AX3000 (EP-AX1672)
- Tenda N150
- VIA 9271

Check support before you start:

```bash
iw list | grep -A 8 "Supported interface modes"   # need "monitor" and "AP"
```

(If `iw` is missing, install `iw` — but the project itself only requires
the legacy `iwconfig`, which is on every wireless-tools install.)

## Install

Tested on DragonOS Focal and Ubuntu 24.04. Requires Python 3.9+.

```bash
sudo apt update
sudo apt install python3 python3-pip wireless-tools hostapd dnsmasq
pip3 install scapy
```

`hostapd` and `dnsmasq` will likely be flagged as masked services by
systemd — that's fine, we invoke them directly, not via systemctl.

## Run

### Attack tool

```bash
sudo python3 scanner.py                # interactive interface selection
sudo python3 scanner.py wlan1          # or pass the interface
```

Flow:
1. Adapter goes into monitor mode (NetworkManager is released)
2. **Phase 1+2:** 60-second beacon scan, pick a target
3. **Phase 3:** 30-second sniff on the target's channel, pick a victim
4. **Phase 5:** confirm to send a 5-second deauth burst (single-adapter mode)
5. **Phase 4:** confirm to launch the twin (hostapd + dnsmasq come up)
6. **Phase 6:** captive portal serves the credential form; submission is
   logged and appended to `captured_credentials.txt`
7. Adapter is restored to managed mode on exit (Ctrl-C is safe)

Logs to stdout AND `scanner.log` (fresh file each run).

### Defence tool

```bash
# Detection only — alerts on SSID/BSSID/security conflicts
sudo python3 defender.py

# Prevention mode — kick clients off any BSSID claiming MyHomeWiFi
# other than the trusted AA:BB:... BSSID
sudo python3 defender.py --protect MyHomeWiFi --legit-bssid AA:BB:CC:DD:EE:FF
```

Logs to stdout AND `defender.log`.

## Files written

| File | Written by | Contents |
|------|-----------|----------|
| `scanner.log` | `scanner.py` | full attack run log (debug+) |
| `defender.log` | `defender.py` | defence run log |
| `captured_credentials.txt` | `captive_portal.py` | TSV: timestamp, IP, SSID, user, pass |
| `/tmp/evil_twin_hostapd.conf` | `services.py` | generated hostapd config |
| `/tmp/evil_twin_dnsmasq.conf` | `services.py` | generated dnsmasq config |

## Known limitations

- **One adapter, sequential Phase 5/4:** with a single NIC we can't run the
  AP and inject deauths from monitor mode simultaneously. The deauth happens
  as a burst BEFORE the twin starts. With two adapters you'd run
  `Deauthenticator.start()` (continuous mode) in parallel — the code already
  supports it; only `main()` needs a small change to wire a second iface.
- **2.4 GHz only:** the channel hopper covers 1–13. Targets on 5 GHz won't
  be discovered. `ChannelHopper(interface, channels=[36, 40, ...])` would
  extend this — `hw_mode=g` in the hostapd config would also need to become
  `hw_mode=a`.
- **No HTTPS interception:** captive portal serves HTTP only. Modern OSes'
  captive-portal detectors hit HTTP probe URLs, so the prompt does appear;
  but a victim who insists on browsing an HTTPS site won't see the form
  unless they re-trigger the captive-portal flow.
- **No NAT/upstream:** the twin doesn't bridge to a real internet
  connection. Victims see "no internet" once connected, which is fine for
  credential capture but doesn't survive sustained observation.
- **No 802.11w/PMF support:** deauth attacks don't work against networks
  with Protected Management Frames enabled (WPA3 mandates it).

## Defence in detail

`TwinDetector` builds a profile per SSID and raises an alert when any of
these mismatch between observed BSSIDs sharing one SSID:

1. **Different BSSID** — common for mesh/band-steered networks but still
   worth logging.
2. **Security suite mismatch** — the strongest single signal. The classic
   evil twin is Open while the legitimate network is WPA2.
3. **Channel mismatch** — also unusual within a legitimate single-AP
   deployment.

Prevention sends a broadcast deauth with `addr2` spoofed as the rogue
BSSID. Because the spoofed source is the *twin*, the legitimate AP's
clients are never told to disconnect — only the people on the rogue AP
get evicted. This is the bonus criterion: a protective action that does
not affect the victim's connection to the real network.

## Defence answers from the assignment grading rubric

The grading rubric (Section 6.2) asks four things during the frontal
defence. Pointers to where each topic lives in the code:

- **Code comprehension** — every class has a docstring describing role
  and lifecycle; the WHY of any non-obvious decision (IE IDs, address
  semantics, why monitor-mode-before-AP, why Open twin) is inline.
- **Design decisions** — `Discoverer` (Template Method) eliminates
  duplication between Scanner and VictimFinder; `ManagedService` does the
  same for the two daemons. `EvilTwin` is a composition of independent
  services. Constructor injection in `Scanner` makes parser/registry
  swappable without modifying Scanner.
- **Technical protocol knowledge** — `BeaconParser._security` walks the
  IE chain (IDs 0/3/48/221, WPA OUI); `ClientFrameParser.extract_client`
  uses 802.11 address-role semantics for data frames; `Deauthenticator`
  forges management frames with deauth reason 7.
- **Code modification capability** — extending to 5 GHz only touches
  `ChannelHopper.channels` and `HostapdService._build_config.hw_mode`;
  adding WPA3 detection only touches `BeaconParser` (new IE ID 191/192).
  No other classes need to change — that's the OCP payoff.
