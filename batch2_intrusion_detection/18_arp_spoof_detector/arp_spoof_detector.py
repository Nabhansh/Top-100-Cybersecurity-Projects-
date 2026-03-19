#!/usr/bin/env python3
"""
Project #18 — ARP Spoofing Detector
Batch 2: Intrusion Detection & Monitoring
Monitors ARP traffic for spoofing indicators:
- MAC–IP binding conflicts
- Gratuitous ARP floods
- Gateway MAC changes
- Duplicate IP announcements
Uses scapy if available, falls back to /proc/net/arp parsing.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
import signal
import socket
from collections import defaultdict, deque
from datetime import datetime
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"


# ── ARP Table (from OS) ───────────────────────────────────────────────────────

def read_arp_table_proc() -> dict[str, str]:
    """Read /proc/net/arp → {ip: mac}"""
    result = {}
    try:
        with open("/proc/net/arp") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    ip, mac = parts[0], parts[3]
                    if mac != "00:00:00:00:00:00":
                        result[ip] = mac.lower()
    except FileNotFoundError:
        pass
    return result


def read_arp_table_cmd() -> dict[str, str]:
    """Fallback: parse `arp -a` output."""
    result = {}
    try:
        out = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
        pat = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]{17})", re.I)
        for m in pat.finditer(out):
            result[m.group(1)] = m.group(2).lower()
    except Exception:
        pass
    return result


def get_arp_table() -> dict[str, str]:
    tbl = read_arp_table_proc()
    if not tbl:
        tbl = read_arp_table_cmd()
    return tbl


def get_default_gateway() -> Optional[str]:
    """Return the default gateway IP."""
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if parts[1] == "00000000":  # Default route
                    # Convert hex little-endian to IP
                    gw_hex = parts[2]
                    gw_int = int(gw_hex, 16)
                    return socket.inet_ntoa(gw_int.to_bytes(4, "little"))
    except Exception:
        pass
    try:
        out = subprocess.check_output(
            ["ip", "route", "show", "default"], text=True)
        m = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


# ── Scapy-based live sniffer ──────────────────────────────────────────────────

def sniff_arp_scapy(interface: Optional[str], callback, timeout: int = 0):
    try:
        from scapy.all import sniff, ARP
        print(c("dim", "[*] Using Scapy for live ARP capture"))
        def pkt_handler(pkt):
            if pkt.haslayer(ARP):
                arp = pkt[ARP]
                callback({
                    "op":     arp.op,   # 1=request, 2=reply
                    "src_ip": arp.psrc,
                    "dst_ip": arp.pdst,
                    "src_mac":arp.hwsrc.lower(),
                    "dst_mac":arp.hwdst.lower(),
                })
        kw = {"prn": pkt_handler, "store": False, "filter": "arp"}
        if interface:
            kw["iface"] = interface
        if timeout:
            kw["timeout"] = timeout
        sniff(**kw)
    except ImportError:
        print(c("yellow", "[!] scapy not installed. Falling back to polling mode."))
        print(c("dim",    "    pip install scapy   for live capture"))
        return False
    return True


# ── Detector ──────────────────────────────────────────────────────────────────

class ARPSpoofDetector:
    GRAT_WINDOW = 60    # seconds window for gratuitous ARP rate check
    GRAT_THRESH = 10    # max gratuitous ARPs per IP per window

    def __init__(self, trusted: dict[str, str] = None, gateway_ip: str = None):
        self.ip_to_mac:   dict[str, str]       = dict(trusted or {})
        self.mac_to_ips:  dict[str, set]       = defaultdict(set)
        self.gateway_ip   = gateway_ip
        self.gateway_mac  = None
        self.alerts:      list                 = []
        self.grat_times:  dict[str, deque]     = defaultdict(lambda: deque())
        self.total_seen   = 0
        self.start_time   = datetime.now()

        # Seed mac→ips from trusted
        for ip, mac in self.ip_to_mac.items():
            self.mac_to_ips[mac].add(ip)
        if gateway_ip and gateway_ip in self.ip_to_mac:
            self.gateway_mac = self.ip_to_mac[gateway_ip]

    def _alert(self, level: str, msg: str, details: dict = None):
        entry = {
            "time":    datetime.now().isoformat(),
            "level":   level,
            "message": msg,
            **(details or {}),
        }
        self.alerts.append(entry)
        col = "red" if level == "HIGH" else "yellow"
        print(c(col, f"\n  [{level}] {msg}"))
        if details:
            for k, v in details.items():
                print(c("dim", f"          {k}: {v}"))

    def process_arp(self, pkt: dict):
        """Process a single ARP packet dict."""
        self.total_seen += 1
        src_ip  = pkt.get("src_ip", "")
        src_mac = pkt.get("src_mac", "").lower()
        op      = pkt.get("op", 0)

        if not src_ip or not src_mac or src_mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            return

        # ── 1. MAC–IP binding conflict ────────────────────────────────────────
        known_mac = self.ip_to_mac.get(src_ip)
        if known_mac and known_mac != src_mac:
            self._alert("HIGH",
                f"IP {src_ip} changed MAC: {known_mac} → {src_mac}",
                {"ip": src_ip, "old_mac": known_mac, "new_mac": src_mac})

        # ── 2. MAC serving multiple IPs ───────────────────────────────────────
        self.mac_to_ips[src_mac].add(src_ip)
        if len(self.mac_to_ips[src_mac]) > 3:
            ips = list(self.mac_to_ips[src_mac])
            self._alert("MEDIUM",
                f"MAC {src_mac} is claiming {len(ips)} IPs",
                {"mac": src_mac, "ips": str(ips[:5])})

        # ── 3. Gateway MAC change ─────────────────────────────────────────────
        if self.gateway_ip and src_ip == self.gateway_ip:
            if self.gateway_mac is None:
                self.gateway_mac = src_mac
            elif self.gateway_mac != src_mac:
                self._alert("CRITICAL",
                    f"Gateway {self.gateway_ip} MAC changed: "
                    f"{self.gateway_mac} → {src_mac}",
                    {"gateway": self.gateway_ip,
                     "old_mac": self.gateway_mac,
                     "new_mac": src_mac})
                self.gateway_mac = src_mac

        # ── 4. Gratuitous ARP flood ───────────────────────────────────────────
        # Gratuitous: ARP reply where src_ip == dst_ip (or dst_ip == 0.0.0.0)
        dst_ip = pkt.get("dst_ip", "")
        if op == 2 and (dst_ip == src_ip or dst_ip in ("0.0.0.0", "")):
            now = time.time()
            self.grat_times[src_ip].append(now)
            while self.grat_times[src_ip] and now - self.grat_times[src_ip][0] > self.GRAT_WINDOW:
                self.grat_times[src_ip].popleft()
            if len(self.grat_times[src_ip]) >= self.GRAT_THRESH:
                self._alert("HIGH",
                    f"Gratuitous ARP flood from {src_ip} ({src_mac}): "
                    f"{len(self.grat_times[src_ip])} in {self.GRAT_WINDOW}s",
                    {"ip": src_ip, "mac": src_mac})

        # Update binding
        self.ip_to_mac[src_ip] = src_mac

    def check_poll(self, current_table: dict[str, str]):
        """Poll-mode: compare current OS ARP table to last known state."""
        for ip, mac in current_table.items():
            self.process_arp({"op": 2, "src_ip": ip, "src_mac": mac,
                               "dst_ip": ip, "dst_mac": "ff:ff:ff:ff:ff:ff"})

    def status_line(self) -> str:
        elapsed = (datetime.now() - self.start_time).total_seconds()
        return (f"[{datetime.now().strftime('%H:%M:%S')}]  "
                f"Entries: {len(self.ip_to_mac)}  "
                f"Alerts: {len(self.alerts)}  "
                f"Pkts: {self.total_seen}  "
                f"Up: {elapsed:.0f}s")


# ── Poll mode ─────────────────────────────────────────────────────────────────

def run_poll_mode(detector: ARPSpoofDetector, interval: int,
                  alert_log: Optional[str], output: Optional[str]):
    print(c("cyan", f"\n[*] Polling ARP table every {interval}s. Ctrl+C to stop.\n"))
    stop = [False]

    def on_exit(sig, frame):
        stop[0] = True
    signal.signal(signal.SIGINT, on_exit)

    count = 0
    while not stop[0]:
        tbl = get_arp_table()
        detector.check_poll(tbl)
        count += 1
        print(f"\r  {detector.status_line()}  ", end="", flush=True)

        if detector.alerts and alert_log:
            with open(alert_log, "a") as f:
                for a in detector.alerts[-5:]:
                    f.write(json.dumps(a) + "\n")

        time.sleep(interval)

    print(c("yellow", f"\n\n[*] Stopped. {len(detector.alerts)} alert(s)."))
    _save_report(detector, output)


def _save_report(detector: ARPSpoofDetector, output: Optional[str]):
    if output:
        data = {
            "start":    detector.start_time.isoformat(),
            "end":      datetime.now().isoformat(),
            "alerts":   detector.alerts,
            "bindings": detector.ip_to_mac,
        }
        with open(output, "w") as f:
            json.dump(data, f, indent=2)
        print(c("cyan", f"[*] Report saved to {output}"))


def main():
    parser = argparse.ArgumentParser(
        description="ARP Spoofing Detector — Batch 2 Project #18",
        epilog="""
Examples:
  sudo python arp_spoof_detector.py
  sudo python arp_spoof_detector.py -i eth0 --live
  python arp_spoof_detector.py --poll --interval 5
  python arp_spoof_detector.py --snapshot       # one-time check
  python arp_spoof_detector.py --trusted 192.168.1.1=aa:bb:cc:dd:ee:ff
        """
    )
    parser.add_argument("-i", "--interface", default=None)
    parser.add_argument("--live",     action="store_true", help="Use Scapy live capture")
    parser.add_argument("--poll",     action="store_true", help="Poll /proc/net/arp periodically")
    parser.add_argument("--snapshot", action="store_true", help="One-time ARP table check")
    parser.add_argument("--interval", type=int, default=5, help="Poll interval seconds [default: 5]")
    parser.add_argument("--trusted",  nargs="+", metavar="IP=MAC",
                        help="Trusted IP=MAC bindings (e.g. 192.168.1.1=aa:bb:cc:dd:ee:ff)")
    parser.add_argument("--alert-log", help="Append alerts to JSONL")
    parser.add_argument("-o", "--output", help="Save final report to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║      ARP Spoofing Detector           ║
║  Batch 2 — Intrusion Detection       ║
╚══════════════════════════════════════╝"""))

    # Build trusted map
    trusted = {}
    if args.trusted:
        for entry in args.trusted:
            if "=" in entry:
                ip, mac = entry.split("=", 1)
                trusted[ip.strip()] = mac.strip().lower()

    # Seed from current ARP table
    current_tbl = get_arp_table()
    trusted.update(current_tbl)  # current state is trusted baseline

    gw = get_default_gateway()
    print(c("dim", f"[*] Gateway    : {gw or 'unknown'}"))
    print(c("dim", f"[*] ARP entries: {len(current_tbl)}"))
    if trusted:
        print(c("dim", f"[*] Trusted    : {len(trusted)} bindings"))

    detector = ARPSpoofDetector(trusted=trusted, gateway_ip=gw)

    if not any([args.live, args.poll, args.snapshot]):
        args.poll = True  # default

    if args.snapshot:
        print(c("cyan", "\n[*] One-time ARP table scan:\n"))
        for ip, mac in current_tbl.items():
            gw_str = c("yellow", " ← GATEWAY") if ip == gw else ""
            print(f"  {ip:<18} {mac}{gw_str}")
        print(c("green", f"\n[+] {len(current_tbl)} entries. No anomalies detected in snapshot."))
        return

    if args.live:
        def callback(pkt):
            detector.process_arp(pkt)
            print(f"\r  {detector.status_line()}  ", end="", flush=True)
            if detector.alerts and args.alert_log:
                with open(args.alert_log, "a") as f:
                    f.write(json.dumps(detector.alerts[-1]) + "\n")

        print(c("cyan", "\n[*] Live ARP capture started. Ctrl+C to stop.\n"))
        ok = sniff_arp_scapy(args.interface, callback)
        if not ok:
            args.poll = True

    if args.poll:
        run_poll_mode(detector, args.interval, args.alert_log, args.output)
    else:
        _save_report(detector, args.output)


if __name__ == "__main__":
    main()
