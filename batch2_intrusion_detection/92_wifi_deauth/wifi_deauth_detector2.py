#!/usr/bin/env python3
"""
Project #92 — Wi-Fi Deauthentication Detector
Batch 2: Intrusion Detection & Monitoring
Lightweight standalone detector: monitors system logs and wireless
event interfaces for deauth events. Complements #30 with OS-level
integration (journalctl, wpa_supplicant logs, NetworkManager).
"""

import argparse
import re
import os
import subprocess
import json
import sys
import time
import signal
from collections import defaultdict, deque
from datetime import datetime
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

# Patterns to detect in system logs
DEAUTH_PATTERNS = [
    (re.compile(r"deauthenticated.*reason[=:]?\s*(\d+)", re.I),      "Deauthenticated by AP"),
    (re.compile(r"disassociated.*from.*([0-9a-f:]{17})", re.I),       "Disassociation frame"),
    (re.compile(r"wlan.*disconnect.*reason[=:]?\s*(\d+)", re.I),      "WLAN disconnect"),
    (re.compile(r"CTRL-EVENT-DEAUTH.*bssid=([0-9a-f:]+)", re.I),      "wpa_supplicant DEAUTH"),
    (re.compile(r"CTRL-EVENT-DISCONNECTED.*reason=(\d+)", re.I),      "wpa_supplicant DISCONNECT"),
    (re.compile(r"ieee80211.*sta.*deauth.*reason[=:]?\s*(\d+)", re.I),"IEEE802.11 Deauth"),
    (re.compile(r"hostapd.*STA.*deauth.*reason=(\d+)", re.I),        "hostapd deauth"),
]

REASON_CODES = {
    "1": "Unspecified reason",
    "2": "Previous authentication no longer valid",
    "3": "STA leaving BSS",
    "4": "Inactivity",
    "5": "AP overloaded",
    "6": "Class 2 frame from nonauthenticated STA",
    "7": "Class 3 frame from nonassociated STA",
    "15": "4-Way Handshake timeout",
    "16": "Group Key Handshake timeout",
}

SUSPICIOUS_REASONS = {"6","7","15","16"}


class WiFiDeauthMonitor:
    def __init__(self, interface: Optional[str], threshold: int = 5, window: int = 30):
        self.interface  = interface
        self.threshold  = threshold
        self.window     = window
        self.events:    list = []
        self.timestamps: deque = deque()
        self.reason_counts = defaultdict(int)
        self.start      = datetime.now()

    def record(self, reason: str, source: str, extra: str = ""):
        now   = time.time()
        entry = {
            "time":   datetime.now().isoformat(),
            "reason": reason,
            "reason_text": REASON_CODES.get(reason, f"Code {reason}"),
            "source": source,
            "extra":  extra,
        }
        self.events.append(entry)
        self.timestamps.append(now)
        self.reason_counts[reason] += 1

        # Prune window
        while self.timestamps and now - self.timestamps[0] > self.window:
            self.timestamps.popleft()

        suspicious = reason in SUSPICIOUS_REASONS
        burst      = len(self.timestamps) >= self.threshold
        col        = "red" if (suspicious or burst) else "yellow"

        ts  = entry["time"][11:19]
        print(c(col, f"  [{ts}] {source:<28} Reason {reason}: {entry['reason_text']}"))
        if extra:
            print(c("dim", f"           {extra}"))
        if burst:
            print(c("red", f"  ⚠ BURST: {len(self.timestamps)} deauths in {self.window}s!"))
        if suspicious:
            print(c("red", f"  ⚠ SUSPICIOUS reason code {reason} — possible deauth attack"))
        return entry

    def status(self) -> str:
        elapsed = (datetime.now() - self.start).total_seconds()
        return (f"  [{datetime.now().strftime('%H:%M:%S')}]  "
                f"Events: {len(self.events)}  "
                f"Last {self.window}s: {len(self.timestamps)}  "
                f"Up: {elapsed:.0f}s")


def get_wpa_supplicant_log() -> Optional[str]:
    paths = ["/tmp/wpa_supplicant.log", "/var/log/wpa_supplicant.log",
             "/run/wpa_supplicant/wlan0.log"]
    for p in paths:
        if os.path.exists(p):
            return p
    return None


def parse_iwconfig(interface: str) -> dict:
    try:
        out = subprocess.check_output(["iwconfig", interface],
                                      text=True, stderr=subprocess.DEVNULL)
        info = {}
        m = re.search(r'ESSID:"([^"]*)"', out)
        if m: info["ssid"] = m.group(1)
        m = re.search(r"Access Point: ([0-9A-Fa-f:]+)", out)
        if m: info["bssid"] = m.group(1)
        m = re.search(r"Signal level=(-?\d+)", out)
        if m: info["signal"] = int(m.group(1))
        m = re.search(r"Link Quality=(\d+/\d+)", out)
        if m: info["quality"] = m.group(1)
        return info
    except Exception:
        return {}


def tail_syslog(monitor: WiFiDeauthMonitor, log_path: str):
    print(c("dim", f"[*] Tailing {log_path}"))
    try:
        with open(log_path) as f:
            f.seek(0, 2)
            stop = [False]
            def on_exit(sig, frame): stop[0] = True
            signal.signal(signal.SIGINT, on_exit)

            while not stop[0]:
                line = f.readline()
                if not line:
                    time.sleep(0.2)
                    print(f"\r{monitor.status()}", end="", flush=True)
                    continue
                for pat, label in DEAUTH_PATTERNS:
                    m = pat.search(line)
                    if m:
                        reason = m.group(1) if m.groups() else "?"
                        monitor.record(reason, label, line.strip()[:100])
                        break
    except PermissionError:
        print(c("yellow", f"[!] Cannot read {log_path}. Try sudo."))


def tail_journalctl(monitor: WiFiDeauthMonitor, unit: str = None):
    cmd = ["journalctl", "-f", "--no-pager", "-o", "short"]
    if unit:
        cmd += ["-u", unit]
    print(c("dim", f"[*] Tailing journalctl{f' unit={unit}' if unit else ''}"))

    stop = [False]
    def on_exit(sig, frame): stop[0] = True
    signal.signal(signal.SIGINT, on_exit)

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        for line in proc.stdout:
            if stop[0]: break
            for pat, label in DEAUTH_PATTERNS:
                m = pat.search(line)
                if m:
                    reason = m.group(1) if m.groups() else "?"
                    monitor.record(reason, label, line.strip()[:100])
                    break
            print(f"\r{monitor.status()}", end="", flush=True)
        proc.terminate()
    except Exception as e:
        print(c("red", f"[!] journalctl error: {e}"))


def poll_wireless_events(monitor: WiFiDeauthMonitor, interface: str, interval: float = 2.0):
    """Poll iwconfig/iw for connection changes as a fallback detector."""
    print(c("dim", f"[*] Polling {interface} every {interval}s"))
    prev_bssid = None

    stop = [False]
    def on_exit(sig, frame): stop[0] = True
    signal.signal(signal.SIGINT, on_exit)

    while not stop[0]:
        info = parse_iwconfig(interface)
        curr_bssid = info.get("bssid", "")

        if prev_bssid and curr_bssid != prev_bssid:
            if not curr_bssid or curr_bssid == "Not-Associated":
                monitor.record("?", "poll/iwconfig",
                               f"Lost connection to {prev_bssid}")
            else:
                monitor.record("3", "poll/iwconfig",
                               f"AP changed: {prev_bssid} → {curr_bssid}")

        prev_bssid = curr_bssid
        print(f"\r{monitor.status()}  BSSID:{curr_bssid or 'none':<20}", end="", flush=True)
        time.sleep(interval)


def print_summary(monitor: WiFiDeauthMonitor, output: Optional[str]):
    print(c("bold", "\n\n══ Summary ═══════════════════════════════════════"))
    print(f"  Total events  : {len(monitor.events)}")
    if monitor.events:
        print(c("bold", "\n  Reason Code Distribution:"))
        for reason, cnt in sorted(monitor.reason_counts.items(), key=lambda x: -x[1]):
            text = REASON_CODES.get(reason, "Unknown")
            col  = "red" if reason in SUSPICIOUS_REASONS else "dim"
            print(f"    Reason {reason:<4}: {cnt:>4}  {c(col, text)}")

        print(c("bold", "\n  Recent Events:"))
        for ev in monitor.events[-10:]:
            ts  = ev["time"][11:19]
            print(c("dim", f"    [{ts}] {ev['source']:<25} {ev['reason_text']}"))

    if output:
        data = {
            "start":  monitor.start.isoformat(),
            "end":    datetime.now().isoformat(),
            "events": monitor.events,
        }
        with open(output, "w") as f:
            json.dump(data, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {output}"))


def main():
    parser = argparse.ArgumentParser(
        description="Wi-Fi Deauth Detector — Batch 2 Project #92",
        epilog="""
Examples:
  python wifi_deauth_detector2.py
  python wifi_deauth_detector2.py -i wlan0 --poll
  python wifi_deauth_detector2.py --journal --unit wpa_supplicant
  python wifi_deauth_detector2.py --log /var/log/syslog -o report.json
        """
    )
    parser.add_argument("-i","--interface", default="wlan0")
    parser.add_argument("--log",     metavar="FILE", help="Tail a specific syslog file")
    parser.add_argument("--journal", action="store_true", help="Use journalctl")
    parser.add_argument("--unit",    default=None, help="journalctl unit filter")
    parser.add_argument("--poll",    action="store_true", help="Poll iwconfig periodically")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window",    type=int, default=30)
    parser.add_argument("-o","--output", help="Save report to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║    Wi-Fi Deauthentication Detector   ║
║  Batch 2 — Intrusion Detection       ║
╚══════════════════════════════════════╝"""))

    monitor = WiFiDeauthMonitor(args.interface, args.threshold, args.window)

    # Show current WiFi status
    if args.interface:
        info = parse_iwconfig(args.interface)
        if info:
            print(c("dim", f"[*] Interface : {args.interface}"))
            print(c("dim", f"[*] SSID      : {info.get('ssid','?')}"))
            print(c("dim", f"[*] BSSID     : {info.get('bssid','?')}"))
            print(c("dim", f"[*] Signal    : {info.get('signal','?')} dBm"))

    print(c("dim", f"[*] Threshold : {args.threshold} events/{args.window}s"))
    print(c("cyan", "\n[*] Watching for deauth events. Ctrl+C to stop.\n"))
    print(f"  {'Time':<10} {'Source':<30} {'Details'}")
    print("  " + "─" * 65)

    if args.poll:
        poll_wireless_events(monitor, args.interface)
    elif args.journal:
        tail_journalctl(monitor, args.unit)
    elif args.log:
        tail_syslog(monitor, args.log)
    else:
        # Auto-detect best source
        log_paths = ["/var/log/syslog", "/var/log/messages",
                     "/var/log/kern.log", get_wpa_supplicant_log()]
        log_found = next((p for p in log_paths if p and os.path.exists(p)), None)

        if log_found:
            tail_syslog(monitor, log_found)
        elif os.path.exists("/run/systemd"):
            tail_journalctl(monitor)
        else:
            print(c("yellow", "[!] No log source found. Falling back to poll mode."))
            poll_wireless_events(monitor, args.interface)

    print_summary(monitor, args.output)


if __name__ == "__main__":
    main()
