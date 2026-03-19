#!/usr/bin/env python3
"""
Project #42 — Network Baseline Monitor
Batch 1: Network & Recon Tools
Captures a traffic baseline, then continuously monitors for anomalies.
Uses psutil for cross-platform traffic stats.
"""

import argparse
import json
import os
import time
import signal
import sys
from collections import deque
from datetime import datetime
from typing import Optional

try:
    import psutil
except ImportError:
    print("[!] Install psutil: pip install psutil")
    sys.exit(1)

COLORS = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(color, text): return f"{COLORS.get(color,'')}{text}{COLORS['reset']}"

BASELINE_FILE = "network_baseline.json"
HISTORY_LEN   = 60  # samples to keep in rolling window


def get_net_stats(interface: Optional[str] = None) -> dict:
    stats = psutil.net_io_counters(pernic=bool(interface))
    if interface:
        iface = stats.get(interface)
        if not iface:
            available = list(stats.keys())
            print(c("red", f"[!] Interface '{interface}' not found. Available: {available}"))
            sys.exit(1)
        return {
            "bytes_sent":   iface.bytes_sent,
            "bytes_recv":   iface.bytes_recv,
            "packets_sent": iface.packets_sent,
            "packets_recv": iface.packets_recv,
            "errin":        iface.errin,
            "errout":       iface.errout,
            "dropin":       iface.dropin,
            "dropout":      iface.dropout,
        }
    else:
        s = psutil.net_io_counters()
        return {
            "bytes_sent":   s.bytes_sent,
            "bytes_recv":   s.bytes_recv,
            "packets_sent": s.packets_sent,
            "packets_recv": s.packets_recv,
            "errin":        s.errin,
            "errout":       s.errout,
            "dropin":       s.dropin,
            "dropout":      s.dropout,
        }


def format_bytes(n: float) -> str:
    for unit in ["B/s", "KB/s", "MB/s", "GB/s"]:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB/s"


def build_baseline(interface: Optional[str], duration: int, interval: float) -> dict:
    print(c("cyan", f"\n[*] Building baseline for {duration}s (interval={interval}s)..."))
    samples = []
    prev = get_net_stats(interface)
    time.sleep(interval)

    start = time.time()
    while time.time() - start < duration:
        curr = get_net_stats(interface)
        delta = {
            "rx_bps": (curr["bytes_recv"] - prev["bytes_recv"]) / interval,
            "tx_bps": (curr["bytes_sent"] - prev["bytes_sent"]) / interval,
            "rx_pps": (curr["packets_recv"] - prev["packets_recv"]) / interval,
            "tx_pps": (curr["packets_sent"] - prev["packets_sent"]) / interval,
            "errors": (curr["errin"] + curr["errout"] - prev["errin"] - prev["errout"]),
            "drops":  (curr["dropin"] + curr["dropout"] - prev["dropin"] - prev["dropout"]),
        }
        samples.append(delta)
        prev = curr
        elapsed = time.time() - start
        pct = int(elapsed / duration * 20)
        bar = "█" * pct + "░" * (20 - pct)
        print(f"\r  [{bar}] {elapsed:.0f}/{duration}s  "
              f"RX:{format_bytes(delta['rx_bps'])}  TX:{format_bytes(delta['tx_bps'])}", end="")
        time.sleep(interval)

    print()
    if not samples:
        print(c("red", "[!] No samples collected."))
        sys.exit(1)

    baseline = {}
    for key in ["rx_bps", "tx_bps", "rx_pps", "tx_pps"]:
        vals = [s[key] for s in samples]
        avg = sum(vals) / len(vals)
        variance = sum((v - avg) ** 2 for v in vals) / len(vals)
        std = variance ** 0.5
        baseline[key] = {"avg": avg, "std": std, "max": max(vals), "min": min(vals)}

    baseline["_meta"] = {
        "created":   datetime.now().isoformat(),
        "interface": interface or "all",
        "samples":   len(samples),
        "duration":  duration,
    }

    print(c("green", f"\n[+] Baseline built from {len(samples)} samples"))
    print(f"    RX avg: {format_bytes(baseline['rx_bps']['avg'])}")
    print(f"    TX avg: {format_bytes(baseline['tx_bps']['avg'])}")
    return baseline


def check_anomaly(current: dict, baseline: dict, sensitivity: float) -> list[str]:
    alerts = []
    for key in ["rx_bps", "tx_bps", "rx_pps", "tx_pps"]:
        b = baseline.get(key, {})
        val = current.get(key, 0)
        avg = b.get("avg", 0)
        std = b.get("std", 1)
        threshold = avg + sensitivity * max(std, avg * 0.2)
        if val > threshold and val > 1000:
            label = key.replace("_", " ").upper()
            alerts.append(f"{label} spike: {format_bytes(val)} (baseline avg: {format_bytes(avg)})")
    return alerts


def monitor(interface: Optional[str], baseline: dict, interval: float,
            sensitivity: float, alert_log: Optional[str]):
    print(c("cyan", "\n[*] Monitoring started. Press Ctrl+C to stop.\n"))
    print(f"  {'Timestamp':<22} {'RX':>12} {'TX':>12} {'Status'}")
    print("─" * 70)

    prev = get_net_stats(interface)
    history = deque(maxlen=HISTORY_LEN)
    alert_count = 0

    def handle_exit(sig, frame):
        print(c("yellow", f"\n\n[!] Monitor stopped. {alert_count} alert(s) triggered."))
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_exit)

    while True:
        time.sleep(interval)
        curr = get_net_stats(interface)
        delta = {
            "rx_bps": (curr["bytes_recv"] - prev["bytes_recv"]) / interval,
            "tx_bps": (curr["bytes_sent"] - prev["bytes_sent"]) / interval,
            "rx_pps": (curr["packets_recv"] - prev["packets_recv"]) / interval,
            "tx_pps": (curr["packets_sent"] - prev["packets_sent"]) / interval,
        }
        prev = curr
        history.append(delta)

        alerts = check_anomaly(delta, baseline, sensitivity)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if alerts:
            alert_count += 1
            status = c("red", "⚠ ANOMALY")
            print(f"  {ts:<22} {format_bytes(delta['rx_bps']):>12} {format_bytes(delta['tx_bps']):>12} {status}")
            for a in alerts:
                print(c("red", f"    ↳ {a}"))
            if alert_log:
                entry = {"timestamp": ts, "delta": delta, "alerts": alerts}
                with open(alert_log, "a") as f:
                    f.write(json.dumps(entry) + "\n")
        else:
            status = c("green", "✓ Normal")
            print(f"  {ts:<22} {format_bytes(delta['rx_bps']):>12} {format_bytes(delta['tx_bps']):>12} {status}")


def list_interfaces():
    stats = psutil.net_io_counters(pernic=True)
    print(c("cyan", "\n[*] Available network interfaces:"))
    for name, s in stats.items():
        print(f"  {c('bold', name):<20}  RX: {s.bytes_recv:>12,} bytes   TX: {s.bytes_sent:>12,} bytes")


def main():
    parser = argparse.ArgumentParser(
        description="Network Baseline Monitor — Batch 1 Project #42",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python network_baseline.py --build
  python network_baseline.py --monitor
  python network_baseline.py --build --duration 120 -i eth0
  python network_baseline.py --monitor --sensitivity 3.0 --alert-log alerts.jsonl
  python network_baseline.py --list
        """
    )
    parser.add_argument("-i", "--interface", default=None,
                        help="Network interface to monitor (default: all combined)")
    parser.add_argument("--build", action="store_true",
                        help="Build a new baseline")
    parser.add_argument("--monitor", action="store_true",
                        help="Start monitoring against baseline")
    parser.add_argument("--duration", type=int, default=60,
                        help="Baseline capture duration in seconds [default: 60]")
    parser.add_argument("--interval", type=float, default=1.0,
                        help="Sample interval in seconds [default: 1.0]")
    parser.add_argument("--sensitivity", type=float, default=2.0,
                        help="Alert sensitivity (std deviations from mean) [default: 2.0]")
    parser.add_argument("--baseline-file", default=BASELINE_FILE,
                        help=f"Baseline JSON file [default: {BASELINE_FILE}]")
    parser.add_argument("--alert-log", default=None,
                        help="Append alerts to JSONL file")
    parser.add_argument("--list", action="store_true",
                        help="List available network interfaces")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║     Network Baseline Monitor         ║
║     Batch 1 — Network & Recon        ║
╚══════════════════════════════════════╝"""))

    if args.list:
        list_interfaces()
        return

    if not args.build and not args.monitor:
        parser.print_help()
        return

    if args.build:
        baseline = build_baseline(args.interface, args.duration, args.interval)
        with open(args.baseline_file, "w") as f:
            json.dump(baseline, f, indent=2)
        print(c("green", f"\n[+] Baseline saved to {args.baseline_file}"))

    if args.monitor:
        if not os.path.exists(args.baseline_file):
            print(c("red", f"[!] Baseline file not found: {args.baseline_file}"))
            print(c("yellow", "[*] Run with --build first to create a baseline."))
            sys.exit(1)
        with open(args.baseline_file) as f:
            baseline = json.load(f)
        meta = baseline.get("_meta", {})
        print(c("dim", f"[*] Loaded baseline: {meta.get('created','?')} ({meta.get('samples','?')} samples)"))
        monitor(args.interface, baseline, args.interval, args.sensitivity, args.alert_log)


if __name__ == "__main__":
    main()
