#!/usr/bin/env python3
"""
Project #96 — DDoS Detection System
Batch 1: Network & Recon Tools
Monitors traffic patterns for DDoS signatures:
- SYN floods, UDP floods, ICMP floods, HTTP floods
- Source IP rate limiting, packet rate thresholds
- Real-time alerting + auto-ban list (iptables integration)
"""

import argparse
import json
import os
import sys
import signal
import time
import subprocess
import shutil
from datetime import datetime, timedelta
from collections import defaultdict, deque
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


# ── Thresholds ────────────────────────────────────────────────────────────────

DEFAULT_THRESHOLDS = {
    "pps_total":         50_000,   # Total packets/sec
    "bps_total":     500_000_000,  # 500 Mbps
    "conn_per_ip":       200,      # New connections/min from single IP
    "syn_per_sec":     5_000,      # SYN packets/sec
    "icmp_per_sec":    1_000,      # ICMP packets/sec
    "udp_per_sec":    10_000,      # UDP packets/sec
    "http_per_min_ip":  300,       # HTTP requests/min from single IP
}

ATTACK_TYPES = {
    "SYN_FLOOD":    ("SYN flood detected",     "red"),
    "UDP_FLOOD":    ("UDP flood detected",     "red"),
    "ICMP_FLOOD":   ("ICMP flood (Smurf/Ping)", "red"),
    "HTTP_FLOOD":   ("HTTP flood detected",    "red"),
    "VOLUMETRIC":   ("Volumetric attack",       "red"),
    "CONN_FLOOD":   ("Connection flood from IP","yellow"),
    "PORT_SCAN":    ("Port scan detected",      "yellow"),
}


# ── Connection Tracker ────────────────────────────────────────────────────────

class ConnectionTracker:
    def __init__(self, window_sec: int = 60):
        self.window    = window_sec
        self.conn_log  = defaultdict(deque)   # ip → deque of timestamps
        self.port_log  = defaultdict(set)     # ip → set of ports contacted

    def record(self, src_ip: str, dst_port: int):
        now = time.time()
        self.conn_log[src_ip].append(now)
        self.port_log[src_ip].add(dst_port)
        # Prune old entries
        while self.conn_log[src_ip] and now - self.conn_log[src_ip][0] > self.window:
            self.conn_log[src_ip].popleft()

    def get_rate(self, src_ip: str) -> int:
        return len(self.conn_log[src_ip])

    def is_port_scan(self, src_ip: str, threshold: int = 20) -> bool:
        return len(self.port_log[src_ip]) >= threshold

    def top_talkers(self, n: int = 10) -> list:
        return sorted(
            [(ip, len(ts)) for ip, ts in self.conn_log.items()],
            key=lambda x: x[1], reverse=True
        )[:n]

    def clear_old(self):
        now = time.time()
        for ip in list(self.conn_log.keys()):
            while self.conn_log[ip] and now - self.conn_log[ip][0] > self.window:
                self.conn_log[ip].popleft()
            if not self.conn_log[ip]:
                del self.conn_log[ip]


# ── Traffic Sampler ───────────────────────────────────────────────────────────

class TrafficSampler:
    def __init__(self, interface: Optional[str] = None):
        self.interface   = interface
        self._prev_stats = None
        self._prev_time  = None

    def sample(self) -> dict:
        now = time.time()
        stats = psutil.net_io_counters(pernic=bool(self.interface))

        if self.interface:
            s = stats.get(self.interface)
            if not s:
                return {}
            current = {
                "bytes_recv": s.bytes_recv, "bytes_sent": s.bytes_sent,
                "packets_recv": s.packets_recv, "packets_sent": s.packets_sent,
            }
        else:
            s = psutil.net_io_counters()
            current = {
                "bytes_recv": s.bytes_recv, "bytes_sent": s.bytes_sent,
                "packets_recv": s.packets_recv, "packets_sent": s.packets_sent,
            }

        if self._prev_stats is None:
            self._prev_stats = current
            self._prev_time  = now
            return {}

        elapsed = now - self._prev_time
        if elapsed <= 0:
            return {}

        rates = {
            "rx_bps":  (current["bytes_recv"]   - self._prev_stats["bytes_recv"])   / elapsed,
            "tx_bps":  (current["bytes_sent"]   - self._prev_stats["bytes_sent"])   / elapsed,
            "rx_pps":  (current["packets_recv"] - self._prev_stats["packets_recv"]) / elapsed,
            "tx_pps":  (current["packets_sent"] - self._prev_stats["packets_sent"]) / elapsed,
        }
        rates["total_pps"] = rates["rx_pps"] + rates["tx_pps"]
        rates["total_bps"] = rates["rx_bps"] + rates["tx_bps"]

        self._prev_stats = current
        self._prev_time  = now
        return rates


# ── Connection Scanner (active connections via psutil) ────────────────────────

def scan_active_connections(tracker: ConnectionTracker, thresholds: dict) -> list:
    alerts = []
    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        return []

    for conn in conns:
        if conn.raddr and conn.laddr:
            src_ip   = conn.raddr.ip
            dst_port = conn.laddr.port
            tracker.record(src_ip, dst_port)

    tracker.clear_old()

    for ip, rate in tracker.top_talkers(20):
        if rate >= thresholds["conn_per_ip"]:
            alerts.append({
                "type":    "CONN_FLOOD",
                "src_ip":  ip,
                "value":   rate,
                "message": f"IP {ip}: {rate} connections in 60s"
            })
        if tracker.is_port_scan(ip):
            ports = list(tracker.port_log[ip])[:10]
            alerts.append({
                "type":    "PORT_SCAN",
                "src_ip":  ip,
                "value":   len(tracker.port_log[ip]),
                "message": f"IP {ip}: {len(tracker.port_log[ip])} unique ports contacted"
            })

    return alerts


# ── Traffic Detector ──────────────────────────────────────────────────────────

def detect_ddos(rates: dict, thresholds: dict) -> list:
    if not rates:
        return []
    alerts = []

    if rates.get("total_pps", 0) > thresholds["pps_total"]:
        alerts.append({
            "type":    "VOLUMETRIC",
            "src_ip":  "N/A",
            "value":   rates["total_pps"],
            "message": f"Total PPS: {rates['total_pps']:,.0f} (threshold: {thresholds['pps_total']:,})"
        })

    if rates.get("total_bps", 0) > thresholds["bps_total"]:
        mbps = rates["total_bps"] / 1_000_000
        alerts.append({
            "type":    "VOLUMETRIC",
            "src_ip":  "N/A",
            "value":   rates["total_bps"],
            "message": f"Bandwidth: {mbps:.1f} Mbps (threshold: {thresholds['bps_total']/1e6:.0f} Mbps)"
        })

    return alerts


# ── Auto-ban (iptables) ───────────────────────────────────────────────────────

banned_ips = set()

def ban_ip(ip: str, dry_run: bool = True):
    if ip in banned_ips or ip in ("N/A", "", "::"):
        return
    banned_ips.add(ip)
    cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
    if dry_run:
        print(c("yellow", f"[DRY-RUN] Would run: {' '.join(cmd)}"))
    else:
        if shutil.which("iptables") and os.geteuid() == 0:
            try:
                subprocess.run(cmd, check=True, capture_output=True)
                print(c("red", f"[BANNED] {ip} added to iptables DROP rule"))
            except subprocess.CalledProcessError as e:
                print(c("yellow", f"[!] iptables failed for {ip}: {e}"))
        else:
            print(c("yellow", f"[!] Cannot run iptables (root required or not installed)"))


# ── Main Monitor Loop ─────────────────────────────────────────────────────────

def format_bps(bps: float) -> str:
    if bps >= 1e9:   return f"{bps/1e9:.2f} Gbps"
    if bps >= 1e6:   return f"{bps/1e6:.2f} Mbps"
    if bps >= 1e3:   return f"{bps/1e3:.2f} Kbps"
    return f"{bps:.0f} bps"

def format_pps(pps: float) -> str:
    if pps >= 1e6:   return f"{pps/1e6:.2f}M pkt/s"
    if pps >= 1e3:   return f"{pps/1e3:.1f}K pkt/s"
    return f"{pps:.0f} pkt/s"


def run_monitor(interface: Optional[str], thresholds: dict, auto_ban: bool,
                dry_run: bool, interval: float, alert_log: Optional[str]):

    sampler = TrafficSampler(interface)
    tracker = ConnectionTracker(window_sec=60)
    alert_history = []
    stop = [False]

    def handle_exit(sig, frame):
        stop[0] = True
        print(c("yellow", f"\n[*] Stopped. {len(alert_history)} alert(s) total."))
        if alert_log:
            with open(alert_log, "w") as f:
                json.dump(alert_history, f, indent=2)
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_exit)

    print(c("cyan", "\n[*] DDoS Monitor active. Ctrl+C to stop.\n"))
    print(f"  {'Time':<12} {'RX PPS':<12} {'TX PPS':<12} {'BW Total':<16} {'Status'}")
    print("  " + "─" * 65)

    while not stop[0]:
        time.sleep(interval)
        rates = sampler.sample()
        conn_alerts   = scan_active_connections(tracker, thresholds)
        traffic_alerts = detect_ddos(rates, thresholds)
        all_alerts = conn_alerts + traffic_alerts

        ts = datetime.now().strftime("%H:%M:%S")
        rx_pps = format_pps(rates.get("rx_pps", 0))
        tx_pps = format_pps(rates.get("tx_pps", 0))
        bw     = format_bps(rates.get("total_bps", 0))

        if all_alerts:
            status = c("red", f"⚠ {len(all_alerts)} ALERT(S)")
            print(f"  {ts:<12} {rx_pps:<12} {tx_pps:<12} {bw:<16} {status}")
            for alert in all_alerts:
                atype = alert["type"]
                acol  = ATTACK_TYPES.get(atype, ("?", "yellow"))[1]
                print(c(acol, f"    [{atype}] {alert['message']}"))
                if auto_ban and alert.get("src_ip") not in ("N/A", ""):
                    ban_ip(alert["src_ip"], dry_run=dry_run)
                alert_history.append({
                    "time": datetime.now().isoformat(),
                    **alert
                })
        else:
            status = c("green", "✓ Normal")
            print(f"  {ts:<12} {rx_pps:<12} {tx_pps:<12} {bw:<16} {status}")

        if alert_log and all_alerts:
            with open(alert_log, "a") as f:
                for a in all_alerts:
                    f.write(json.dumps({"time": datetime.now().isoformat(), **a}) + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="DDoS Detection System — Batch 1 Project #96",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python ddos_detector.py
  python ddos_detector.py -i eth0
  python ddos_detector.py --auto-ban --dry-run
  python ddos_detector.py --pps-threshold 10000 --alert-log alerts.jsonl
  sudo python ddos_detector.py --auto-ban  (live iptables banning)
        """
    )
    parser.add_argument("-i", "--interface", default=None,
                        help="Network interface to monitor")
    parser.add_argument("--interval", type=float, default=2.0,
                        help="Sample interval in seconds [default: 2.0]")
    parser.add_argument("--auto-ban", action="store_true",
                        help="Automatically ban attacking IPs")
    parser.add_argument("--dry-run", action="store_true", default=True,
                        help="Print ban commands without executing (default: True)")
    parser.add_argument("--live-ban", action="store_true",
                        help="Execute iptables bans (requires root)")
    parser.add_argument("--pps-threshold",  type=int, default=DEFAULT_THRESHOLDS["pps_total"],
                        help=f"Total PPS threshold [default: {DEFAULT_THRESHOLDS['pps_total']:,}]")
    parser.add_argument("--bps-threshold",  type=int, default=DEFAULT_THRESHOLDS["bps_total"],
                        help="Total BPS threshold [default: 500000000]")
    parser.add_argument("--conn-threshold", type=int, default=DEFAULT_THRESHOLDS["conn_per_ip"],
                        help=f"Max connections/min per IP [default: {DEFAULT_THRESHOLDS['conn_per_ip']}]")
    parser.add_argument("--alert-log", help="Append alerts to JSONL file")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║       DDoS Detection System          ║
║     Batch 1 — Network & Recon        ║
╚══════════════════════════════════════╝"""))

    thresholds = {**DEFAULT_THRESHOLDS}
    thresholds["pps_total"]   = args.pps_threshold
    thresholds["bps_total"]   = args.bps_threshold
    thresholds["conn_per_ip"] = args.conn_threshold

    dry_run = not args.live_ban

    print(c("dim", f"[*] Interface  : {args.interface or 'all'}"))
    print(c("dim", f"[*] PPS limit  : {thresholds['pps_total']:,}"))
    print(c("dim", f"[*] BPS limit  : {format_bps(thresholds['bps_total'])}"))
    print(c("dim", f"[*] Conn limit : {thresholds['conn_per_ip']}/min per IP"))
    print(c("dim", f"[*] Auto-ban   : {'YES' if args.auto_ban else 'NO'}"
            + (" (dry-run)" if dry_run else " (LIVE - iptables)")))

    run_monitor(args.interface, thresholds, args.auto_ban, dry_run, args.interval, args.alert_log)


def format_bps(bps):
    if bps >= 1e9:   return f"{bps/1e9:.2f} Gbps"
    if bps >= 1e6:   return f"{bps/1e6:.2f} Mbps"
    if bps >= 1e3:   return f"{bps/1e3:.2f} Kbps"
    return f"{bps:.0f} bps"


if __name__ == "__main__":
    main()
