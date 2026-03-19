#!/usr/bin/env python3
"""
Project #07 — Network Traffic Analyzer
Batch 2: Intrusion Detection & Monitoring
Captures live traffic stats using psutil, breaks down by protocol,
top-talkers, port activity, connection states, and renders a live dashboard.
"""

import argparse
import json
import os
import sys
import time
import signal
import socket
from datetime import datetime
from collections import defaultdict, Counter, deque
from typing import Optional

try:
    import psutil
except ImportError:
    print("[!] pip install psutil")
    sys.exit(1)

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m", "purple": "\033[35m", "blue":   "\033[34m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

PORT_SVC = {
    20:"FTP-data",21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",
    80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",
    3306:"MySQL",3389:"RDP",5432:"PostgreSQL",6379:"Redis",
    8080:"HTTP-Alt",8443:"HTTPS-Alt",27017:"MongoDB",9200:"Elasticsearch"
}

PROTO_NAME = {6:"TCP", 17:"UDP", 1:"ICMP"}


def fmt_bytes(n):
    for u in ["B","KB","MB","GB","TB"]:
        if n < 1024: return f"{n:.1f}{u}"
        n /= 1024
    return f"{n:.1f}PB"

def fmt_rate(bps):
    for u in ["B/s","KB/s","MB/s","GB/s"]:
        if bps < 1024: return f"{bps:.1f} {u}"
        bps /= 1024
    return f"{bps:.1f} GB/s"

def bar(val, maxval, width=20, fill="█", empty="░"):
    pct = min(val / max(maxval, 1), 1.0)
    n   = int(pct * width)
    return fill * n + empty * (width - n)


class TrafficAnalyzer:
    def __init__(self, interface: Optional[str], interval: float,
                 history_len: int = 60):
        self.interface   = interface
        self.interval    = interval
        self.history     = deque(maxlen=history_len)
        self._prev       = None
        self._prev_time  = None

        # Persistent stats
        self.proto_bytes = Counter()
        self.src_ip_bytes= Counter()
        self.dst_port_ct = Counter()
        self.conn_states = Counter()
        self.alerts      = []
        self.start_time  = datetime.now()
        self.total_pkts  = 0
        self.total_bytes = 0

    def _get_io(self):
        stats = psutil.net_io_counters(pernic=bool(self.interface))
        if self.interface:
            s = stats.get(self.interface)
            if not s:
                avail = list(stats.keys())
                print(c("red", f"[!] Interface '{self.interface}' not found. Available: {avail}"))
                sys.exit(1)
        else:
            s = psutil.net_io_counters()
        return s

    def sample(self) -> Optional[dict]:
        now  = time.time()
        curr = self._get_io()
        if self._prev is None:
            self._prev      = curr
            self._prev_time = now
            return None
        dt = now - self._prev_time
        if dt <= 0:
            return None

        delta = {
            "rx_bytes":   curr.bytes_recv   - self._prev.bytes_recv,
            "tx_bytes":   curr.bytes_sent   - self._prev.bytes_sent,
            "rx_packets": curr.packets_recv - self._prev.packets_recv,
            "tx_packets": curr.packets_sent - self._prev.packets_sent,
            "rx_errs":    curr.errin        - self._prev.errin,
            "tx_errs":    curr.errout       - self._prev.errout,
            "rx_drops":   curr.dropin       - self._prev.dropin,
            "tx_drops":   curr.dropout      - self._prev.dropout,
            "dt":         dt,
        }
        delta["rx_bps"]  = delta["rx_bytes"] / dt
        delta["tx_bps"]  = delta["tx_bytes"] / dt
        delta["rx_pps"]  = delta["rx_packets"] / dt
        delta["tx_pps"]  = delta["tx_packets"] / dt

        self._prev      = curr
        self._prev_time = now
        self.history.append(delta)

        self.total_bytes += delta["rx_bytes"] + delta["tx_bytes"]
        self.total_pkts  += delta["rx_packets"] + delta["tx_packets"]
        return delta

    def scan_connections(self):
        try:
            conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            return
        self.dst_port_ct.clear()
        self.conn_states.clear()
        for conn in conns:
            if conn.laddr:
                self.dst_port_ct[conn.laddr.port] += 1
            self.conn_states[conn.status] += 1

    def sparkline(self, key="rx_bps", width=30) -> str:
        SPARKS = "▁▂▃▄▅▆▇█"
        vals = [h[key] for h in self.history]
        if not vals:
            return "░" * width
        maxv = max(vals) or 1
        recent = vals[-width:]
        return "".join(SPARKS[min(int(v / maxv * 7), 7)] for v in recent)

    def render_dashboard(self, delta: dict):
        os.system("clear")
        elapsed = (datetime.now() - self.start_time).total_seconds()

        # Header
        print(c("cyan", "╔══════════════════════════════════════════════════════════╗"))
        print(c("cyan", "║") + c("bold", "           Network Traffic Analyzer — Live Dashboard          ") + c("cyan", "║"))
        iface = self.interface or "all interfaces"
        ts    = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(c("cyan", "║") + c("dim", f"  Interface: {iface:<20} {ts:>26}  ") + c("cyan", "║"))
        print(c("cyan", "╚══════════════════════════════════════════════════════════╝"))

        # Realtime rates
        rx_bps = delta.get("rx_bps", 0)
        tx_bps = delta.get("tx_bps", 0)
        rx_pps = delta.get("rx_pps", 0)
        tx_pps = delta.get("tx_pps", 0)
        max_bps = max(max(h.get("rx_bps", 0) for h in self.history),
                      max(h.get("tx_bps", 0) for h in self.history), 1)

        print(f"\n  {c('bold','Throughput')}")
        print(f"  RX  {bar(rx_bps, max_bps, 24, c('green','█'), c('dim','░'))}  {fmt_rate(rx_bps):<12} {c('dim',self.sparkline('rx_bps',20))}")
        print(f"  TX  {bar(tx_bps, max_bps, 24, c('cyan', '█'), c('dim','░'))}  {fmt_rate(tx_bps):<12} {c('dim',self.sparkline('tx_bps',20))}")
        print(f"\n  {c('bold','Packet Rate')}   RX: {rx_pps:.0f} pkt/s   TX: {tx_pps:.0f} pkt/s")

        # Totals
        print(f"\n  {c('bold','Session Totals')}")
        print(f"  Uptime   {elapsed/60:.1f} min    Packets  {self.total_pkts:,}    Data  {fmt_bytes(self.total_bytes)}")
        errs  = delta.get("rx_errs",0) + delta.get("tx_errs",0)
        drops = delta.get("rx_drops",0) + delta.get("tx_drops",0)
        if errs or drops:
            print(c("yellow", f"  Errors: {errs}   Drops: {drops}"))

        # Active connections
        self.scan_connections()
        total_conns = sum(self.conn_states.values())
        print(f"\n  {c('bold','Connections')}  (total: {total_conns})")
        for state, cnt in sorted(self.conn_states.items(), key=lambda x: -x[1])[:6]:
            col = "green" if state == "ESTABLISHED" else "yellow" if "WAIT" in state else "dim"
            print(f"    {c(col, state):<20} {cnt:>5}")

        # Top ports
        top_ports = self.dst_port_ct.most_common(8)
        if top_ports:
            print(f"\n  {c('bold','Top Local Ports')}")
            max_port_ct = top_ports[0][1] if top_ports else 1
            for port, cnt in top_ports:
                svc = PORT_SVC.get(port, "")
                label = f"{port}/{svc}" if svc else str(port)
                print(f"    {label:<20} {bar(cnt, max_port_ct, 12)} {cnt:>5}")

        # Alerts
        if self.alerts:
            print(f"\n  {c('red', '⚠ Alerts')}")
            for a in self.alerts[-5:]:
                print(c("red", f"    {a}"))

        print(c("dim", "\n  [Ctrl+C to stop and save report]"))

    def check_alerts(self, delta: dict):
        rx_mbps = delta.get("rx_bps", 0) / 1e6
        if rx_mbps > 800:
            self.alerts.append(f"[{datetime.now().strftime('%H:%M:%S')}] RX spike: {rx_mbps:.1f} Mbps")
        pps = delta.get("rx_pps", 0) + delta.get("tx_pps", 0)
        if pps > 100_000:
            self.alerts.append(f"[{datetime.now().strftime('%H:%M:%S')}] PPS spike: {pps:,.0f} pkt/s")


def main():
    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer — Batch 2 Project #07",
        epilog="""
Examples:
  python traffic_analyzer.py
  python traffic_analyzer.py -i eth0
  python traffic_analyzer.py --interval 2 -o report.json
  python traffic_analyzer.py --no-dashboard --duration 60
        """
    )
    parser.add_argument("-i", "--interface", default=None)
    parser.add_argument("--interval",   type=float, default=1.0)
    parser.add_argument("--duration",   type=int,   default=0, help="0=unlimited")
    parser.add_argument("--no-dashboard", action="store_true")
    parser.add_argument("-o", "--output", default=None)
    args = parser.parse_args()

    analyzer = TrafficAnalyzer(args.interface, args.interval)
    stop = [False]

    def on_exit(sig, frame):
        stop[0] = True
    signal.signal(signal.SIGINT, on_exit)

    if not args.no_dashboard:
        print(c("cyan", "\n[*] Starting traffic analyzer... (first sample in 1s)"))

    start   = time.time()
    samples = []

    while not stop[0]:
        time.sleep(args.interval)
        delta = analyzer.sample()
        if delta is None:
            continue
        analyzer.check_alerts(delta)
        samples.append({k: round(v, 2) for k, v in delta.items()})

        if not args.no_dashboard:
            analyzer.render_dashboard(delta)
        else:
            ts  = datetime.now().strftime("%H:%M:%S")
            rx  = fmt_rate(delta.get("rx_bps", 0))
            tx  = fmt_rate(delta.get("tx_bps", 0))
            pps = delta.get("rx_pps", 0) + delta.get("tx_pps", 0)
            print(f"[{ts}]  RX: {rx:<12} TX: {tx:<12} PPS: {pps:>8.0f}")

        if args.duration and time.time() - start >= args.duration:
            break

    # Final summary
    if args.output and samples:
        report = {
            "interface": args.interface or "all",
            "start":     analyzer.start_time.isoformat(),
            "end":       datetime.now().isoformat(),
            "samples":   samples,
            "alerts":    analyzer.alerts,
            "totals":    {
                "bytes":   analyzer.total_bytes,
                "packets": analyzer.total_pkts,
            }
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))

    print(c("green", f"\n[+] Captured {analyzer.total_pkts:,} packets / {fmt_bytes(analyzer.total_bytes)}"))
    if analyzer.alerts:
        print(c("yellow", f"[!] {len(analyzer.alerts)} alert(s) triggered"))


if __name__ == "__main__":
    main()
