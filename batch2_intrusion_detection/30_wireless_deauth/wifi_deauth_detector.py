#!/usr/bin/env python3
"""
Project #30 — Wireless Deauthentication Attack Detector
Batch 2: Intrusion Detection & Monitoring
Detects 802.11 deauthentication and disassociation frames
that indicate a deauth attack (e.g. for WPA handshake capture).
Uses Scapy in monitor mode. Falls back to iw/tcpdump analysis.
"""

import argparse
import json
import os
import subprocess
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

# 802.11 Reason codes
REASON_CODES = {
    1:  "Unspecified",
    2:  "Prev auth not valid",
    3:  "Deauth: STA leaving",
    4:  "Due to inactivity",
    5:  "AP unable to handle",
    6:  "Class 2 frame received",
    7:  "Class 3 frame received",
    8:  "Disassoc: STA leaving",
    9:  "STA not authenticated",
    14: "MIC failure",
    15: "4-Way Handshake timeout",
    16: "Group Key Handshake timeout",
}

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"

# Thresholds
DEAUTH_RATE_THRESH = 5    # deauths/second to trigger alert
DEAUTH_BURST_THRESH = 20  # deauths in 10s window to flag as attack


class DeauthDetector:
    def __init__(self, target_bssid: Optional[str] = None,
                 threshold: int = DEAUTH_BURST_THRESH,
                 window: int = 10):
        self.target_bssid  = target_bssid.lower() if target_bssid else None
        self.threshold     = threshold
        self.window        = window
        self.alerts:  list = []
        self.stats         = defaultdict(lambda: {
            "deauth_count": 0,
            "disassoc_count": 0,
            "broadcast_count": 0,
            "targets": set(),
            "timestamps": deque(),
        })
        self.total_frames  = 0
        self.start_time    = datetime.now()

    def process_frame(self, frame_info: dict):
        """Process a parsed 802.11 management frame."""
        self.total_frames += 1
        ftype  = frame_info.get("type", "")
        src    = frame_info.get("src", "").lower()
        dst    = frame_info.get("dst", "").lower()
        bssid  = frame_info.get("bssid", src).lower()
        reason = frame_info.get("reason", 0)

        if ftype not in ("deauth", "disassoc"):
            return

        if self.target_bssid and bssid != self.target_bssid:
            return

        s = self.stats[bssid]
        now = time.time()
        s["timestamps"].append(now)

        # Prune outside window
        while s["timestamps"] and now - s["timestamps"][0] > self.window:
            s["timestamps"].popleft()

        if ftype == "deauth":
            s["deauth_count"] += 1
        else:
            s["disassoc_count"] += 1

        if dst == BROADCAST_MAC:
            s["broadcast_count"] += 1
        else:
            s["targets"].add(dst)

        rate = len(s["timestamps"])  # frames in window

        # Alert logic
        if rate >= self.threshold:
            reason_str = REASON_CODES.get(reason, f"Code {reason}")
            is_broadcast = dst == BROADCAST_MAC

            alert = {
                "time":      datetime.now().isoformat(),
                "level":     "CRITICAL" if is_broadcast else "HIGH",
                "bssid":     bssid,
                "src":       src,
                "dst":       dst,
                "type":      ftype,
                "reason":    reason_str,
                "rate":      rate,
                "broadcast": is_broadcast,
                "message":   (
                    f"Broadcast deauth storm from {src} ({rate}/{self.window}s)"
                    if is_broadcast else
                    f"Targeted deauth: {src} → {dst} ({rate}/{self.window}s)"
                )
            }
            self.alerts.append(alert)

            col = "red"
            print(c(col, f"\n  [{alert['level']}] {alert['message']}"))
            print(c("dim", f"          BSSID: {bssid}  Reason: {reason_str}"))

            # Reset to avoid alert spam
            s["timestamps"].clear()

    def status(self) -> str:
        elapsed = (datetime.now() - self.start_time).total_seconds()
        total_deauth = sum(v["deauth_count"] + v["disassoc_count"]
                           for v in self.stats.values())
        return (f"[{datetime.now().strftime('%H:%M:%S')}]  "
                f"Frames: {self.total_frames}  "
                f"Deauths: {total_deauth}  "
                f"Alerts: {len(self.alerts)}  "
                f"Up: {elapsed:.0f}s")

    def summary(self) -> dict:
        return {
            "duration_s":    (datetime.now() - self.start_time).total_seconds(),
            "total_frames":  self.total_frames,
            "total_alerts":  len(self.alerts),
            "bssids_seen":   len(self.stats),
            "alerts":        self.alerts,
            "bssid_stats": {
                bssid: {
                    "deauth":    v["deauth_count"],
                    "disassoc":  v["disassoc_count"],
                    "broadcast": v["broadcast_count"],
                    "unique_targets": len(v["targets"]),
                }
                for bssid, v in self.stats.items()
            }
        }


# ── Scapy sniffer ─────────────────────────────────────────────────────────────

def sniff_with_scapy(interface: str, detector: DeauthDetector,
                     alert_log: Optional[str], output: Optional[str]):
    try:
        from scapy.all import sniff, Dot11, Dot11Deauth, Dot11Disas, RadioTap
    except ImportError:
        print(c("red", "[!] scapy not installed: pip install scapy"))
        return False

    if os.geteuid() != 0:
        print(c("red", "[!] Root required for raw WiFi sniffing."))
        print(c("yellow", "    Try: sudo python wifi_deauth_detector.py -i wlan0mon"))
        return False

    print(c("dim", f"[*] Sniffing on {interface} (Scapy). Ctrl+C to stop."))
    print(c("yellow", "[!] Interface must be in monitor mode."))
    print(c("dim",    "    Enable: sudo airmon-ng start wlan0\n"))

    def handler(pkt):
        if not pkt.haslayer(Dot11):
            return

        dot11 = pkt[Dot11]
        src   = dot11.addr2 or ""
        dst   = dot11.addr1 or ""
        bssid = dot11.addr3 or src

        ftype = None
        reason = 0

        if pkt.haslayer(Dot11Deauth):
            ftype  = "deauth"
            reason = pkt[Dot11Deauth].reason
        elif pkt.haslayer(Dot11Disas):
            ftype  = "disassoc"
            reason = pkt[Dot11Disas].reason

        if ftype:
            detector.process_frame({
                "type": ftype, "src": src, "dst": dst,
                "bssid": bssid, "reason": reason,
            })
            print(f"\r  {detector.status()}  ", end="", flush=True)

    stop = [False]
    def on_exit(sig, frame):
        stop[0] = True
    signal.signal(signal.SIGINT, on_exit)

    try:
        sniff(iface=interface, prn=handler, store=False,
              stop_filter=lambda _: stop[0])
    except Exception as e:
        print(c("red", f"[!] Sniff error: {e}"))

    return True


# ── Tcpdump-based fallback ────────────────────────────────────────────────────

def sniff_with_tcpdump(interface: str, detector: DeauthDetector,
                       output: Optional[str]):
    """Parse tcpdump output for 802.11 deauth frames."""
    if not os.path.exists("/usr/sbin/tcpdump") and not os.path.exists("/usr/bin/tcpdump"):
        print(c("red", "[!] tcpdump not found."))
        return False

    print(c("dim", "[*] Using tcpdump (limited 802.11 parsing)"))
    cmd = ["tcpdump", "-i", interface, "-e", "-n",
           "type mgt subtype deauth or type mgt subtype disassoc", "-l"]

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True)
        stop = [False]
        def on_exit(sig, frame):
            stop[0] = True
            proc.terminate()
        signal.signal(signal.SIGINT, on_exit)

        import re
        deauth_re = re.compile(
            r"(\S+) > (\S+):.*(?:Deauth|Disassoc).*reason (\d+)", re.I)

        for line in proc.stdout:
            if stop[0]:
                break
            m = deauth_re.search(line)
            if m:
                src, dst, reason = m.group(1), m.group(2), int(m.group(3))
                ftype = "deauth" if "deauth" in line.lower() else "disassoc"
                detector.process_frame({
                    "type": ftype, "src": src, "dst": dst,
                    "bssid": src, "reason": reason,
                })
                print(f"\r  {detector.status()}  ", end="", flush=True)
    except Exception as e:
        print(c("red", f"[!] tcpdump error: {e}"))
        return False
    return True


# ── Simulation mode (for testing without hardware) ────────────────────────────

def run_simulation(detector: DeauthDetector, duration: int = 30):
    """Simulate a deauth attack for testing."""
    import random
    print(c("yellow", "\n[*] Simulation mode — generating test deauth frames\n"))

    attacker = "aa:bb:cc:dd:ee:ff"
    ap_bssid = "11:22:33:44:55:66"
    victims  = ["de:ad:be:ef:00:01", "de:ad:be:ef:00:02", BROADCAST_MAC]

    start = time.time()
    while time.time() - start < duration:
        # Normal traffic
        for _ in range(random.randint(0, 2)):
            detector.process_frame({
                "type":   "beacon",
                "src":    ap_bssid,
                "dst":    BROADCAST_MAC,
                "bssid":  ap_bssid,
                "reason": 0,
            })

        # Attack burst
        if random.random() < 0.3:
            for _ in range(random.randint(5, 15)):
                dst = random.choice(victims)
                detector.process_frame({
                    "type":   "deauth",
                    "src":    attacker,
                    "dst":    dst,
                    "bssid":  ap_bssid,
                    "reason": random.choice([1, 3, 7]),
                })

        print(f"\r  {detector.status()}  ", end="", flush=True)
        time.sleep(0.5)

    print(c("green", f"\n[+] Simulation done. {len(detector.alerts)} alert(s)."))


def main():
    parser = argparse.ArgumentParser(
        description="Wireless Deauth Detector — Batch 2 Project #30",
        epilog="""
Examples:
  sudo python wifi_deauth_detector.py -i wlan0mon
  sudo python wifi_deauth_detector.py -i wlan0mon --bssid aa:bb:cc:dd:ee:ff
  python wifi_deauth_detector.py --simulate
  sudo python wifi_deauth_detector.py -i wlan0mon -o alerts.json
        """
    )
    parser.add_argument("-i", "--interface", default="wlan0mon")
    parser.add_argument("--bssid",    help="Only monitor this BSSID")
    parser.add_argument("--threshold",type=int, default=DEAUTH_BURST_THRESH)
    parser.add_argument("--window",   type=int, default=10,
                        help="Detection window in seconds [default: 10]")
    parser.add_argument("--simulate", action="store_true",
                        help="Run in simulation mode (no hardware needed)")
    parser.add_argument("--tcpdump",  action="store_true",
                        help="Force tcpdump backend")
    parser.add_argument("--alert-log",help="Append alerts to JSONL")
    parser.add_argument("-o","--output", help="Save summary to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║    Wireless Deauth Attack Detector   ║
║  Batch 2 — Intrusion Detection       ║
╚══════════════════════════════════════╝"""))

    detector = DeauthDetector(
        target_bssid=args.bssid,
        threshold=args.threshold,
        window=args.window,
    )

    if args.bssid:
        print(c("dim", f"[*] Monitoring BSSID: {args.bssid}"))
    print(c("dim", f"[*] Alert threshold : {args.threshold} frames/{args.window}s"))

    if args.simulate:
        run_simulation(detector, duration=30)
    elif args.tcpdump:
        sniff_with_tcpdump(args.interface, detector, args.output)
    else:
        ok = sniff_with_scapy(args.interface, detector, args.alert_log, args.output)
        if not ok:
            print(c("yellow", "\n[*] Falling back to tcpdump..."))
            sniff_with_tcpdump(args.interface, detector, args.output)

    # Final summary
    summary = detector.summary()
    print(c("bold", f"\n[+] Capture complete. {summary['total_alerts']} alert(s)."))

    if args.output:
        with open(args.output, "w") as f:
            json.dump(summary, f, indent=2, default=list)
        print(c("cyan", f"[*] Summary saved to {args.output}"))


if __name__ == "__main__":
    main()
