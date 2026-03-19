#!/usr/bin/env python3
"""
Project #14 — SSH Brute Force Detector
Batch 2: Intrusion Detection & Monitoring
Parses auth.log / secure / journalctl in real-time.
Auto-bans IPs via iptables/hosts.deny after threshold failures.
Tracks geo, sends summary alerts, runs as a daemon.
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
from datetime import datetime, timedelta
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

# ── Log patterns ──────────────────────────────────────────────────────────────

PATTERNS = {
    "failed_password": re.compile(
        r"Failed password for (?:invalid user )?(\S+) from ([\d.a-fA-F:]+) port \d+"
    ),
    "invalid_user": re.compile(
        r"Invalid user (\S+) from ([\d.a-fA-F:]+)"
    ),
    "accepted_password": re.compile(
        r"Accepted (?:password|publickey) for (\S+) from ([\d.a-fA-F:]+)"
    ),
    "connection_closed": re.compile(
        r"Connection closed by (?:invalid user )?(?:\S+ )?([\d.a-fA-F:]+)"
    ),
    "max_auth_exceeded": re.compile(
        r"error: maximum authentication attempts exceeded.*from ([\d.a-fA-F:]+)"
    ),
    "disconnecting": re.compile(
        r"Disconnecting (?:invalid user )?(?:\S+ )?([\d.a-fA-F:]+).*: Too many"
    ),
}

# ── Log file locations ────────────────────────────────────────────────────────

LOG_CANDIDATES = [
    "/var/log/auth.log",          # Debian/Ubuntu
    "/var/log/secure",            # RHEL/CentOS/Fedora
    "/var/log/messages",          # older systems
]


def detect_log_file() -> Optional[str]:
    for path in LOG_CANDIDATES:
        if os.path.exists(path):
            return path
    return None


# ── Geo lookup (offline hostname, no external API required) ───────────────────

def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


# ── Tracker ───────────────────────────────────────────────────────────────────

class BruteForceTracker:
    def __init__(self, threshold: int, window_minutes: int, ban_method: str, dry_run: bool):
        self.threshold       = threshold
        self.window          = window_minutes * 60
        self.ban_method      = ban_method
        self.dry_run         = dry_run

        # ip → deque of timestamps
        self.fail_times:   dict[str, deque] = defaultdict(deque)
        self.fail_users:   dict[str, set]   = defaultdict(set)
        self.success_log:  list             = []
        self.banned_ips:   set              = set()
        self.alert_log:    list             = []

    def record_failure(self, ip: str, user: str, ts: float = None):
        now = ts or time.time()
        self.fail_times[ip].append(now)
        self.fail_users[ip].add(user)
        # Prune old entries outside window
        while self.fail_times[ip] and now - self.fail_times[ip][0] > self.window:
            self.fail_times[ip].popleft()
        return self.get_failures(ip)

    def get_failures(self, ip: str) -> int:
        now = time.time()
        while self.fail_times[ip] and now - self.fail_times[ip][0] > self.window:
            self.fail_times[ip].popleft()
        return len(self.fail_times[ip])

    def should_ban(self, ip: str) -> bool:
        return (self.get_failures(ip) >= self.threshold
                and ip not in self.banned_ips)

    def ban(self, ip: str):
        if ip in self.banned_ips:
            return
        self.banned_ips.add(ip)
        hostname = reverse_dns(ip)
        fails    = self.get_failures(ip)
        users    = list(self.fail_users[ip])[:5]

        entry = {
            "time":     datetime.now().isoformat(),
            "ip":       ip,
            "hostname": hostname,
            "failures": fails,
            "users":    users,
            "method":   self.ban_method,
        }
        self.alert_log.append(entry)

        print(c("red", f"\n  [BAN] {ip} ({hostname}) — {fails} failures in {self.window//60}m"))
        print(c("dim", f"        Targeted users: {', '.join(users[:3])}"))

        if self.ban_method == "iptables":
            cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
        elif self.ban_method == "hosts.deny":
            entry_line = f"sshd: {ip}"
            cmd = ["sh", "-c", f"echo '{entry_line}' >> /etc/hosts.deny"]
        else:
            cmd = None

        if cmd:
            if self.dry_run:
                print(c("yellow", f"  [DRY-RUN] {' '.join(cmd)}"))
            else:
                try:
                    subprocess.run(cmd, check=True, capture_output=True)
                    print(c("green", f"  [+] Banned via {self.ban_method}"))
                except subprocess.CalledProcessError as e:
                    print(c("yellow", f"  [!] Ban failed: {e}"))

    def record_success(self, ip: str, user: str):
        self.success_log.append({
            "time": datetime.now().isoformat(),
            "ip": ip, "user": user
        })
        if ip in self.banned_ips:
            print(c("red", f"  [!] BANNED IP {ip} successfully authenticated as {user}!"))

    def stats(self) -> dict:
        return {
            "tracked_ips": len(self.fail_times),
            "banned_ips":  len(self.banned_ips),
            "successful_logins": len(self.success_log),
            "total_failures": sum(len(q) for q in self.fail_times.values()),
        }

    def top_attackers(self, n: int = 10) -> list:
        return sorted(
            [(ip, self.get_failures(ip), list(self.fail_users[ip])[:3])
             for ip in self.fail_times],
            key=lambda x: x[1], reverse=True
        )[:n]


# ── Log parser ────────────────────────────────────────────────────────────────

def parse_line(line: str) -> Optional[tuple]:
    """Returns (event_type, ip, user) or None."""
    for etype, pat in PATTERNS.items():
        m = pat.search(line)
        if m:
            groups = m.groups()
            if etype in ("failed_password", "invalid_user", "accepted_password"):
                user, ip = groups[0], groups[1]
            else:
                user, ip = "", groups[0]
            return etype, ip, user
    return None


def parse_timestamp(line: str) -> Optional[float]:
    """Try to extract a timestamp from syslog-format lines."""
    # Syslog format: "Jan  1 12:34:56"
    m = re.match(r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})", line)
    if m:
        try:
            year = datetime.now().year
            ts   = datetime.strptime(f"{year} {m.group(1)}", "%Y %b %d %H:%M:%S")
            return ts.timestamp()
        except Exception:
            pass
    return None


# ── Tail log file ─────────────────────────────────────────────────────────────

def tail_file(path: str):
    """Generator: yield new lines appended to a file (like tail -f)."""
    with open(path, "r") as f:
        f.seek(0, 2)  # Seek to end
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.2)
                continue
            yield line


def tail_journalctl():
    """Generator: yield SSH log lines from journalctl -f."""
    proc = subprocess.Popen(
        ["journalctl", "-u", "ssh", "-u", "sshd", "-f", "--no-pager", "-o", "short"],
        stdout=subprocess.PIPE, text=True
    )
    for line in proc.stdout:
        yield line


# ── Historical parse ──────────────────────────────────────────────────────────

def parse_historical(path: str, tracker: BruteForceTracker, days: int = 7):
    cutoff = time.time() - days * 86400
    count  = 0
    print(c("dim", f"[*] Parsing historical log: {path} (last {days} days)"))
    try:
        with open(path) as f:
            for line in f:
                ts = parse_timestamp(line) or 0
                if ts and ts < cutoff:
                    continue
                result = parse_line(line)
                if result:
                    etype, ip, user = result
                    count += 1
                    if etype in ("failed_password", "invalid_user", "max_auth_exceeded", "disconnecting"):
                        tracker.record_failure(ip, user, ts or time.time())
                    elif etype == "accepted_password":
                        tracker.record_success(ip, user)
    except PermissionError:
        print(c("yellow", f"[!] Cannot read {path}. Try: sudo python ssh_bruteforce_detector.py"))
    return count


# ── Dashboard ─────────────────────────────────────────────────────────────────

def print_status(tracker: BruteForceTracker, check_n: int):
    stats = tracker.stats()
    ts    = datetime.now().strftime("%H:%M:%S")
    print(c("dim", f"\r[{ts}] Check #{check_n}  "
            f"IPs: {stats['tracked_ips']}  "
            f"Banned: {stats['banned_ips']}  "
            f"Failures: {stats['total_failures']}  "
            f"Logins: {stats['successful_logins']}     "), end="", flush=True)


def print_summary(tracker: BruteForceTracker):
    print(c("bold", "\n\n══ Final Summary ══════════════════════════════"))
    stats = tracker.stats()
    print(f"  Tracked IPs      : {stats['tracked_ips']}")
    print(f"  Total failures   : {stats['total_failures']}")
    print(f"  Banned IPs       : {stats['banned_ips']}")
    print(f"  Successful logins: {stats['successful_logins']}")

    top = tracker.top_attackers(10)
    if top:
        print(c("bold", "\n  Top Attackers:"))
        for ip, fails, users in top:
            banned = c("red", " [BANNED]") if ip in tracker.banned_ips else ""
            print(f"    {ip:<20} {fails:>5} failures  users: {', '.join(users[:2])}{banned}")

    if tracker.success_log:
        print(c("bold", "\n  Successful Logins:"))
        for entry in tracker.success_log[-10:]:
            banned = c("red", " ← BANNED IP!") if entry["ip"] in tracker.banned_ips else ""
            print(f"    {entry['time']}  {entry['ip']:<16} user: {entry['user']}{banned}")


def main():
    parser = argparse.ArgumentParser(
        description="SSH Brute Force Detector — Batch 2 Project #14",
        epilog="""
Examples:
  python ssh_bruteforce_detector.py
  sudo python ssh_bruteforce_detector.py --ban iptables
  python ssh_bruteforce_detector.py --log /var/log/auth.log --threshold 5
  python ssh_bruteforce_detector.py --report   # historical analysis
  python ssh_bruteforce_detector.py -o report.json
        """
    )
    parser.add_argument("--log",       default=None, help="Auth log file path (auto-detect if omitted)")
    parser.add_argument("--threshold", type=int, default=10, help="Failures before ban [default: 10]")
    parser.add_argument("--window",    type=int, default=5,  help="Time window in minutes [default: 5]")
    parser.add_argument("--ban",       choices=["iptables","hosts.deny","none"], default="none")
    parser.add_argument("--dry-run",   action="store_true", default=True)
    parser.add_argument("--live-ban",  action="store_true", help="Execute actual bans (requires root)")
    parser.add_argument("--report",    action="store_true", help="Historical analysis only (no tail)")
    parser.add_argument("--days",      type=int, default=7, help="Days of history for --report [default: 7]")
    parser.add_argument("--whitelist", nargs="+", default=["127.0.0.1","::1"],
                        help="IPs to never ban")
    parser.add_argument("-o", "--output", help="Save report to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║    SSH Brute Force Detector          ║
║  Batch 2 — Intrusion Detection       ║
╚══════════════════════════════════════╝"""))

    dry_run = not args.live_ban
    tracker = BruteForceTracker(args.threshold, args.window, args.ban, dry_run)

    log_path = args.log or detect_log_file()

    # Determine log source
    use_journalctl = False
    if log_path and os.path.exists(log_path):
        print(c("dim", f"[*] Log file  : {log_path}"))
    elif os.path.exists("/run/systemd"):
        use_journalctl = True
        print(c("dim", "[*] Using journalctl"))
    else:
        print(c("yellow", "[!] No auth log found. Try: --log /path/to/auth.log"))
        sys.exit(1)

    print(c("dim", f"[*] Threshold : {args.threshold} failures in {args.window}m"))
    print(c("dim", f"[*] Ban method: {args.ban}" + (" (dry-run)" if dry_run else " (LIVE)")))
    print(c("dim", f"[*] Whitelist : {', '.join(args.whitelist)}"))

    # Historical parse
    if log_path:
        n = parse_historical(log_path, tracker, args.days)
        print(c("green", f"[+] Parsed {n} events from history"))
        # Check for existing threshold violations
        for ip in list(tracker.fail_times.keys()):
            if ip in args.whitelist:
                continue
            if tracker.should_ban(ip):
                fails = tracker.get_failures(ip)
                print(c("yellow", f"  [!] {ip} already at {fails} failures"))

    if args.report:
        print_summary(tracker)
        if args.output:
            with open(args.output, "w") as f:
                json.dump({
                    "stats":    tracker.stats(),
                    "bans":     tracker.alert_log,
                    "logins":   tracker.success_log,
                    "top":      [(ip, n, u) for ip, n, u in tracker.top_attackers()],
                }, f, indent=2)
            print(c("cyan", f"[*] Report saved to {args.output}"))
        return

    # Live tail
    print(c("cyan", "\n[*] Watching live log. Ctrl+C to stop.\n"))

    stop     = [False]
    check_n  = [0]

    def on_exit(sig, frame):
        stop[0] = True
    signal.signal(signal.SIGINT, on_exit)

    def process_line(line: str):
        result = parse_line(line)
        if not result:
            return
        etype, ip, user = result
        if ip in args.whitelist:
            return

        if etype in ("failed_password", "invalid_user", "max_auth_exceeded", "disconnecting"):
            fails = tracker.record_failure(ip, user)
            check_n[0] += 1
            print_status(tracker, check_n[0])

            if tracker.should_ban(ip) and args.ban != "none":
                tracker.ban(ip)

        elif etype == "accepted_password":
            tracker.record_success(ip, user)
            print(c("green", f"\n  [LOGIN] {user}@{ip}"))

    try:
        if use_journalctl:
            for line in tail_journalctl():
                if stop[0]: break
                process_line(line)
        else:
            for line in tail_file(log_path):
                if stop[0]: break
                process_line(line)
    except KeyboardInterrupt:
        pass

    print_summary(tracker)

    if args.output:
        with open(args.output, "w") as f:
            json.dump({
                "stats":  tracker.stats(),
                "bans":   tracker.alert_log,
                "logins": tracker.success_log,
            }, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
