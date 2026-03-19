#!/usr/bin/env python3
"""
Project #33 — Network Intrusion Prevention System
Batch 2: Intrusion Detection & Monitoring
Rule-based NIPS engine: parses Snort/Suricata alert logs,
applies custom signatures, and auto-blocks via iptables.
Includes a built-in rule engine for common attack patterns.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
import signal
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"


# ══════════════════════════════════════════════════════════
#  RULE ENGINE
# ══════════════════════════════════════════════════════════

class Rule:
    def __init__(self, rule_id: str, name: str, severity: str,
                 pattern: re.Pattern, action: str = "alert",
                 threshold: int = 1, window: int = 60,
                 category: str = "generic"):
        self.id         = rule_id
        self.name       = name
        self.severity   = severity   # LOW / MEDIUM / HIGH / CRITICAL
        self.pattern    = pattern
        self.action     = action     # alert / block / drop
        self.threshold  = threshold
        self.window     = window
        self.category   = category
        self._hits:     dict[str, deque] = defaultdict(deque)

    def match(self, log_line: str) -> Optional[re.Match]:
        return self.pattern.search(log_line)

    def check_threshold(self, key: str) -> bool:
        now = time.time()
        self._hits[key].append(now)
        while self._hits[key] and now - self._hits[key][0] > self.window:
            self._hits[key].popleft()
        return len(self._hits[key]) >= self.threshold

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name,
            "severity": self.severity, "action": self.action,
            "category": self.category,
        }


# Built-in rules
BUILTIN_RULES = [
    Rule("NIPS-001", "SSH Brute Force",          "HIGH",
         re.compile(r"Failed password for .* from ([\d.]+)"),
         action="block", threshold=10, window=60, category="auth"),

    Rule("NIPS-002", "Port Scan Detected",       "MEDIUM",
         re.compile(r"SCAN.*SRC=([\d.]+)"),
         action="alert", threshold=5, window=10, category="recon"),

    Rule("NIPS-003", "SQL Injection Attempt",    "HIGH",
         re.compile(r"(?:union\s+select|or\s+1=1|drop\s+table|insert\s+into.*values)", re.I),
         action="block", threshold=3, window=60, category="web"),

    Rule("NIPS-004", "XSS Attempt",              "MEDIUM",
         re.compile(r"<script[\s>]|javascript:|onerror=|onload=", re.I),
         action="alert", threshold=5, window=60, category="web"),

    Rule("NIPS-005", "Directory Traversal",      "HIGH",
         re.compile(r"\.\./\.\./\.\.|%2e%2e%2f", re.I),
         action="block", threshold=3, window=30, category="web"),

    Rule("NIPS-006", "Command Injection",        "CRITICAL",
         re.compile(r"(?:;|\||&&)\s*(?:cat|ls|id|whoami|wget|curl|bash|sh)\b", re.I),
         action="block", threshold=2, window=30, category="rce"),

    Rule("NIPS-007", "SYN Flood",                "CRITICAL",
         re.compile(r"SYN_FLOOD.*SRC=([\d.]+)"),
         action="block", threshold=1, window=60, category="dos"),

    Rule("NIPS-008", "SMB/EternalBlue Attempt",  "CRITICAL",
         re.compile(r"(?:SMB|NETBIOS).*(?:445|139).*(?:EXPLOIT|TRANS2)", re.I),
         action="block", threshold=1, window=300, category="exploit"),

    Rule("NIPS-009", "Web Shell Access",         "CRITICAL",
         re.compile(r"(?:c99|r57|shell\.php|cmd\.php|webshell).*(?:GET|POST)", re.I),
         action="block", threshold=1, window=300, category="malware"),

    Rule("NIPS-010", "DNS Tunneling",            "HIGH",
         re.compile(r"DNS.*(?:TXT|NULL).*length [5-9][0-9]|length [1-9][0-9]{2}"),
         action="alert", threshold=3, window=60, category="exfil"),

    Rule("NIPS-011", "HTTP Flood",               "HIGH",
         re.compile(r"HTTP.*(?:GET|POST).*([\d.]+).*\d{3}"),
         action="alert", threshold=200, window=60, category="dos"),

    Rule("NIPS-012", "Nmap Scan Signature",      "MEDIUM",
         re.compile(r"Nmap|NMAP|nmap scan|masscan", re.I),
         action="alert", threshold=1, window=300, category="recon"),

    Rule("NIPS-013", "FTP Brute Force",          "MEDIUM",
         re.compile(r"vsftpd.*failure|530 Login incorrect.*from ([\d.]+)", re.I),
         action="alert", threshold=8, window=60, category="auth"),

    Rule("NIPS-014", "Sudo Privilege Escalation","HIGH",
         re.compile(r"sudo.*COMMAND.*(?:su|passwd|visudo|chmod 777|bash)", re.I),
         action="alert", threshold=3, window=60, category="priv"),

    Rule("NIPS-015", "Outbound Tor Connection",  "MEDIUM",
         re.compile(r"DST=(?:94\.23\.|176\.10\.|185\.220\.)"),
         action="alert", threshold=1, window=300, category="exfil"),
]


# ══════════════════════════════════════════════════════════
#  BLOCKER
# ══════════════════════════════════════════════════════════

class IPBlocker:
    def __init__(self, dry_run: bool = True, whitelist: list = None):
        self.dry_run   = dry_run
        self.whitelist = set(whitelist or ["127.0.0.1", "::1"])
        self.blocked:  set  = set()
        self.block_log: list = []

    def block(self, ip: str, reason: str):
        if ip in self.whitelist or ip in self.blocked:
            return
        self.blocked.add(ip)
        entry = {
            "time":   datetime.now().isoformat(),
            "ip":     ip,
            "reason": reason,
        }
        self.block_log.append(entry)
        cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
        if self.dry_run:
            print(c("yellow", f"  [DRY-RUN] iptables block: {ip}  ({reason})"))
        else:
            try:
                subprocess.run(cmd, check=True, capture_output=True)
                print(c("red", f"  [BLOCKED] {ip} via iptables"))
            except Exception as e:
                print(c("yellow", f"  [!] Block failed for {ip}: {e}"))

    def unblock(self, ip: str):
        if ip not in self.blocked:
            return
        self.blocked.discard(ip)
        cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
        if not self.dry_run:
            try:
                subprocess.run(cmd, capture_output=True)
                print(c("green", f"  [UNBLOCKED] {ip}"))
            except Exception:
                pass


# ══════════════════════════════════════════════════════════
#  NIPS ENGINE
# ══════════════════════════════════════════════════════════

IP_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")

class NIPSEngine:
    def __init__(self, rules: list[Rule], blocker: IPBlocker):
        self.rules    = rules
        self.blocker  = blocker
        self.alerts:  list = []
        self.stats    = defaultdict(int)
        self.start    = datetime.now()

    def process_line(self, line: str) -> list[dict]:
        triggered = []
        for rule in self.rules:
            m = rule.match(line)
            if not m:
                continue

            # Extract IP from match groups or line
            ip = ""
            for g in (m.groups() or []):
                if g and re.match(r"^\d+\.\d+\.\d+\.\d+$", g):
                    ip = g
                    break
            if not ip:
                ips = IP_RE.findall(line)
                ip  = ips[0] if ips else ""

            key = ip or line[:50]
            if not rule.check_threshold(key):
                continue

            alert = {
                "time":     datetime.now().isoformat(),
                "rule_id":  rule.id,
                "name":     rule.name,
                "severity": rule.severity,
                "action":   rule.action,
                "category": rule.category,
                "src_ip":   ip,
                "line":     line.strip()[:200],
            }
            self.alerts.append(alert)
            self.stats[rule.category] += 1

            if rule.action in ("block", "drop") and ip:
                self.blocker.block(ip, rule.name)

            triggered.append(alert)
        return triggered

    def process_file(self, path: str) -> int:
        count = 0
        try:
            with open(path) as f:
                for line in f:
                    hits = self.process_line(line)
                    count += len(hits)
        except PermissionError:
            print(c("red", f"[!] Cannot read {path}"))
        return count

    def tail_file(self, path: str):
        """Tail a log file, yielding new lines."""
        with open(path) as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if line:
                    yield line
                else:
                    time.sleep(0.1)

    def tail_journalctl(self):
        proc = subprocess.Popen(
            ["journalctl", "-f", "--no-pager", "-o", "short"],
            stdout=subprocess.PIPE, text=True)
        for line in proc.stdout:
            yield line

    def print_alert(self, alert: dict):
        sev = alert["severity"]
        col = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim"}.get(sev,"dim")
        ts  = alert["time"][11:19]
        ip  = alert["src_ip"] or "?"
        print(c(col, f"  [{ts}] [{sev:<8}] {alert['rule_id']} — {alert['name']}  SRC:{ip}"))

    def summary(self) -> dict:
        elapsed = (datetime.now() - self.start).total_seconds()
        return {
            "duration_s":   elapsed,
            "total_alerts": len(self.alerts),
            "blocked_ips":  list(self.blocker.blocked),
            "by_category":  dict(self.stats),
            "by_severity": {
                sev: sum(1 for a in self.alerts if a["severity"] == sev)
                for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]
            },
            "alerts": self.alerts[-100:],
        }


# ══════════════════════════════════════════════════════════
#  SNORT/SURICATA LOG PARSER
# ══════════════════════════════════════════════════════════

SNORT_ALERT_RE = re.compile(
    r'\[(?P<gid>\d+):(?P<sid>\d+):\d+\]\s+(?P<msg>[^\[]+)'
    r'.*?\{(?P<proto>\w+)\}\s+(?P<src>[\d.]+)(?::\d+)?\s+->\s+(?P<dst>[\d.]+)'
)

def parse_snort_alert(line: str) -> Optional[dict]:
    m = SNORT_ALERT_RE.search(line)
    if not m:
        return None
    return {
        "gid":    m.group("gid"),
        "sid":    m.group("sid"),
        "msg":    m.group("msg").strip(),
        "proto":  m.group("proto"),
        "src_ip": m.group("src"),
        "dst_ip": m.group("dst"),
    }


def watch_snort_alerts(path: str, engine: NIPSEngine, alert_log: Optional[str]):
    print(c("cyan", f"[*] Watching Snort alert file: {path}"))
    stop = [False]
    def on_exit(sig, frame): stop[0] = True
    signal.signal(signal.SIGINT, on_exit)

    for line in engine.tail_file(path):
        if stop[0]: break
        parsed = parse_snort_alert(line)
        if parsed:
            engine.blocker.block(parsed["src_ip"],
                                  f"Snort SID {parsed['sid']}: {parsed['msg']}")
            a = {"time": datetime.now().isoformat(), **parsed}
            engine.alerts.append(a)
            engine.print_alert({
                "time": a["time"], "rule_id": f"SID-{parsed['sid']}",
                "name": parsed["msg"], "severity": "HIGH",
                "action": "block", "category": "snort",
                "src_ip": parsed["src_ip"], "line": line[:100],
            })


def main():
    parser = argparse.ArgumentParser(
        description="NIPS Engine — Batch 2 Project #33",
        epilog="""
Examples:
  python nips.py --monitor /var/log/auth.log
  python nips.py --snort /var/log/snort/alert
  python nips.py --scan /var/log/syslog --report
  python nips.py --list-rules
  sudo python nips.py --monitor /var/log/auth.log --block --live
        """
    )
    parser.add_argument("--monitor",   metavar="LOGFILE", help="Watch a log file in real-time")
    parser.add_argument("--scan",      metavar="LOGFILE", help="One-time scan of a log file")
    parser.add_argument("--snort",     metavar="ALERTFILE", help="Watch Snort/Suricata alert file")
    parser.add_argument("--block",     action="store_true", help="Enable IP blocking")
    parser.add_argument("--live",      action="store_true", help="Live iptables (default: dry-run)")
    parser.add_argument("--whitelist", nargs="+", default=["127.0.0.1","::1"])
    parser.add_argument("--list-rules",action="store_true")
    parser.add_argument("--alert-log", help="Append alerts to JSONL")
    parser.add_argument("-o","--output",help="Save summary to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║  Network Intrusion Prevention System ║
║  Batch 2 — Intrusion Detection       ║
╚══════════════════════════════════════╝"""))

    if args.list_rules:
        print(c("bold", f"\n{len(BUILTIN_RULES)} Built-in Rules:\n"))
        for rule in BUILTIN_RULES:
            sev_col = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim"}.get(rule.severity,"dim")
            print(f"  {rule.id}  {c(sev_col,rule.severity):<20} {rule.name:<40} action={rule.action}")
        return

    dry_run = not args.live
    blocker = IPBlocker(dry_run=dry_run, whitelist=args.whitelist)
    engine  = NIPSEngine(BUILTIN_RULES, blocker)

    print(c("dim", f"[*] Rules loaded : {len(BUILTIN_RULES)}"))
    print(c("dim", f"[*] Blocking     : {'LIVE' if not dry_run else 'dry-run'}"))

    if args.snort:
        watch_snort_alerts(args.snort, engine, args.alert_log)

    elif args.scan:
        print(c("cyan", f"\n[*] Scanning {args.scan}..."))
        n = engine.process_file(args.scan)
        print(c("green", f"[+] {n} alert(s) triggered"))
        for a in engine.alerts:
            engine.print_alert(a)

    elif args.monitor:
        if not os.path.exists(args.monitor):
            print(c("red", f"[!] File not found: {args.monitor}"))
            sys.exit(1)

        print(c("cyan", f"\n[*] Monitoring {args.monitor}. Ctrl+C to stop.\n"))
        print(f"  {'Time':<10} {'Severity':<12} {'Rule':<12} {'Name':<35} {'SRC IP'}")
        print("  " + "─" * 80)

        stop = [False]
        def on_exit(sig, frame): stop[0] = True
        signal.signal(signal.SIGINT, on_exit)

        for line in engine.tail_file(args.monitor):
            if stop[0]: break
            hits = engine.process_line(line)
            for a in hits:
                engine.print_alert(a)
                if args.alert_log:
                    with open(args.alert_log, "a") as f:
                        f.write(json.dumps(a) + "\n")
    else:
        # Default: scan common log files
        log_files = ["/var/log/auth.log", "/var/log/syslog",
                     "/var/log/secure", "/var/log/messages"]
        print(c("cyan", "\n[*] Scanning common log files..."))
        total = 0
        for lf in log_files:
            if os.path.exists(lf):
                n = engine.process_file(lf)
                print(c("dim", f"    {lf}: {n} alert(s)"))
                total += n
        print(c("green" if total == 0 else "yellow",
                f"\n[+] Total: {total} alert(s) across all logs"))
        for a in engine.alerts:
            engine.print_alert(a)

    # Summary
    summary = engine.summary()
    print(c("bold", f"\n[+] Session: {len(engine.alerts)} alert(s), {len(engine.blocker.blocked)} IP(s) blocked"))

    if args.output:
        with open(args.output, "w") as f:
            json.dump(summary, f, indent=2)
        print(c("cyan", f"[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
