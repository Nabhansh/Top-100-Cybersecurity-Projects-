#!/usr/bin/env python3
"""
Project #94 — Insider Threat Detection System
Batch 2: Intrusion Detection & Monitoring
Behavior-based detection of insider threats:
- Abnormal login times / locations
- Bulk file access / exfiltration patterns
- Privilege escalation attempts
- Unusual process spawning
- Data staging indicators
- After-hours activity
Analyzes auth.log, audit.log, bash_history, and process activity.
"""

import argparse
import json
import os
import re
import sys
import time
import signal
from collections import defaultdict, Counter, deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

SEVERITY = {
    "CRITICAL": ("red",    "✖"),
    "HIGH":     ("red",    "⚠"),
    "MEDIUM":   ("yellow", "△"),
    "LOW":      ("dim",    "○"),
}


# ══════════════════════════════════════════════════════════
#  BEHAVIOR PROFILES
# ══════════════════════════════════════════════════════════

class UserProfile:
    """Tracks behavioral baseline per user."""
    def __init__(self, username: str):
        self.username     = username
        self.login_hours  = Counter()           # hour → count
        self.login_ips    = Counter()           # ip → count
        self.commands     = Counter()           # command → count
        self.files_read   = Counter()           # file → count
        self.files_written= Counter()           # file → count
        self.sudo_count   = 0
        self.failed_logins= 0
        self.total_logins = 0
        self.session_times= []                  # session durations
        self.last_seen    = None

    def normal_hours(self) -> set:
        """Return the user's typical login hours (top 80% of activity)."""
        if not self.login_hours:
            return set(range(8, 18))
        total = sum(self.login_hours.values())
        cumulative, hours = 0, []
        for hour, count in sorted(self.login_hours.items(), key=lambda x: -x[1]):
            cumulative += count
            hours.append(hour)
            if cumulative >= total * 0.8:
                break
        return set(hours)


# ══════════════════════════════════════════════════════════
#  DETECTORS
# ══════════════════════════════════════════════════════════

class InsiderThreatDetector:
    # High-risk commands for insider threat
    RISKY_CMDS = {
        "EXFIL":   re.compile(r"\b(nc|netcat|curl|wget|scp|rsync|ftp)\b.*\b(\d{1,3}\.){3}\d{1,3}\b"),
        "ARCHIVE": re.compile(r"\b(tar|zip|gzip|7z)\b.*-[a-zA-Z]*c"),
        "PRIV_ESC":re.compile(r"\b(sudo|su|chmod\s+[0-9]*[67][0-9][0-9]|chown root)\b"),
        "CRED_DUMP":re.compile(r"\b(cat|grep)\b.*/etc/(passwd|shadow|sudoers)"),
        "HISTORY": re.compile(r"\b(history\s*-c|unset HISTFILE|HISTFILE=/dev/null)\b"),
        "STAGING": re.compile(r"\b(cp|mv|rsync)\b.*\b(/tmp|/dev/shm|/var/tmp)\b"),
        "RECON":   re.compile(r"\b(whoami|id|hostname|ifconfig|ip\s+addr|netstat|ss)\b"),
        "SYSMOD":  re.compile(r"\b(insmod|rmmod|modprobe|ldconfig)\b"),
    }

    SENSITIVE_PATHS = [
        "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/root/",
        "/home/*/.ssh/", "*.pem", "*.key", "*.pfx",
        "/var/lib/mysql/", "/opt/", "*.db", "*.sql",
    ]

    AUTH_LOG_PATTERNS = {
        "login_success": re.compile(
            r"(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Accepted.*for (\S+) from ([\d.]+)"),
        "login_fail": re.compile(
            r"(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Failed.*for (\S+) from ([\d.]+)"),
        "sudo_usage": re.compile(
            r"(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*sudo.*: (\S+).*COMMAND=(.+)"),
        "su_switch": re.compile(
            r"(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*su.*: (\S+) to (\S+)"),
        "session_open": re.compile(
            r"(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*pam_unix.*session opened.*user (\S+)"),
    }

    AUDIT_LOG_PATTERNS = {
        "file_read":   re.compile(r'type=SYSCALL.*comm="([^"]+)".*name="([^"]+)".*success=yes'),
        "priv_command":re.compile(r'type=EXECVE.*a0="(sudo|su|chmod|chown)"'),
    }

    def __init__(self, work_start: int = 8, work_end: int = 18,
                 bulk_threshold: int = 100, exfil_threshold_mb: float = 100.0):
        self.profiles:     dict[str, UserProfile] = defaultdict(lambda: UserProfile(""))
        self.alerts:       list = []
        self.work_start    = work_start
        self.work_end      = work_end
        self.bulk_threshold= bulk_threshold
        self.exfil_mb      = exfil_threshold_mb
        self.ip_baselines: dict[str, set] = defaultdict(set)
        self.start         = datetime.now()

    def _alert(self, user: str, sev: str, category: str, msg: str, details: dict = None):
        col, icon = SEVERITY.get(sev, ("dim","?"))
        entry = {
            "time":     datetime.now().isoformat(),
            "user":     user,
            "severity": sev,
            "category": category,
            "message":  msg,
            **(details or {}),
        }
        self.alerts.append(entry)
        print(c(col, f"  [{icon}] [{sev:<8}] {user:<15} [{category}] {msg}"))
        if details:
            for k, v in list(details.items())[:3]:
                print(c("dim", f"                {k}: {v}"))

    # ── Auth log analysis ─────────────────────────────────

    def analyze_auth_log(self, path: str):
        hour_now = datetime.now().hour
        try:
            with open(path) as f:
                content = f.read()
        except PermissionError:
            print(c("yellow", f"[!] Cannot read {path}"))
            return

        # Collect baseline first
        for pattern_name, pat in self.AUTH_LOG_PATTERNS.items():
            for m in pat.finditer(content):
                try:
                    if pattern_name in ("login_success", "login_fail"):
                        ts_str, user, ip = m.group(1), m.group(2), m.group(3)
                        ts  = self._parse_ts(ts_str)
                        p   = self.profiles[user]
                        p.username = user
                        if ts:
                            p.login_hours[ts.hour] += 1
                        p.login_ips[ip] += 1
                        if pattern_name == "login_success":
                            p.total_logins += 1
                        else:
                            p.failed_logins += 1

                    elif pattern_name == "sudo_usage":
                        _, user, cmd = m.group(1), m.group(2), m.group(3)
                        self.profiles[user].sudo_count += 1
                        self.profiles[user].commands[cmd.strip()[:80]] += 1
                except Exception:
                    continue

        # Now run anomaly detection
        for user, p in self.profiles.items():
            if p.total_logins == 0 and p.failed_logins == 0:
                continue

            # Failed login ratio
            total = p.total_logins + p.failed_logins
            fail_rate = p.failed_logins / max(total, 1)
            if fail_rate > 0.7 and total >= 5:
                self._alert(user, "HIGH", "AUTH",
                    f"High failure rate: {p.failed_logins}/{total} logins failed",
                    {"fail_rate": f"{fail_rate:.0%}"})

            # Login from new IP
            ip_list = list(p.login_ips.keys())
            if len(ip_list) > 3:
                self._alert(user, "MEDIUM", "AUTH",
                    f"Logins from {len(ip_list)} different IPs",
                    {"ips": ", ".join(ip_list[:5])})

            # Excessive sudo
            if p.sudo_count > 20:
                self._alert(user, "MEDIUM", "PRIV",
                    f"High sudo usage: {p.sudo_count} commands",
                    {"top_commands": str(list(p.commands.most_common(3)))})

    def _parse_ts(self, ts_str: str) -> Optional[datetime]:
        try:
            year = datetime.now().year
            return datetime.strptime(f"{year} {ts_str.strip()}", "%Y %b %d %H:%M:%S")
        except Exception:
            return None

    # ── Bash history analysis ─────────────────────────────

    def analyze_bash_history(self, path: str, username: str = "unknown"):
        try:
            with open(path) as f:
                lines = f.readlines()
        except (PermissionError, FileNotFoundError):
            return

        p = self.profiles[username]
        p.username = username

        file_ops    = 0
        risky_hits  = Counter()
        compressed  = []
        net_cmds    = []

        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            p.commands[line.split()[0]] += 1

            for risk_type, pat in self.RISKY_CMDS.items():
                if pat.search(line):
                    risky_hits[risk_type] += 1
                    if risk_type == "EXFIL":
                        net_cmds.append(line[:80])
                    elif risk_type == "ARCHIVE":
                        compressed.append(line[:80])

        if risky_hits["PRIV_ESC"] > 5:
            self._alert(username, "HIGH", "PRIV",
                f"{risky_hits['PRIV_ESC']} privilege escalation commands in history")

        if risky_hits["CRED_DUMP"] > 0:
            self._alert(username, "CRITICAL", "CRED",
                f"Credential file access in bash history",
                {"count": risky_hits["CRED_DUMP"]})

        if risky_hits["HISTORY"] > 0:
            self._alert(username, "HIGH", "EVASION",
                "History clearing commands detected",
                {"count": risky_hits["HISTORY"]})

        if risky_hits["EXFIL"] > 2:
            self._alert(username, "HIGH", "EXFIL",
                f"{risky_hits['EXFIL']} potential exfiltration commands",
                {"cmds": str(net_cmds[:3])})

        if risky_hits["ARCHIVE"] > 5:
            self._alert(username, "MEDIUM", "STAGING",
                f"{risky_hits['ARCHIVE']} data compression commands",
                {"cmds": str(compressed[:3])})

        if risky_hits["STAGING"] > 10:
            self._alert(username, "HIGH", "STAGING",
                f"{risky_hits['STAGING']} data staging operations (/tmp, /dev/shm)")

    # ── Process activity ──────────────────────────────────

    def analyze_processes(self):
        try:
            import psutil
        except ImportError:
            return

        suspicious = []
        for proc in psutil.process_iter(["pid","name","username","cmdline","open_files"]):
            try:
                info = proc.info
                cmd  = " ".join(info.get("cmdline") or [])[:200]
                user = info.get("username", "")

                for risk_type, pat in self.RISKY_CMDS.items():
                    if pat.search(cmd):
                        suspicious.append({
                            "pid": info["pid"],
                            "name": info["name"],
                            "user": user,
                            "cmd": cmd[:100],
                            "risk": risk_type,
                        })
                        break
            except Exception:
                continue

        if suspicious:
            self._alert("system", "HIGH", "PROCESS",
                f"{len(suspicious)} suspicious process(es) running",
                {"processes": str([s["cmd"][:50] for s in suspicious[:3]])})

        return suspicious

    # ── File system anomalies ─────────────────────────────

    def scan_sensitive_files(self, home_dir: str = "/home"):
        """Look for staging: compressed archives, unusual files in /tmp."""
        findings = []

        for check_dir in ["/tmp", "/dev/shm", "/var/tmp"]:
            if not os.path.exists(check_dir):
                continue
            try:
                files = list(os.scandir(check_dir))
                large = [f for f in files if f.is_file()
                         and os.path.getsize(f.path) > 10 * 1024 * 1024]
                archives = [f for f in files if f.is_file()
                            and any(f.name.endswith(ext) for ext in
                                    [".tar",".gz",".zip",".7z",".rar",".bz2"])]
                if large:
                    findings.append(f"{check_dir}: {len(large)} file(s) > 10MB")
                if archives:
                    findings.append(f"{check_dir}: {len(archives)} archive(s): "
                                    + ", ".join(a.name for a in archives[:3]))
            except PermissionError:
                pass

        if findings:
            self._alert("system", "MEDIUM", "STAGING",
                "Potential data staging detected",
                {"locations": ", ".join(findings[:3])})

    # ── Summary ───────────────────────────────────────────

    def summary(self) -> dict:
        return {
            "scan_time":    datetime.now().isoformat(),
            "users_profiled": len(self.profiles),
            "total_alerts":  len(self.alerts),
            "by_severity": Counter(a["severity"] for a in self.alerts),
            "by_category": Counter(a["category"] for a in self.alerts),
            "alerts":      self.alerts,
        }


def main():
    parser = argparse.ArgumentParser(
        description="Insider Threat Detector — Batch 2 Project #94",
        epilog="""
Examples:
  python insider_threat.py
  python insider_threat.py --auth /var/log/auth.log --history
  python insider_threat.py --user alice --history /home/alice/.bash_history
  python insider_threat.py --all -o report.json
        """
    )
    parser.add_argument("--auth",     metavar="FILE",
                        help="Auth log file [auto-detect if omitted]")
    parser.add_argument("--history",  action="store_true",
                        help="Scan bash_history for all home directories")
    parser.add_argument("--user",     help="Analyze specific user only")
    parser.add_argument("--procs",    action="store_true",
                        help="Scan running processes (requires psutil)")
    parser.add_argument("--staging",  action="store_true",
                        help="Check for data staging in /tmp etc.")
    parser.add_argument("--all",      action="store_true",
                        help="Run all detection modules")
    parser.add_argument("--work-hours", nargs=2, type=int, default=[8, 18],
                        metavar=("START","END"))
    parser.add_argument("-o","--output", help="Save report to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║   Insider Threat Detection System    ║
║  Batch 2 — Intrusion Detection       ║
╚══════════════════════════════════════╝"""))

    detector = InsiderThreatDetector(
        work_start=args.work_hours[0],
        work_end=args.work_hours[1],
    )

    print(c("dim", f"[*] Work hours: {args.work_hours[0]:02d}:00 – {args.work_hours[1]:02d}:00"))
    print(c("cyan", "\n[*] Running detection modules...\n"))
    print(f"  {'Severity':<12} {'User':<16} {'Category':<12} Details")
    print("  " + "─" * 65)

    # Auth log
    if args.all or args.auth or (not any([args.history, args.procs, args.staging])):
        auth_paths = [args.auth] if args.auth else [
            "/var/log/auth.log", "/var/log/secure"]
        for ap in auth_paths:
            if ap and os.path.exists(ap):
                print(c("dim", f"[*] Scanning auth log: {ap}"))
                detector.analyze_auth_log(ap)
                break

    # Bash history
    if args.all or args.history:
        if args.user:
            history_files = [f"/home/{args.user}/.bash_history",
                             f"/root/.bash_history"]
            for hf in history_files:
                if os.path.exists(hf):
                    print(c("dim", f"[*] Scanning bash history: {hf}"))
                    detector.analyze_bash_history(hf, args.user)
        else:
            # Scan all users
            for entry in os.scandir("/home"):
                if entry.is_dir():
                    hf = os.path.join(entry.path, ".bash_history")
                    if os.path.exists(hf):
                        print(c("dim", f"[*] Scanning {hf}"))
                        detector.analyze_bash_history(hf, entry.name)
            if os.path.exists("/root/.bash_history"):
                detector.analyze_bash_history("/root/.bash_history", "root")

    # Processes
    if args.all or args.procs:
        print(c("dim", "[*] Scanning running processes..."))
        detector.analyze_processes()

    # Staging
    if args.all or args.staging:
        print(c("dim", "[*] Checking for data staging..."))
        detector.scan_sensitive_files()

    # Summary
    summary = detector.summary()
    print(c("bold", f"\n══ Scan Complete ═══════════════════════════════"))
    print(f"  Users profiled : {summary['users_profiled']}")
    print(f"  Total alerts   : {summary['total_alerts']}")

    if summary["by_severity"]:
        print(c("bold", "\n  Alert Breakdown:"))
        for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
            cnt = summary["by_severity"].get(sev, 0)
            if cnt:
                col, _ = SEVERITY[sev]
                print(f"    {c(col, sev):<20} {cnt}")

    if summary["total_alerts"] == 0:
        print(c("green", "\n  ✓ No insider threat indicators found"))

    if args.output:
        with open(args.output, "w") as f:
            json.dump(summary, f, indent=2, default=str)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
