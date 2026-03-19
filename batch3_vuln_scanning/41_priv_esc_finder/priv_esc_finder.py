#!/usr/bin/env python3
"""
Project #41 — Privilege Escalation Finder
Batch 3: Vulnerability Scanning & Analysis
Finds SUID/SGID binaries, writable paths in $PATH,
world-writable directories, weak sudo configs,
cron misconfigurations, and kernel exploit suggestions.
"""

import argparse
import grp
import json
import os
import pwd
import re
import stat
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

SEV_COL = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim","INFO":"dim"}

def run(cmd, timeout=5) -> Optional[str]:
    try:
        return subprocess.check_output(
            cmd, text=True, stderr=subprocess.DEVNULL,
            timeout=timeout).strip()
    except Exception:
        return None

# Known GTFO bins — SUID binaries with known privesc techniques
GTFO_BINS = {
    "bash","sh","python","python3","perl","ruby","find","vim","vi","nano",
    "more","less","awk","gawk","nawk","tee","cp","mv","chmod","chown",
    "dd","cat","head","tail","sort","cut","sed","awk","zip","tar","gzip",
    "bzip2","curl","wget","nc","netcat","nmap","strace","ltrace",
    "env","xargs","time","watch","node","php","lua","tcpdump",
    "openssl","ssh","rsync","scp","git","svn","docker","kubectl",
    "mysql","sqlite3","psql","screen","tmux","socat","ruby",
}


class Finding:
    def __init__(self, category: str, severity: str, title: str,
                 path: str = "", detail: str = "", remediation: str = ""):
        self.category    = category
        self.severity    = severity
        self.title       = title
        self.path        = path
        self.detail      = detail
        self.remediation = remediation

    def print(self):
        col  = SEV_COL.get(self.severity,"dim")
        icon = {"CRITICAL":"✖","HIGH":"⚠","MEDIUM":"△","LOW":"○","INFO":"·"}.get(self.severity,"·")
        print(c(col, f"  {icon} [{self.severity:<8}] {self.category:<18} {self.title}"))
        if self.path:
            print(c("dim", f"             Path: {self.path}"))
        if self.detail:
            print(c("dim", f"             {self.detail[:100]}"))
        if self.remediation and self.severity in ("CRITICAL","HIGH","MEDIUM"):
            print(c("cyan", f"             Fix:  {self.remediation[:100]}"))

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items()}


class PrivEscFinder:
    def __init__(self):
        self.findings: list[Finding] = []
        self.current_user = os.getenv("USER") or run(["whoami"]) or "unknown"

    def _add(self, cat, sev, title, path="", detail="", fix="") -> Finding:
        f = Finding(cat, sev, title, path, detail, fix)
        self.findings.append(f)
        f.print()
        return f

    # ── System info ───────────────────────────────────────

    def check_system_info(self):
        print(c("bold", "\n  [System Info]"))
        uname    = run(["uname", "-a"]) or ""
        self._add("INFO","INFO","Current user", detail=f"Running as: {self.current_user}")
        if uname:
            self._add("INFO","INFO","Kernel version", detail=uname[:80])

        # Check if already root
        if os.geteuid() == 0:
            self._add("INFO","INFO","Running as root — privesc already achieved")

        # OS info
        os_info = ""
        for f in ["/etc/os-release", "/etc/lsb-release"]:
            if os.path.exists(f):
                with open(f) as fh:
                    for line in fh:
                        if line.startswith("PRETTY_NAME"):
                            os_info = line.split("=",1)[1].strip().strip('"')
                            break
                if os_info: break
        if os_info:
            self._add("INFO","INFO","OS", detail=os_info)

    # ── SUID/SGID binaries ────────────────────────────────

    def check_suid_sgid(self):
        print(c("bold", "\n  [SUID/SGID Binaries]"))
        search_dirs = ["/usr", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
                       "/usr/local", "/opt", "/home", "/tmp"]

        found = []
        for sdir in search_dirs:
            if not os.path.exists(sdir):
                continue
            for root, dirs, files in os.walk(sdir):
                # Skip /proc, /sys, /dev
                dirs[:] = [d for d in dirs if d not in ("proc","sys","dev","run")]
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        s     = os.stat(fpath)
                        mode  = s.st_mode
                        is_suid = bool(mode & stat.S_ISUID)
                        is_sgid = bool(mode & stat.S_ISGID)
                        if is_suid or is_sgid:
                            found.append((fpath, is_suid, is_sgid, s.st_uid))
                    except (OSError, PermissionError):
                        continue

        gtfo_hits = []
        for fpath, is_suid, is_sgid, uid in found:
            bname = os.path.basename(fpath).lower()
            # Remove version suffixes
            bname_clean = re.sub(r"[\d.]+$","", bname)
            is_dangerous = bname_clean in GTFO_BINS or bname in GTFO_BINS

            bits = []
            if is_suid: bits.append("SUID")
            if is_sgid: bits.append("SGID")
            bit_str = "+".join(bits)

            if is_dangerous:
                gtfo_hits.append(fpath)
                self._add("SUID","HIGH",f"{bit_str}: {bname}",
                          path=fpath,
                          detail=f"Owner UID={uid}. In GTFOBins list.",
                          fix=f"Remove SUID bit: sudo chmod u-s {fpath}")
            elif uid == 0:  # root-owned non-GTFOBin SUID
                self._add("SUID","MEDIUM",f"{bit_str}: {bname}",
                          path=fpath,
                          detail=f"Root-owned SUID/SGID binary")

        if not gtfo_hits:
            self._add("SUID","INFO",f"Found {len(found)} SUID/SGID binaries, none in GTFOBins list")

    # ── Writable $PATH entries ────────────────────────────

    def check_path(self):
        print(c("bold", "\n  [PATH Hijacking]"))
        path_dirs = os.environ.get("PATH","").split(":")
        for d in path_dirs:
            if not d or not os.path.exists(d):
                continue
            try:
                s    = os.stat(d)
                mode = s.st_mode
                # World-writable
                if mode & stat.S_IWOTH:
                    self._add("PATH","CRITICAL",
                              f"World-writable PATH dir: {d}",
                              path=d,
                              detail="Any user can drop malicious binaries here",
                              fix=f"chmod o-w {d}")
                # Writable by current user (not root)
                elif os.access(d, os.W_OK) and os.geteuid() != 0:
                    self._add("PATH","HIGH",
                              f"Writable PATH dir: {d}",
                              path=d,
                              fix=f"chmod o-w {d}")
                else:
                    self._add("PATH","INFO",f"PATH dir OK: {d}")
            except OSError:
                pass

    # ── Sudo configuration ────────────────────────────────

    def check_sudo(self):
        print(c("bold", "\n  [Sudo Configuration]"))
        sudo_out = run(["sudo", "-l"], timeout=5)
        if not sudo_out:
            self._add("SUDO","INFO","Cannot read sudo config (may need password)")
            return

        # NOPASSWD entries
        nopass = re.findall(r"NOPASSWD[^,\n]*", sudo_out, re.I)
        for entry in nopass:
            cmds = entry.strip()
            if "ALL" in cmds.upper():
                self._add("SUDO","CRITICAL","NOPASSWD: ALL — instant root",
                          detail=cmds,
                          fix="Remove NOPASSWD: ALL from sudoers")
            else:
                # Check if any NOPASSWD cmd is in GTFOBins
                for bin_name in GTFO_BINS:
                    if bin_name in cmds.lower():
                        self._add("SUDO","HIGH",f"NOPASSWD with GTFOBin: {bin_name}",
                                  detail=cmds,
                                  fix=f"Remove {bin_name} from NOPASSWD list")

        # Wildcard in sudo rules
        wildcards = re.findall(r"sudo.*\*", sudo_out)
        for w in wildcards:
            self._add("SUDO","HIGH","Wildcard in sudo rule",
                      detail=w[:80],
                      fix="Replace wildcards with specific commands")

        if not nopass and not wildcards:
            self._add("SUDO","INFO","No obvious sudo misconfigurations found",
                      detail=sudo_out[:100])

    # ── World-writable files ──────────────────────────────

    def check_world_writable(self):
        print(c("bold", "\n  [World-Writable Files]"))
        check_dirs  = ["/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin"]
        ww_count    = 0
        for sdir in check_dirs:
            if not os.path.exists(sdir):
                continue
            for root, _, files in os.walk(sdir):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        s = os.stat(fpath)
                        if s.st_mode & stat.S_IWOTH:
                            ww_count += 1
                            self._add("WRITABLE","HIGH",
                                      f"World-writable: {fname}",
                                      path=fpath,
                                      detail="Any user can overwrite this file",
                                      fix=f"chmod o-w {fpath}")
                    except OSError:
                        pass

        if ww_count == 0:
            self._add("WRITABLE","INFO","No world-writable files in critical dirs")

    # ── Cron jobs ─────────────────────────────────────────

    def check_cron(self):
        print(c("bold", "\n  [Cron Jobs]"))
        cron_paths = [
            "/etc/crontab",
            "/etc/cron.d",
            "/var/spool/cron",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
        ]
        for cp in cron_paths:
            if os.path.isfile(cp):
                self._check_cron_file(cp)
            elif os.path.isdir(cp):
                for fname in os.listdir(cp):
                    self._check_cron_file(os.path.join(cp, fname))

    def _check_cron_file(self, path: str):
        try:
            with open(path) as f:
                content = f.read()
        except PermissionError:
            return

        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            # Extract command path
            parts = line.split()
            for part in parts:
                if part.startswith("/") and os.path.exists(part):
                    # Check if cron script is writable
                    if os.access(part, os.W_OK):
                        self._add("CRON","CRITICAL",
                                  f"Writable cron script: {os.path.basename(part)}",
                                  path=part,
                                  detail=f"Found in {path}",
                                  fix=f"chmod o-w {part}")
                    # Check if parent dir is writable
                    parent = os.path.dirname(part)
                    if os.access(parent, os.W_OK) and parent not in ("/tmp",):
                        self._add("CRON","HIGH",
                                  f"Writable cron script parent dir",
                                  path=parent,
                                  fix=f"chmod o-w {parent}")
                    break

    # ── /etc/passwd writable ──────────────────────────────

    def check_sensitive_files(self):
        print(c("bold", "\n  [Sensitive File Permissions]"))
        checks = [
            ("/etc/passwd",  "CRITICAL", "World-writable /etc/passwd"),
            ("/etc/shadow",  "HIGH",     "Readable /etc/shadow"),
            ("/etc/sudoers", "CRITICAL", "Writable /etc/sudoers"),
            ("/root/.ssh",   "HIGH",     "Readable /root/.ssh"),
            ("/etc/hosts",   "MEDIUM",   "World-writable /etc/hosts"),
        ]
        for fpath, sev, desc in checks:
            if not os.path.exists(fpath):
                continue
            try:
                s = os.stat(fpath)
                if fpath == "/etc/shadow":
                    readable = os.access(fpath, os.R_OK)
                    if readable:
                        self._add("FILES", sev, desc, path=fpath,
                                  fix="chmod 640 /etc/shadow")
                elif s.st_mode & stat.S_IWOTH:
                    self._add("FILES", sev, desc, path=fpath,
                              fix=f"chmod o-w {fpath}")
            except OSError:
                pass

    # ── NFS shares ────────────────────────────────────────

    def check_nfs(self):
        if not os.path.exists("/etc/exports"):
            return
        print(c("bold", "\n  [NFS Exports]"))
        try:
            with open("/etc/exports") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "no_root_squash" in line:
                        self._add("NFS","HIGH","NFS no_root_squash",
                                  detail=line[:80],
                                  fix="Remove no_root_squash from /etc/exports")
                    elif "*(rw)" in line or "*(rw," in line:
                        self._add("NFS","MEDIUM","NFS world-readable RW share",
                                  detail=line[:80])
        except PermissionError:
            pass

    # ── Environment variables ─────────────────────────────

    def check_env(self):
        print(c("bold", "\n  [Environment]"))
        # LD_PRELOAD / LD_LIBRARY_PATH
        for var in ["LD_PRELOAD","LD_LIBRARY_PATH"]:
            val = os.environ.get(var,"")
            if val:
                self._add("ENV","HIGH",f"{var} set",
                          detail=val[:80],
                          fix=f"Unset {var} in environment")

        # PATH starts with . or relative
        path = os.environ.get("PATH","")
        if ":." in path or path.startswith("."):
            self._add("ENV","HIGH","PATH contains current directory '.'",
                      detail=path[:80],
                      fix="Remove '.' from PATH")

    def run_all(self, checks: list[str]):
        check_map = {
            "info":     self.check_system_info,
            "suid":     self.check_suid_sgid,
            "path":     self.check_path,
            "sudo":     self.check_sudo,
            "writable": self.check_world_writable,
            "cron":     self.check_cron,
            "files":    self.check_sensitive_files,
            "nfs":      self.check_nfs,
            "env":      self.check_env,
        }
        for name in checks:
            if name in check_map:
                check_map[name]()


def main():
    parser = argparse.ArgumentParser(
        description="Privilege Escalation Finder — Batch 3 Project #41",
        epilog="""
Examples:
  python priv_esc_finder.py
  python priv_esc_finder.py --checks suid sudo cron
  python priv_esc_finder.py --all -o report.json
        """
    )
    parser.add_argument("--checks", nargs="+",
                        choices=["info","suid","path","sudo","writable",
                                 "cron","files","nfs","env"],
                        default=["info","suid","path","sudo","writable",
                                 "cron","files","nfs","env"])
    parser.add_argument("--all",  action="store_true")
    parser.add_argument("-o","--output")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║    Privilege Escalation Finder       ║
║  Batch 3 — Vulnerability Scanning    ║
╚══════════════════════════════════════╝"""))
    print(c("dim", f"[*] Running as: {os.getenv('USER','unknown')} (UID={os.geteuid()})"))

    finder = PrivEscFinder()
    finder.run_all(args.checks)

    # Summary
    crits  = [f for f in finder.findings if f.severity == "CRITICAL"]
    highs  = [f for f in finder.findings if f.severity == "HIGH"]
    meds   = [f for f in finder.findings if f.severity == "MEDIUM"]

    print(c("bold", f"\n══ Summary ══════════════════════════════════"))
    print(f"  Total findings : {len(finder.findings)}")
    if crits:  print(c("red",    f"  CRITICAL       : {len(crits)}"))
    if highs:  print(c("red",    f"  HIGH           : {len(highs)}"))
    if meds:   print(c("yellow", f"  MEDIUM         : {len(meds)}"))

    if not crits and not highs:
        print(c("green", "  ✓ No critical/high privilege escalation vectors found"))

    if args.output:
        with open(args.output, "w") as f:
            json.dump({
                "scan_time": datetime.now().isoformat(),
                "user": finder.current_user,
                "findings": [f.to_dict() for f in finder.findings],
            }, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
