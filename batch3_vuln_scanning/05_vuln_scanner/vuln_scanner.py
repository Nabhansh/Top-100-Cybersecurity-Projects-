#!/usr/bin/env python3
"""
Project #05 — Simple Vulnerability Scanner
Batch 3: Vulnerability Scanning & Analysis
Checks installed software versions against CVE feeds.
Supports dpkg, rpm, pip, npm, and manual version checks.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
import urllib.error
from collections import defaultdict
from datetime import datetime
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

UA = "VulnScanner/1.0"

# ── Known vulnerable versions (offline baseline) ──────────────────────────────
# Format: package_name → [(version_prefix, cve_id, severity, description)]
OFFLINE_CVE_DB = {
    "openssl": [
        ("1.0.1",  "CVE-2014-0160", "CRITICAL", "Heartbleed - memory disclosure"),
        ("1.0.2",  "CVE-2016-0800", "HIGH",     "DROWN attack - SSLv2"),
        ("3.0.0",  "CVE-2022-0778", "HIGH",     "Infinite loop in BN_mod_sqrt"),
        ("3.0.4",  "CVE-2022-2274", "CRITICAL", "Heap memory corruption"),
    ],
    "openssh": [
        ("7.2",    "CVE-2016-0777", "MEDIUM",   "Roaming feature info leak"),
        ("8.5",    "CVE-2021-41617","MEDIUM",   "Privilege escalation"),
    ],
    "bash": [
        ("4.3",    "CVE-2014-6271", "CRITICAL", "Shellshock - env variable injection"),
    ],
    "apache2": [
        ("2.4.49", "CVE-2021-41773","CRITICAL", "Path traversal + RCE"),
        ("2.4.50", "CVE-2021-42013","CRITICAL", "Path traversal bypass"),
        ("2.4.51", "CVE-2021-44790","HIGH",     "mod_lua heap overflow"),
    ],
    "nginx": [
        ("1.20.0", "CVE-2021-23017","HIGH",     "Off-by-one in resolver"),
    ],
    "python3": [
        ("3.9.0",  "CVE-2021-3177", "CRITICAL", "Buffer overflow in ctypes"),
    ],
    "sudo": [
        ("1.9.5",  "CVE-2021-3156", "CRITICAL", "Baron Samedit heap overflow"),
        ("1.8.31", "CVE-2021-3156", "CRITICAL", "Baron Samedit"),
    ],
    "log4j2": [
        ("2.14.1", "CVE-2021-44228","CRITICAL", "Log4Shell - JNDI RCE"),
        ("2.15.0", "CVE-2021-45046","CRITICAL", "Log4Shell bypass"),
    ],
    "curl": [
        ("7.77.0", "CVE-2021-22925","MEDIUM",   "TELNET stack contents disclosure"),
    ],
    "exim": [
        ("4.87",   "CVE-2019-10149","CRITICAL", "Remote code execution"),
    ],
    "php": [
        ("7.4.0",  "CVE-2021-21703","HIGH",     "Local privilege escalation"),
        ("8.0.0",  "CVE-2021-21705","MEDIUM",   "SSRF in SoapClient"),
    ],
    "mysql": [
        ("5.7.35", "CVE-2021-35604","HIGH",     "InnoDB privilege escalation"),
    ],
    "postgresql": [
        ("13.4",   "CVE-2021-3677", "MEDIUM",   "Memory disclosure"),
    ],
    "redis": [
        ("6.2.5",  "CVE-2021-32761","HIGH",     "Integer overflow in GETDEL"),
    ],
    "docker": [
        ("20.10.8","CVE-2021-41089","MEDIUM",   "Container escape via cp"),
    ],
    "kernel": [
        ("5.10",   "CVE-2022-0847", "HIGH",     "Dirty Pipe - write any file"),
        ("5.8",    "CVE-2021-3493", "HIGH",     "OverlayFS privilege escalation"),
    ],
}

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEV_COLOR = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim","INFO":"dim"}


# ── Package collectors ────────────────────────────────────────────────────────

def get_dpkg_packages() -> dict[str, str]:
    pkgs = {}
    try:
        out = subprocess.check_output(
            ["dpkg-query", "-W", "-f", "${Package}\t${Version}\n"],
            text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 2:
                pkgs[parts[0].lower()] = parts[1].split("+")[0].split("~")[0]
    except (FileNotFoundError, subprocess.CalledProcessError):
        pass
    return pkgs


def get_rpm_packages() -> dict[str, str]:
    pkgs = {}
    try:
        out = subprocess.check_output(
            ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\n"],
            text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 2:
                pkgs[parts[0].lower()] = parts[1]
    except (FileNotFoundError, subprocess.CalledProcessError):
        pass
    return pkgs


def get_pip_packages() -> dict[str, str]:
    pkgs = {}
    try:
        out = subprocess.check_output(
            [sys.executable, "-m", "pip", "list", "--format=json"],
            text=True, stderr=subprocess.DEVNULL)
        data = json.loads(out)
        for p in data:
            pkgs[p["name"].lower()] = p["version"]
    except Exception:
        pass
    return pkgs


def get_npm_packages() -> dict[str, str]:
    pkgs = {}
    try:
        out = subprocess.check_output(
            ["npm", "list", "-g", "--json", "--depth=0"],
            text=True, stderr=subprocess.DEVNULL)
        data = json.loads(out)
        deps = data.get("dependencies", {})
        for name, info in deps.items():
            pkgs[name.lower()] = info.get("version", "").lstrip("^~")
    except Exception:
        pass
    return pkgs


def get_kernel_version() -> str:
    try:
        return subprocess.check_output(
            ["uname", "-r"], text=True).strip().split("-")[0]
    except Exception:
        return ""


def get_command_versions() -> dict[str, str]:
    """Quick version probes for common tools."""
    cmds = {
        "openssl": ["openssl", "version"],
        "curl":    ["curl", "--version"],
        "bash":    ["bash", "--version"],
        "php":     ["php", "--version"],
        "nginx":   ["nginx", "-v"],
        "python3": [sys.executable, "--version"],
    }
    result = {}
    for name, cmd in cmds.items():
        try:
            out = subprocess.check_output(
                cmd, text=True, stderr=subprocess.STDOUT,
                timeout=3).split("\n")[0]
            m = re.search(r"(\d+\.\d+\.?\d*)", out)
            if m:
                result[name] = m.group(1)
        except Exception:
            pass
    return result


# ── CVE lookup (NVD API, free) ────────────────────────────────────────────────

def query_nvd(package: str, version: str, max_results: int = 5) -> list[dict]:
    """Query NVD CVE API for a package/version combo."""
    results = []
    try:
        keyword = f"{package} {version}"
        url = (f"https://services.nvd.nist.gov/rest/json/cves/2.0"
               f"?keywordSearch={urllib.parse.quote(keyword)}"
               f"&resultsPerPage={max_results}")
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read())
        for item in data.get("vulnerabilities", []):
            cve  = item.get("cve", {})
            cve_id = cve.get("id", "")
            desc = next((d["value"] for d in cve.get("descriptions", [])
                         if d["lang"] == "en"), "")[:200]
            metrics = cve.get("metrics", {})
            sev = "MEDIUM"
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if key in metrics:
                    sev = metrics[key][0]["cvssData"].get(
                        "baseSeverity", metrics[key][0]["cvssData"].get(
                        "accessVector", "MEDIUM")).upper()
                    break
            results.append({"cve": cve_id, "severity": sev, "description": desc})
    except Exception:
        pass
    return results


# ── Matching ──────────────────────────────────────────────────────────────────

def version_tuple(v: str) -> tuple:
    try:
        return tuple(int(x) for x in re.findall(r"\d+", v)[:4])
    except Exception:
        return (0,)


def check_offline(name: str, version: str) -> list[dict]:
    findings = []
    entries  = OFFLINE_CVE_DB.get(name, [])
    # Also try common aliases
    aliases  = {
        "apache2": "apache2", "httpd": "apache2",
        "linux-image": "kernel", "linux": "kernel",
        "python3.9": "python3", "python3.10": "python3",
    }
    entries += OFFLINE_CVE_DB.get(aliases.get(name, ""), [])

    for vuln_ver, cve_id, severity, desc in entries:
        v_parts = version_tuple(version)
        b_parts = version_tuple(vuln_ver)
        # Flag if installed version starts with the vuln prefix
        if v_parts[:len(b_parts)] == b_parts:
            findings.append({
                "cve": cve_id, "severity": severity,
                "description": desc, "source": "offline_db"
            })
    return findings


# ── Reporter ──────────────────────────────────────────────────────────────────

def print_findings(findings: list[dict], package: str, version: str):
    for f in findings:
        sev = f["severity"]
        col = SEV_COLOR.get(sev, "dim")
        print(f"    {c(col, f'[{sev}]'):<22} {f['cve']:<20} {f['description'][:60]}")


def run_scan(packages: dict[str, str], use_nvd: bool, verbose: bool) -> list[dict]:
    all_findings = []
    vuln_pkgs    = 0

    print(c("dim", f"\n[*] Scanning {len(packages)} packages...\n"))
    print(f"  {'Package':<24} {'Version':<14} {'Status'}")
    print("  " + "─" * 60)

    for name, version in sorted(packages.items()):
        findings = check_offline(name, version)

        if use_nvd and not findings:
            findings = query_nvd(name, version)

        if findings:
            vuln_pkgs += 1
            max_sev  = max(findings, key=lambda x: SEVERITY_ORDER.get(x["severity"], 0))
            sev_col  = SEV_COLOR.get(max_sev["severity"], "dim")
            print(f"  {c('bold', name):<34} {version:<14} "
                  f"{c(sev_col, f'VULNERABLE ({len(findings)} CVE)')} ")
            if verbose:
                print_findings(findings, name, version)
            for f in findings:
                f["package"] = name
                f["version"] = version
            all_findings.extend(findings)
        elif verbose:
            print(f"  {name:<24} {version:<14} {c('green','✓ OK')}")

    return all_findings, vuln_pkgs


def main():
    parser = argparse.ArgumentParser(
        description="Vulnerability Scanner — Batch 3 Project #05",
        epilog="""
Examples:
  python vuln_scanner.py
  python vuln_scanner.py --sources dpkg pip
  python vuln_scanner.py --package openssl:1.0.1f
  python vuln_scanner.py --nvd --verbose -o report.json
        """
    )
    parser.add_argument("--sources", nargs="+",
                        choices=["dpkg","rpm","pip","npm","cmd","kernel"],
                        default=["dpkg","rpm","pip","cmd","kernel"],
                        help="Package sources to scan")
    parser.add_argument("--package", nargs="+", metavar="NAME:VERSION",
                        help="Manual package list (e.g. openssl:1.0.1)")
    parser.add_argument("--nvd",     action="store_true",
                        help="Query NVD API for unknown packages")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("-o","--output", help="Save report to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║     Simple Vulnerability Scanner     ║
║  Batch 3 — Vulnerability Scanning    ║
╚══════════════════════════════════════╝"""))

    packages: dict[str, str] = {}

    if args.package:
        for entry in args.package:
            if ":" in entry:
                n, v = entry.split(":", 1)
                packages[n.lower()] = v
        print(c("dim", f"[*] Manual packages: {len(packages)}"))
    else:
        if "dpkg" in args.sources:
            p = get_dpkg_packages()
            packages.update(p)
            print(c("dim", f"[*] dpkg packages: {len(p)}"))
        if "rpm" in args.sources:
            p = get_rpm_packages()
            packages.update(p)
            if p: print(c("dim", f"[*] rpm packages: {len(p)}"))
        if "pip" in args.sources:
            p = get_pip_packages()
            packages.update({f"py:{k}": v for k, v in p.items()})
            if p: print(c("dim", f"[*] pip packages: {len(p)}"))
        if "npm" in args.sources:
            p = get_npm_packages()
            packages.update({f"npm:{k}": v for k, v in p.items()})
            if p: print(c("dim", f"[*] npm packages: {len(p)}"))
        if "cmd" in args.sources:
            p = get_command_versions()
            packages.update(p)
            if p: print(c("dim", f"[*] command probes: {list(p.keys())}"))
        if "kernel" in args.sources:
            kv = get_kernel_version()
            if kv:
                packages["kernel"] = kv
                print(c("dim", f"[*] kernel: {kv}"))

    if not packages:
        print(c("yellow", "\n[!] No packages found."))
        sys.exit(0)

    findings, vuln_pkgs = run_scan(packages, args.nvd, args.verbose)

    # Summary
    by_sev = defaultdict(list)
    for f in findings:
        by_sev[f["severity"]].append(f)

    print(c("bold", f"\n══ Summary ══════════════════════════════════"))
    print(f"  Packages scanned    : {len(packages)}")
    print(f"  Vulnerable packages : {vuln_pkgs}")
    print(f"  Total CVEs found    : {len(findings)}")
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        if by_sev[sev]:
            col = SEV_COLOR[sev]
            print(f"  {c(col,sev):<22} {len(by_sev[sev])} CVE(s)")

    if not findings:
        print(c("green", "\n  ✓ No known vulnerabilities detected"))

    if args.output:
        report = {
            "scan_time": datetime.now().isoformat(),
            "packages_scanned": len(packages),
            "vulnerable": vuln_pkgs,
            "findings": findings,
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))


if __name__ == "__main__":
    import urllib.parse
    main()
