#!/usr/bin/env python3
"""
Project #70 — Nmap-based Scanner Integrations
Batch 1: Network & Recon Tools
Wraps nmap with preset scan profiles, parses XML output,
and presents structured results with vuln hints.
"""

import argparse
import subprocess
import json
import sys
import xml.etree.ElementTree as ET
import shutil
from datetime import datetime
from typing import Optional

COLORS = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(color, text): return f"{COLORS.get(color,'')}{text}{COLORS['reset']}"

# ── Scan Profiles ─────────────────────────────────────────────────────────────

PROFILES = {
    "quick": {
        "desc":  "Fast scan of top 100 ports, no OS detection",
        "flags": ["-F", "-T4"]
    },
    "standard": {
        "desc":  "Top 1000 ports, service version detection",
        "flags": ["-sV", "-T4", "--version-intensity", "5"]
    },
    "stealth": {
        "desc":  "SYN scan (requires root), slower, less noisy",
        "flags": ["-sS", "-T2", "-p", "1-1024"]
    },
    "full": {
        "desc":  "All 65535 ports, service + OS detection",
        "flags": ["-sV", "-O", "-p-", "-T4"]
    },
    "udp": {
        "desc":  "UDP scan of common ports (requires root)",
        "flags": ["-sU", "-T4", "--top-ports", "100"]
    },
    "vuln": {
        "desc":  "Run nmap vuln scripts",
        "flags": ["-sV", "--script=vuln", "-T4"]
    },
    "web": {
        "desc":  "Web-focused: HTTP/S ports + web scripts",
        "flags": ["-p", "80,443,8080,8443,8000,8888",
                  "--script=http-headers,http-title,http-methods",
                  "-sV", "-T4"]
    },
}


# ── XML Parser ────────────────────────────────────────────────────────────────

def parse_nmap_xml(xml_path: str) -> dict:
    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except ET.ParseError as e:
        return {"error": f"XML parse error: {e}"}

    result = {
        "command":   root.attrib.get("args", ""),
        "scan_time": root.attrib.get("startstr", ""),
        "hosts":     []
    }

    for host in root.findall("host"):
        state_el = host.find("status")
        if state_el is None or state_el.attrib.get("state") != "up":
            continue

        host_data = {"ip": "", "hostnames": [], "os": [], "ports": [], "scripts": []}

        addr = host.find("address[@addrtype='ipv4']")
        if addr is not None:
            host_data["ip"] = addr.attrib.get("addr", "")

        for hn in host.findall("hostnames/hostname"):
            host_data["hostnames"].append(hn.attrib.get("name", ""))

        for osm in host.findall("os/osmatch"):
            host_data["os"].append({
                "name":     osm.attrib.get("name", ""),
                "accuracy": osm.attrib.get("accuracy", "")
            })

        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.attrib.get("state") not in ("open", "filtered"):
                continue

            service = port.find("service")
            scripts = []
            for sc in port.findall("script"):
                scripts.append({
                    "id":     sc.attrib.get("id", ""),
                    "output": sc.attrib.get("output", "")[:200]
                })

            host_data["ports"].append({
                "port":     int(port.attrib.get("portid", 0)),
                "protocol": port.attrib.get("protocol", "tcp"),
                "state":    state.attrib.get("state", ""),
                "service":  service.attrib.get("name", "") if service is not None else "",
                "product":  service.attrib.get("product", "") if service is not None else "",
                "version":  service.attrib.get("version", "") if service is not None else "",
                "scripts":  scripts
            })

        result["hosts"].append(host_data)

    return result


# ── Risk Hints ────────────────────────────────────────────────────────────────

RISK_PORTS = {
    21:  ("FTP",        "yellow", "Plaintext credentials. Prefer SFTP."),
    23:  ("Telnet",     "red",    "Plaintext protocol. Disable immediately."),
    25:  ("SMTP",       "yellow", "Check if open relay."),
    445: ("SMB",        "red",    "Common ransomware vector. Patch EternalBlue."),
    1433:("MSSQL",      "red",    "DB exposed to network. Restrict access."),
    3306:("MySQL",      "red",    "DB exposed to network. Bind to 127.0.0.1."),
    3389:("RDP",        "red",    "Brute-force target. Enable NLA."),
    5900:("VNC",        "red",    "Weak auth common. Use SSH tunnel instead."),
    6379:("Redis",      "red",    "Often unauthenticated. Bind to localhost."),
    9200:("Elasticsearch","red",  "Often unauthenticated. Restrict access."),
    27017:("MongoDB",   "red",    "Often unauthenticated. Enable auth."),
}

def risk_hints(ports: list) -> list:
    hints = []
    for p in ports:
        if p["port"] in RISK_PORTS:
            name, level, msg = RISK_PORTS[p["port"]]
            hints.append((level, f"Port {p['port']} ({name}): {msg}"))
    return hints


# ── Print Results ─────────────────────────────────────────────────────────────

def print_results(data: dict):
    if "error" in data:
        print(c("red", f"[!] {data['error']}"))
        return

    print(c("dim", f"\n[*] Command : {data['command']}"))
    print(c("dim", f"[*] Scanned : {data['scan_time']}\n"))

    for host in data["hosts"]:
        ip  = host["ip"]
        hns = ", ".join(host["hostnames"]) if host["hostnames"] else "N/A"
        print(c("bold", f"┌── Host: {ip}  ({hns})"))

        if host["os"]:
            os_name = host["os"][0]["name"]
            acc     = host["os"][0]["accuracy"]
            print(f"│  OS: {c('yellow', os_name)} ({acc}% accuracy)")

        print(f"│\n│  {'PORT':<8} {'STATE':<10} {'SERVICE':<16} {'PRODUCT/VERSION'}")
        print(f"│  {'─'*55}")

        for p in host["ports"]:
            port_str = f"{p['port']}/{p['protocol']}"
            version  = f"{p['product']} {p['version']}".strip()
            state_str = c("green", p["state"]) if p["state"] == "open" else c("yellow", p["state"])
            print(f"│  {port_str:<8} {state_str:<19} {p['service']:<16} {c('dim', version)}")

            for script in p["scripts"]:
                output_lines = script["output"].split("\n")
                print(f"│    {c('cyan', script['id'])}: {output_lines[0]}")

        hints = risk_hints(host["ports"])
        if hints:
            print(f"│\n│  {c('bold','Security Hints:')}")
            for level, msg in hints:
                icon = "⚠" if level == "yellow" else "✖"
                print(f"│    {c(level, icon+' '+msg)}")

        open_count = sum(1 for p in host["ports"] if p["state"] == "open")
        print(f"│\n└── {c('green', str(open_count))} open port(s) found\n")


def main():
    parser = argparse.ArgumentParser(
        description="Nmap Scanner — Batch 1 Project #70",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Profiles: {', '.join(PROFILES.keys())}

Examples:
  python nmap_scanner.py 192.168.1.1
  python nmap_scanner.py 192.168.1.0/24 --profile full
  python nmap_scanner.py example.com --profile web
  python nmap_scanner.py 10.0.0.1 --flags "-p 80,443 -sV"
  python nmap_scanner.py --list-profiles
        """
    )
    parser.add_argument("target", nargs="?", help="Target IP, hostname, or CIDR range")
    parser.add_argument("--profile", choices=list(PROFILES.keys()),
                        default="standard", help="Scan profile [default: standard]")
    parser.add_argument("--flags", help="Custom nmap flags (overrides profile)")
    parser.add_argument("-o", "--output", help="Save results to JSON")
    parser.add_argument("--list-profiles", action="store_true")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║       Nmap Scanner Integration       ║
║     Batch 1 — Network & Recon        ║
╚══════════════════════════════════════╝"""))

    if args.list_profiles:
        print(c("bold", "\nAvailable Scan Profiles:\n"))
        for name, prof in PROFILES.items():
            flags_str = " ".join(prof["flags"])
            print(f"  {c('cyan', name):<16} {prof['desc']}")
            print(c("dim", f"               Flags: {flags_str}\n"))
        return

    if not args.target:
        parser.print_help()
        return

    if not shutil.which("nmap"):
        print(c("red", "[!] nmap not found in PATH. Install nmap first."))
        print(c("dim", "    Ubuntu/Debian: sudo apt install nmap"))
        print(c("dim", "    macOS:         brew install nmap"))
        sys.exit(1)

    profile = PROFILES[args.profile]
    xml_out = f"/tmp/nmap_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xml"

    if args.flags:
        extra_flags = args.flags.split()
    else:
        extra_flags = profile["flags"]

    cmd = ["nmap"] + extra_flags + ["-oX", xml_out, args.target]

    print(c("bold", f"\n[*] Target   : {args.target}"))
    print(c("dim",  f"[*] Profile  : {args.profile} — {profile['desc']}"))
    print(c("dim",  f"[*] Command  : {' '.join(cmd)}\n"))

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0 and "requires root" in proc.stderr.lower():
            print(c("yellow", f"[!] This profile requires root. Try: sudo python {sys.argv[0]} ..."))
    except KeyboardInterrupt:
        print(c("yellow", "\n[!] Scan interrupted"))
        sys.exit(0)

    import os
    if not os.path.exists(xml_out):
        print(c("red", "[!] No XML output generated. Check nmap installation."))
        sys.exit(1)

    data = parse_nmap_xml(xml_out)
    print_results(data)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(data, f, indent=2)
        print(c("cyan", f"[*] Results saved to {args.output}"))


if __name__ == "__main__":
    main()
