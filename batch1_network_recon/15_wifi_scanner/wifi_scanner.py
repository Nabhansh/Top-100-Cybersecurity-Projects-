#!/usr/bin/env python3
"""
Project #15 — WiFi Network Scanner
Batch 1: Network & Recon Tools
Lists nearby SSIDs with encryption types, signal strength, channel info.
Requires: Linux (iw/iwlist) or macOS (airport), or scapy for raw scanning.
"""

import argparse
import subprocess
import json
import sys
import re
import os
from datetime import datetime
from typing import Optional

COLORS = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m", "purple": "\033[35m",
}

def c(color: str, text: str) -> str:
    return f"{COLORS.get(color,'')}{text}{COLORS['reset']}"


def detect_platform() -> str:
    if sys.platform == "darwin":
        return "macos"
    elif sys.platform.startswith("linux"):
        return "linux"
    elif sys.platform == "win32":
        return "windows"
    return "unknown"


# ── Linux: parse iwlist scan output ──────────────────────────────────────────

def scan_linux(interface: str) -> list[dict]:
    networks = []
    try:
        result = subprocess.run(
            ["iwlist", interface, "scan"],
            capture_output=True, text=True, timeout=15
        )
        if result.returncode != 0:
            # Try iw
            result = subprocess.run(
                ["iw", "dev", interface, "scan"],
                capture_output=True, text=True, timeout=15
            )
        output = result.stdout

        current = {}
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("Cell") or line.startswith("BSS "):
                if current:
                    networks.append(current)
                bss = re.search(r"(?:Address|BSS)\s*[:\s]+([0-9a-fA-F:]{17})", line)
                current = {"bssid": bss.group(1) if bss else "unknown",
                           "ssid": "", "signal": "", "channel": "",
                           "encryption": "Open", "auth": ""}
            elif "ESSID:" in line:
                m = re.search(r'ESSID:"(.*?)"', line)
                if m:
                    current["ssid"] = m.group(1) or "<hidden>"
            elif "Signal level" in line:
                m = re.search(r"Signal level[=:](-?\d+)", line)
                if m:
                    current["signal"] = int(m.group(1))
            elif "Channel:" in line or "channel" in line.lower():
                m = re.search(r"[Cc]hannel[:\s]+(\d+)", line)
                if m:
                    current["channel"] = int(m.group(1))
            elif "Encryption key:on" in line:
                current["encryption"] = "Encrypted"
            elif "WPA2" in line:
                current["encryption"] = "WPA2"
            elif "WPA" in line and "WPA2" not in current["encryption"]:
                current["encryption"] = "WPA"
            elif "WEP" in line:
                current["encryption"] = "WEP"

        if current:
            networks.append(current)

    except FileNotFoundError:
        print(c("red", "[!] iwlist/iw not found. Install wireless-tools or iw."))
        sys.exit(1)
    except subprocess.TimeoutExpired:
        print(c("yellow", "[!] Scan timed out."))

    return networks


# ── macOS: airport utility ────────────────────────────────────────────────────

def scan_macos() -> list[dict]:
    airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
    if not os.path.exists(airport):
        print(c("red", "[!] airport utility not found on this macOS version."))
        sys.exit(1)

    result = subprocess.run([airport, "-s"], capture_output=True, text=True, timeout=15)
    networks = []
    for line in result.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 7:
            continue
        networks.append({
            "ssid":       parts[0],
            "bssid":      parts[1],
            "signal":     int(parts[2]),
            "channel":    parts[3],
            "encryption": " ".join(parts[6:]) if len(parts) > 6 else "Unknown",
            "auth":       ""
        })
    return networks


# ── Windows: netsh ────────────────────────────────────────────────────────────

def scan_windows() -> list[dict]:
    result = subprocess.run(
        ["netsh", "wlan", "show", "networks", "mode=Bssid"],
        capture_output=True, text=True, timeout=15
    )
    networks = []
    current = {}
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("SSID") and "BSSID" not in line:
            if current:
                networks.append(current)
            ssid = line.split(":", 1)[1].strip()
            current = {"ssid": ssid or "<hidden>", "bssid": "",
                       "signal": "", "channel": "", "encryption": "Unknown", "auth": ""}
        elif "BSSID" in line:
            current["bssid"] = line.split(":", 1)[1].strip()
        elif "Signal" in line:
            current["signal"] = line.split(":", 1)[1].strip()
        elif "Channel" in line:
            current["channel"] = line.split(":", 1)[1].strip()
        elif "Authentication" in line:
            current["auth"] = line.split(":", 1)[1].strip()
        elif "Encryption" in line:
            current["encryption"] = line.split(":", 1)[1].strip()
    if current:
        networks.append(current)
    return networks


def signal_bar(signal) -> str:
    try:
        s = int(signal)
        if s >= -50:  bars = "████"
        elif s >= -65: bars = "███░"
        elif s >= -75: bars = "██░░"
        else:          bars = "█░░░"
        return bars
    except (TypeError, ValueError):
        return "░░░░"


def encryption_color(enc: str) -> str:
    enc = str(enc).upper()
    if "WPA2" in enc or "WPA3" in enc:
        return c("green", enc)
    elif "WPA" in enc:
        return c("yellow", enc)
    elif "WEP" in enc:
        return c("red", enc + " ⚠ WEAK")
    elif "OPEN" in enc or enc == "":
        return c("red", "Open ⚠ UNSECURED")
    return enc


def print_networks(networks: list[dict], sort_by: str = "signal"):
    if sort_by == "signal":
        try:
            networks.sort(key=lambda x: int(x.get("signal", -100)), reverse=True)
        except (ValueError, TypeError):
            pass
    elif sort_by == "ssid":
        networks.sort(key=lambda x: x.get("ssid", "").lower())

    print(c("cyan", f"\n{'#':<4} {'SSID':<32} {'BSSID':<20} {'Signal':<12} {'Ch':<5} {'Encryption'}"))
    print("─" * 90)

    for i, net in enumerate(networks, 1):
        ssid    = (net.get("ssid") or "<hidden>")[:30]
        bssid   = net.get("bssid", "")[:18]
        signal  = net.get("signal", "?")
        channel = net.get("channel", "?")
        enc     = net.get("encryption", "?")
        bars    = signal_bar(signal)

        print(f"{i:<4} {c('bold',ssid):<42} {c('dim',bssid):<29} "
              f"{bars} {str(signal):<5} {str(channel):<5} {encryption_color(enc)}")

    open_count = sum(1 for n in networks if "open" in str(n.get("encryption","")).lower()
                     or n.get("encryption","") == "")
    wep_count  = sum(1 for n in networks if "wep" in str(n.get("encryption","")).lower())

    print("\n" + "─" * 90)
    print(c("bold", f"[+] {len(networks)} networks found"))
    if open_count:
        print(c("red",    f"[!] {open_count} open (unsecured) network(s)"))
    if wep_count:
        print(c("yellow", f"[!] {wep_count} WEP (weak) network(s)"))


def main():
    parser = argparse.ArgumentParser(
        description="WiFi Network Scanner — Batch 1 Project #15",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python wifi_scanner.py
  sudo python wifi_scanner.py -i wlan0
  python wifi_scanner.py --sort ssid -o wifi_results.json
        """
    )
    parser.add_argument("-i", "--interface", default="wlan0",
                        help="Wireless interface (Linux) [default: wlan0]")
    parser.add_argument("--sort", choices=["signal", "ssid", "channel"],
                        default="signal", help="Sort results by field [default: signal]")
    parser.add_argument("-o", "--output", help="Save results to JSON file")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║       WiFi Network Scanner           ║
║     Batch 1 — Network & Recon        ║
╚══════════════════════════════════════╝"""))

    platform = detect_platform()
    print(c("dim", f"[*] Platform: {platform}  |  Interface: {args.interface}"))
    print(c("dim", f"[*] Scanning for nearby networks...\n"))

    if platform == "linux":
        networks = scan_linux(args.interface)
    elif platform == "macos":
        networks = scan_macos()
    elif platform == "windows":
        networks = scan_windows()
    else:
        print(c("red", "[!] Unsupported platform"))
        sys.exit(1)

    if not networks:
        print(c("yellow", "[!] No networks found. Try running with sudo or check your interface name."))
        sys.exit(0)

    print_networks(networks, sort_by=args.sort)

    if args.output:
        data = {
            "scan_time": datetime.now().isoformat(),
            "platform": platform,
            "interface": args.interface,
            "networks": networks
        }
        with open(args.output, "w") as f:
            json.dump(data, f, indent=2)
        print(c("cyan", f"\n[*] Results saved to {args.output}"))


if __name__ == "__main__":
    main()
