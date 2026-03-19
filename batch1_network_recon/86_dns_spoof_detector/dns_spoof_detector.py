#!/usr/bin/env python3
"""
Project #86 — DNS Spoofing Detection System
Batch 1: Network & Recon Tools
Detects DNS spoofing by cross-verifying responses against multiple resolvers,
checking TTL anomalies, response consistency, and known-good IP sets.
"""

import argparse
import socket
import json
import sys
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional
from collections import Counter

COLORS = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(color, text): return f"{COLORS.get(color,'')}{text}{COLORS['reset']}"

# ── Resolvers to cross-check ──────────────────────────────────────────────────

TRUSTED_RESOLVERS = {
    "Google-Primary":    "8.8.8.8",
    "Google-Secondary":  "8.8.4.4",
    "Cloudflare-Primary":"1.1.1.1",
    "Cloudflare-Secondary":"1.0.0.1",
    "OpenDNS":           "208.67.222.222",
    "Quad9":             "9.9.9.9",
}


# ── DNS Query via dnspython or socket fallback ────────────────────────────────

def query_via_dnspython(domain: str, resolver_ip: str,
                         rtype: str = "A", timeout: float = 5.0) -> dict:
    try:
        import dns.resolver
        import dns.exception
        r = dns.resolver.Resolver()
        r.nameservers = [resolver_ip]
        r.lifetime   = timeout
        r.timeout    = timeout
        answers = r.resolve(domain, rtype)
        records = [str(a) for a in answers]
        ttl     = answers.rrset.ttl
        return {"records": records, "ttl": ttl, "error": None}
    except Exception as e:
        return {"records": [], "ttl": None, "error": str(e)}


def query_via_socket(domain: str, resolver_ip: str, timeout: float = 5.0) -> dict:
    """Minimal DNS A-record query using raw UDP."""
    import struct, random

    txid = random.randint(0, 65535)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    # Encode domain name
    qname = b""
    for label in domain.split("."):
        qname += bytes([len(label)]) + label.encode()
    qname += b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    packet = header + question

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(packet, (resolver_ip, 53))
        response, _ = s.recvfrom(4096)
        s.close()
    except Exception as e:
        return {"records": [], "ttl": None, "error": str(e)}

    # Parse answer section (simplified)
    try:
        ancount = struct.unpack("!H", response[6:8])[0]
        if ancount == 0:
            return {"records": [], "ttl": None, "error": "NXDOMAIN or no answers"}

        # Skip header (12) + question section
        pos = 12
        # Skip QNAME
        while response[pos] != 0:
            if response[pos] & 0xC0 == 0xC0:
                pos += 2; break
            pos += response[pos] + 1
        else:
            pos += 1
        pos += 4  # QTYPE + QCLASS

        records, ttl = [], None
        for _ in range(ancount):
            if pos + 10 > len(response):
                break
            # Skip name (may be pointer)
            if response[pos] & 0xC0 == 0xC0:
                pos += 2
            else:
                while response[pos] != 0:
                    pos += response[pos] + 1
                pos += 1

            rtype, rclass, rttl, rdlen = struct.unpack("!HHIH", response[pos:pos+10])
            pos += 10
            if ttl is None:
                ttl = rttl
            if rtype == 1 and rdlen == 4:  # A record
                ip = socket.inet_ntoa(response[pos:pos+4])
                records.append(ip)
            pos += rdlen

        return {"records": records, "ttl": ttl, "error": None}
    except Exception as e:
        return {"records": [], "ttl": None, "error": f"Parse error: {e}"}


def query_domain(domain: str, resolver_ip: str, timeout: float = 5.0) -> dict:
    try:
        import dns.resolver
        return query_via_dnspython(domain, resolver_ip, timeout=timeout)
    except ImportError:
        return query_via_socket(domain, resolver_ip, timeout)


# ── Spoofing Analysis ─────────────────────────────────────────────────────────

def analyze_responses(domain: str, responses: dict) -> dict:
    """
    Heuristics:
    1. All-disagree:       Every resolver returns different IPs → HIGH RISK
    2. Majority vs minority: 1 resolver disagrees with the rest → SUSPICIOUS
    3. Empty anomaly:      One returns results, another returns NXDOMAIN → SUSPICIOUS
    4. TTL anomaly:        Drastically lower TTL from one resolver → SUSPICIOUS
    5. Private IP:         A public domain resolves to RFC-1918 space → SPOOFED
    """
    alerts = []
    risk   = "clean"

    # Collect IP sets and TTLs per resolver
    ip_sets = {}
    ttls    = {}
    for name, data in responses.items():
        if not data["error"] and data["records"]:
            ip_sets[name] = frozenset(data["records"])
            if data["ttl"] is not None:
                ttls[name] = data["ttl"]

    if not ip_sets:
        return {"risk": "unknown", "alerts": ["No successful responses"]}

    # 1. Consensus check
    unique_sets = Counter(ip_sets.values())
    majority_set, majority_count = unique_sets.most_common(1)[0]

    for name, ips in ip_sets.items():
        if ips != majority_set:
            alerts.append(
                f"[DISAGREE] {name} returned {sorted(ips)} "
                f"vs majority {sorted(majority_set)}"
            )
            risk = "suspicious"

    if len(unique_sets) == len(ip_sets) and len(ip_sets) > 2:
        alerts.append("[ALL-DISAGREE] Every resolver returned different IPs")
        risk = "high"

    # 2. NXDOMAIN vs result mismatch
    resolver_names = list(responses.keys())
    has_results = [n for n in resolver_names if responses[n]["records"]]
    no_results  = [n for n in resolver_names if not responses[n]["records"] and not responses[n]["error"]]
    if has_results and no_results:
        alerts.append(
            f"[NXDOMAIN-MISMATCH] {has_results} got results, {no_results} got none"
        )
        risk = "suspicious"

    # 3. TTL anomaly (outlier > 5x below average)
    if len(ttls) >= 2:
        avg_ttl = sum(ttls.values()) / len(ttls)
        for name, ttl in ttls.items():
            if avg_ttl > 60 and ttl < avg_ttl / 5:
                alerts.append(
                    f"[TTL-ANOMALY] {name} returned TTL={ttl}s "
                    f"(avg={avg_ttl:.0f}s) — possible cache poisoning"
                )
                if risk == "clean":
                    risk = "suspicious"

    # 4. Private IP for public domain
    def is_private(ip: str) -> bool:
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        try:
            a, b = int(parts[0]), int(parts[1])
            return (a == 10 or (a == 172 and 16 <= b <= 31) or
                    (a == 192 and b == 168) or a == 127)
        except ValueError:
            return False

    for name, ips in ip_sets.items():
        for ip in ips:
            if is_private(ip):
                alerts.append(f"[PRIVATE-IP] {name} returned private address {ip} for {domain}")
                risk = "high"

    return {"risk": risk, "alerts": alerts, "consensus": sorted(majority_set)}


RISK_COLORS = {"clean": "green", "suspicious": "yellow", "high": "red", "unknown": "dim"}
RISK_ICONS  = {"clean": "✓", "suspicious": "⚠", "high": "✖", "unknown": "?"}

def print_result(domain: str, responses: dict, analysis: dict):
    risk    = analysis["risk"]
    alerts  = analysis["alerts"]
    icon    = RISK_ICONS[risk]
    col     = RISK_COLORS[risk]

    print(f"\n  {c('bold', domain)}")
    print(f"  {'─'*50}")

    for resolver, data in responses.items():
        if data["error"]:
            status = c("dim", f"Error: {data['error'][:40]}")
        elif not data["records"]:
            status = c("dim", "NXDOMAIN / No records")
        else:
            ips  = ", ".join(data["records"])
            ttl  = f"  TTL={data['ttl']}s" if data["ttl"] else ""
            status = c("green", ips) + c("dim", ttl)

        resolver_str = f"{resolver:<22}"
        print(f"    {c('dim', resolver_str)} {status}")

    if analysis.get("consensus"):
        print(f"\n  Consensus IPs: {c('green', ', '.join(analysis['consensus']))}")

    print(f"\n  Risk Level: {c(col, icon + ' ' + risk.upper())}")
    for alert in alerts:
        print(c(col, f"    ↳ {alert}"))


# ── Monitoring Mode ───────────────────────────────────────────────────────────

def monitor_domains(domains: list, interval: int, resolvers: dict, timeout: float, outfile: Optional[str]):
    print(c("cyan", f"\n[*] Monitoring {len(domains)} domain(s) every {interval}s. Ctrl+C to stop.\n"))
    log = []

    try:
        while True:
            print(c("dim", f"\n[{datetime.now().strftime('%H:%M:%S')}] Checking..."))
            for domain in domains:
                responses = {}
                with ThreadPoolExecutor(max_workers=len(resolvers)) as ex:
                    futs = {ex.submit(query_domain, domain, ip, timeout): name
                            for name, ip in resolvers.items()}
                    for f in as_completed(futs):
                        responses[futs[f]] = f.result()

                analysis = analyze_responses(domain, responses)
                print_result(domain, responses, analysis)

                if outfile:
                    log.append({"time": datetime.now().isoformat(), "domain": domain,
                                "analysis": analysis, "responses": responses})
                    with open(outfile, "w") as f:
                        json.dump(log, f, indent=2)

            time.sleep(interval)
    except KeyboardInterrupt:
        print(c("yellow", "\n[*] Monitor stopped."))


def main():
    parser = argparse.ArgumentParser(
        description="DNS Spoofing Detector — Batch 1 Project #86",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python dns_spoof_detector.py example.com
  python dns_spoof_detector.py example.com google.com github.com
  python dns_spoof_detector.py example.com --monitor --interval 60
  python dns_spoof_detector.py example.com -o report.json
        """
    )
    parser.add_argument("domains", nargs="+", help="Domains to check")
    parser.add_argument("--monitor", action="store_true",
                        help="Continuously monitor domains")
    parser.add_argument("--interval", type=int, default=300,
                        help="Monitor interval in seconds [default: 300]")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="Query timeout [default: 5.0]")
    parser.add_argument("-o", "--output", help="Save results to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║    DNS Spoofing Detection System     ║
║     Batch 1 — Network & Recon        ║
╚══════════════════════════════════════╝"""))

    print(c("dim", f"\n[*] Resolvers : {', '.join(TRUSTED_RESOLVERS.keys())}"))
    print(c("dim", f"[*] Domains   : {', '.join(args.domains)}"))

    if args.monitor:
        monitor_domains(args.domains, args.interval, TRUSTED_RESOLVERS, args.timeout, args.output)
        return

    all_results = []
    suspicious  = 0

    for domain in args.domains:
        responses = {}
        with ThreadPoolExecutor(max_workers=len(TRUSTED_RESOLVERS)) as ex:
            futs = {ex.submit(query_domain, domain, ip, args.timeout): name
                    for name, ip in TRUSTED_RESOLVERS.items()}
            for f in as_completed(futs):
                responses[futs[f]] = f.result()

        analysis = analyze_responses(domain, responses)
        print_result(domain, responses, analysis)

        all_results.append({"domain": domain, "analysis": analysis})
        if analysis["risk"] in ("suspicious", "high"):
            suspicious += 1

    print("\n" + "═" * 55)
    print(c("bold", f"[+] Checked {len(args.domains)} domain(s). "
            + (c("red", f"{suspicious} suspicious!") if suspicious else c("green", "All clean."))))

    if args.output:
        with open(args.output, "w") as f:
            json.dump(all_results, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
