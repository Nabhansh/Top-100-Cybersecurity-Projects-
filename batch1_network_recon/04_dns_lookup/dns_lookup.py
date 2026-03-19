#!/usr/bin/env python3
"""
Project #4 — DNS Lookup Tool
Batch 1: Network & Recon Tools
Queries multiple record types, supports custom resolvers, exports results.
"""

import argparse
import json
import sys
from datetime import datetime
from typing import Optional
import dns.resolver
import dns.reversename
import dns.exception


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR", "SRV", "CAA"]

COLORS = {
    "cyan":    "\033[36m",
    "green":   "\033[32m",
    "yellow":  "\033[33m",
    "red":     "\033[31m",
    "bold":    "\033[1m",
    "reset":   "\033[0m",
    "dim":     "\033[90m",
}

def c(color: str, text: str) -> str:
    return f"{COLORS.get(color,'')}{text}{COLORS['reset']}"


def make_resolver(nameserver: Optional[str] = None, timeout: float = 5.0) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    r.lifetime = timeout
    r.timeout = timeout
    if nameserver:
        r.nameservers = [nameserver]
    return r


def query_record(resolver: dns.resolver.Resolver, domain: str, rtype: str) -> dict:
    result = {"type": rtype, "records": [], "error": None}
    try:
        answers = resolver.resolve(domain, rtype)
        for rdata in answers:
            result["records"].append(str(rdata))
    except dns.resolver.NXDOMAIN:
        result["error"] = "NXDOMAIN — domain does not exist"
    except dns.resolver.NoAnswer:
        result["error"] = "No records of this type"
    except dns.resolver.Timeout:
        result["error"] = "Query timed out"
    except dns.exception.DNSException as e:
        result["error"] = str(e)
    return result


def reverse_lookup(resolver: dns.resolver.Resolver, ip: str) -> Optional[str]:
    try:
        rev = dns.reversename.from_address(ip)
        answers = resolver.resolve(rev, "PTR")
        return str(answers[0])
    except Exception:
        return None


def whois_ns_info(domain: str) -> list[str]:
    """Best-effort: extract NS records as a quick 'registrar hint'."""
    try:
        r = dns.resolver.Resolver()
        answers = r.resolve(domain, "NS")
        return [str(a) for a in answers]
    except Exception:
        return []


def print_section(rtype: str, data: dict):
    records = data["records"]
    error   = data["error"]

    if records:
        print(f"\n  {c('bold', rtype)}")
        for rec in records:
            print(f"    {c('green','→')} {rec}")
    elif error and "No records" not in error:
        print(f"\n  {c('bold', rtype)}")
        print(f"    {c('dim', error)}")


def run_scan(domain: str, rtypes: list[str], resolver: dns.resolver.Resolver,
             reverse: bool, verbose: bool) -> dict:
    results = {"domain": domain, "timestamp": datetime.now().isoformat(), "records": {}}

    print(c("cyan", f"\n[*] Querying {len(rtypes)} record type(s) for: ") + c("bold", domain))
    print(c("dim", f"    Resolver: {resolver.nameservers[0]}"))
    print("─" * 54)

    for rtype in rtypes:
        data = query_record(resolver, domain, rtype)
        results["records"][rtype] = data
        if verbose or data["records"]:
            print_section(rtype, data)

    if reverse:
        a_records = results["records"].get("A", {}).get("records", [])
        if a_records:
            print(f"\n  {c('bold','PTR (Reverse Lookups)')}")
            for ip in a_records:
                ptr = reverse_lookup(resolver, ip)
                if ptr:
                    print(f"    {c('green','→')} {ip} → {ptr}")
                else:
                    print(f"    {c('dim', f'{ip} → no PTR record')}")

    total_open = sum(len(v["records"]) for v in results["records"].values())
    print("\n" + "─" * 54)
    print(c("bold", f"[+] Found {total_open} total record(s) across {len(rtypes)} type(s)\n"))
    return results


def main():
    parser = argparse.ArgumentParser(
        description="DNS Lookup Tool — Batch 1 Project #4",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python dns_lookup.py example.com
  python dns_lookup.py example.com -t A MX TXT
  python dns_lookup.py example.com --all --reverse
  python dns_lookup.py example.com -r 8.8.8.8 -o results.json
        """
    )
    parser.add_argument("domain", help="Target domain name")
    parser.add_argument("-t", "--types", nargs="+",
                        default=["A", "AAAA", "MX", "NS", "TXT"],
                        choices=RECORD_TYPES,
                        help="Record types to query [default: A AAAA MX NS TXT]")
    parser.add_argument("--all", action="store_true",
                        help=f"Query all supported types: {', '.join(RECORD_TYPES)}")
    parser.add_argument("-r", "--resolver", default=None,
                        help="Custom DNS resolver IP [default: system resolver]")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="Query timeout in seconds [default: 5.0]")
    parser.add_argument("--reverse", action="store_true",
                        help="Perform reverse PTR lookup on A records")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show all record types including empty ones")
    parser.add_argument("-o", "--output", help="Save results to JSON file")

    args = parser.parse_args()

    try:
        import dns.resolver
    except ImportError:
        print("[!] Install dnspython: pip install dnspython")
        sys.exit(1)

    print(c("cyan", """
╔══════════════════════════════════════╗
║         DNS Lookup Tool              ║
║     Batch 1 — Network & Recon        ║
╚══════════════════════════════════════╝"""))

    rtypes = RECORD_TYPES if args.all else args.types
    resolver = make_resolver(args.resolver, args.timeout)

    if args.resolver:
        print(c("yellow", f"[*] Using custom resolver: {args.resolver}"))
    else:
        print(c("dim", f"[*] Using system resolver: {resolver.nameservers[0]}"))

    results = run_scan(args.domain, rtypes, resolver, args.reverse, args.verbose)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        print(c("cyan", f"[*] Results saved to {args.output}"))


if __name__ == "__main__":
    main()
