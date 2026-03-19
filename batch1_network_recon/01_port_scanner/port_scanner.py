#!/usr/bin/env python3
"""
Project #1 — Simple Port Scanner
Batch 1: Network & Recon Tools
Real-world deployment ready.
"""

import socket
import argparse
import sys
import json
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Optional

# Common port → service name mapping
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
    9200: "Elasticsearch", 11211: "Memcached"
}

BANNER_TIMEOUT = 2.0


def resolve_host(host: str) -> Optional[str]:
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def grab_banner(ip: str, port: int) -> Optional[str]:
    try:
        with socket.create_connection((ip, port), timeout=BANNER_TIMEOUT) as s:
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = s.recv(1024).decode("utf-8", errors="ignore").strip()
            return data.split("\n")[0][:100] if data else None
    except Exception:
        return None


def scan_port(ip: str, port: int, timeout: float, grab_banners: bool) -> dict:
    result = {
        "port": port,
        "state": "closed",
        "service": COMMON_PORTS.get(port, "unknown"),
        "banner": None
    }
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            result["state"] = "open"
            if grab_banners:
                result["banner"] = grab_banner(ip, port)
    except (socket.timeout, ConnectionRefusedError, OSError):
        pass
    return result


def parse_ports(port_str: str) -> list[int]:
    ports = []
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def print_result(result: dict, verbose: bool):
    if result["state"] == "open":
        banner = f"  [{result['banner']}]" if result["banner"] else ""
        print(f"  \033[32m[OPEN]\033[0m  {result['port']:5d}/tcp   {result['service']:<20}{banner}")
    elif verbose:
        print(f"  \033[90m[CLOSED]\033[0m {result['port']:5d}/tcp   {result['service']:<20}")


def export_results(results: list, target: str, fmt: str, outfile: str):
    open_ports = [r for r in results if r["state"] == "open"]
    if fmt == "json":
        data = {"target": target, "scan_time": datetime.now().isoformat(), "open_ports": open_ports}
        with open(outfile, "w") as f:
            json.dump(data, f, indent=2)
    elif fmt == "csv":
        with open(outfile, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["port", "state", "service", "banner"])
            writer.writeheader()
            writer.writerows(open_ports)
    print(f"\n\033[36m[*] Results saved to {outfile}\033[0m")


def main():
    parser = argparse.ArgumentParser(
        description="Simple Port Scanner — Batch 1 Project #1",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python port_scanner.py 192.168.1.1
  python port_scanner.py scanme.nmap.org -p 1-1000
  python port_scanner.py 10.0.0.1 -p 22,80,443,3306 --banners
  python port_scanner.py 192.168.1.1 -p 1-65535 -t 0.3 -T 200 -o results.json --format json
        """
    )
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Port range (e.g. 1-1000, 22,80,443) [default: 1-1024]")
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                        help="Socket timeout in seconds [default: 1.0]")
    parser.add_argument("-T", "--threads", type=int, default=100,
                        help="Number of threads [default: 100]")
    parser.add_argument("--banners", action="store_true",
                        help="Attempt to grab service banners")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show closed ports too")
    parser.add_argument("-o", "--output", help="Output file path")
    parser.add_argument("--format", choices=["json", "csv"], default="json",
                        help="Output format [default: json]")

    args = parser.parse_args()

    print(f"""
\033[1;36m╔══════════════════════════════════════╗
║        Simple Port Scanner           ║
║     Batch 1 — Network & Recon        ║
╚══════════════════════════════════════╝\033[0m

\033[1m[*] Target  :\033[0m {args.target}""")

    ip = resolve_host(args.target)
    if not ip:
        print(f"\033[31m[!] Could not resolve host: {args.target}\033[0m")
        sys.exit(1)

    if ip != args.target:
        print(f"\033[1m[*] Resolved :\033[0m {ip}")

    ports = parse_ports(args.ports)
    print(f"\033[1m[*] Ports    :\033[0m {len(ports)} ports ({args.ports})")
    print(f"\033[1m[*] Threads  :\033[0m {args.threads}")
    print(f"\033[1m[*] Timeout  :\033[0m {args.timeout}s")
    print(f"\033[1m[*] Started  :\033[0m {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    print("-" * 55)

    results = []
    open_count = 0
    start = datetime.now()

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(scan_port, ip, p, args.timeout, args.banners): p for p in ports}
        try:
            for future in as_completed(futures):
                result = future.result()
                results.append(result)
                if result["state"] == "open":
                    open_count += 1
                    print_result(result, args.verbose)
                elif args.verbose:
                    print_result(result, args.verbose)
        except KeyboardInterrupt:
            print("\n\033[33m[!] Scan interrupted by user\033[0m")

    elapsed = (datetime.now() - start).total_seconds()
    results.sort(key=lambda x: x["port"])

    print("-" * 55)
    print(f"\n\033[1m[+] Scan complete in {elapsed:.2f}s")
    print(f"[+] {open_count} open port(s) found on {args.target}\033[0m\n")

    if args.output:
        export_results(results, args.target, args.format, args.output)


if __name__ == "__main__":
    main()
