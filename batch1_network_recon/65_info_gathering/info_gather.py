#!/usr/bin/env python3
"""
Project #65 — Basic Info Gathering Tool
Batch 1: Network & Recon Tools
Passive + active reconnaissance: WHOIS, DNS, GeoIP, headers, robots.txt, tech detection.
"""

import argparse
import json
import socket
import sys
import re
import urllib.request
import urllib.error
from datetime import datetime
from typing import Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

COLORS = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m", "purple": "\033[35m",
}
def c(color, text): return f"{COLORS.get(color,'')}{text}{COLORS['reset']}"

UA = "Mozilla/5.0 (compatible; InfoGatherer/1.0)"


def section(title: str):
    print(f"\n{c('cyan','┌─')} {c('bold', title)}")
    print(c("cyan", "│"))


def item(key: str, value: str, indent: int = 0):
    pad = "  " * indent
    print(f"{c('cyan','│')} {pad}{c('dim', key+':')} {value}")


def end_section():
    print(c("cyan", "└" + "─" * 40))


# ── DNS Info ─────────────────────────────────────────────────────────────────

def gather_dns(domain: str) -> dict:
    results = {}
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
            try:
                answers = resolver.resolve(domain, rtype)
                results[rtype] = [str(r) for r in answers]
            except Exception:
                pass
    except ImportError:
        try:
            ip = socket.gethostbyname(domain)
            results["A"] = [ip]
        except Exception:
            pass
    return results


# ── HTTP Headers + Tech Detection ────────────────────────────────────────────

TECH_SIGNATURES = {
    "WordPress":    [r"wp-content", r"wp-json", r"WordPress"],
    "Drupal":       [r"Drupal", r"/sites/default/"],
    "Joomla":       [r"Joomla", r"/components/com_"],
    "React":        [r"react", r"__REACT"],
    "Angular":      [r"ng-version", r"angular"],
    "Vue.js":       [r"vue\.js", r"__vue__"],
    "jQuery":       [r"jquery"],
    "Bootstrap":    [r"bootstrap"],
    "Cloudflare":   [r"cloudflare", r"__cfduid"],
    "Nginx":        [r"nginx"],
    "Apache":       [r"Apache"],
    "Express":      [r"express"],
    "PHP":          [r"\.php", r"X-Powered-By: PHP"],
    "ASP.NET":      [r"ASP\.NET", r"__VIEWSTATE"],
    "Python":       [r"Python", r"Django", r"Flask"],
}


def fetch_http(url: str, timeout: int = 10) -> Optional[tuple]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = dict(resp.headers)
            body = resp.read(8192).decode("utf-8", errors="ignore")
            return headers, body, resp.status
    except urllib.error.HTTPError as e:
        return dict(e.headers), "", e.code
    except Exception:
        return None


def detect_tech(headers: dict, body: str) -> list[str]:
    tech_found = []
    combined = str(headers) + body
    for tech, patterns in TECH_SIGNATURES.items():
        for pat in patterns:
            if re.search(pat, combined, re.IGNORECASE):
                tech_found.append(tech)
                break
    return tech_found


# ── GeoIP (free API) ──────────────────────────────────────────────────────────

def geoip_lookup(ip: str) -> dict:
    try:
        req = urllib.request.Request(
            f"http://ip-api.com/json/{ip}?fields=country,regionName,city,isp,org,as",
            headers={"User-Agent": UA}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())
    except Exception:
        return {}


# ── WHOIS (basic socket approach) ────────────────────────────────────────────

WHOIS_SERVERS = {
    "com": "whois.verisign-grs.com", "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",          "io":  "whois.nic.io",
    "co":  "whois.nic.co",           "uk":  "whois.nic.uk",
    "de":  "whois.denic.de",         "fr":  "whois.nic.fr",
    "in":  "whois.registry.in",
}

def whois_query(domain: str) -> str:
    tld = domain.rsplit(".", 1)[-1].lower()
    server = WHOIS_SERVERS.get(tld, "whois.iana.org")
    try:
        with socket.create_connection((server, 43), timeout=10) as s:
            s.send(f"{domain}\r\n".encode())
            data = b""
            while chunk := s.recv(4096):
                data += chunk
            return data.decode("utf-8", errors="ignore")
    except Exception as e:
        return f"WHOIS error: {e}"


def parse_whois(raw: str) -> dict:
    fields = {}
    patterns = {
        "Registrar":      r"Registrar:\s*(.+)",
        "Creation Date":  r"(?:Creation Date|Created On):\s*(.+)",
        "Expiry Date":    r"(?:Registry Expiry Date|Expiration Date):\s*(.+)",
        "Updated Date":   r"Updated Date:\s*(.+)",
        "Name Servers":   r"Name Server:\s*(.+)",
        "Registrant Org": r"Registrant Organization:\s*(.+)",
        "Status":         r"Domain Status:\s*(.+)",
    }
    for key, pattern in patterns.items():
        matches = re.findall(pattern, raw, re.IGNORECASE)
        if matches:
            fields[key] = matches[0].strip() if len(matches) == 1 else [m.strip() for m in matches[:3]]
    return fields


# ── Subdomain Discovery (wordlist-based) ─────────────────────────────────────

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "admin",
    "api", "dev", "staging", "test", "blog", "shop", "cdn", "static",
    "media", "vpn", "remote", "ns1", "ns2", "mx", "portal", "app",
    "dashboard", "login", "secure", "store", "support", "docs", "wiki"
]

def check_subdomain(sub: str, domain: str) -> Optional[str]:
    fqdn = f"{sub}.{domain}"
    try:
        ip = socket.gethostbyname(fqdn)
        return f"{fqdn} → {ip}"
    except socket.gaierror:
        return None


def discover_subdomains(domain: str, threads: int = 30) -> list[str]:
    found = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(check_subdomain, sub, domain): sub for sub in COMMON_SUBDOMAINS}
        for future in as_completed(futures):
            result = future.result()
            if result:
                found.append(result)
    return sorted(found)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Info Gathering Tool — Batch 1 Project #65",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python info_gather.py example.com
  python info_gather.py example.com --all
  python info_gather.py example.com --subdomains --http
  python info_gather.py 93.184.216.34 --geoip
  python info_gather.py example.com -o report.json
        """
    )
    parser.add_argument("target", help="Target domain or IP address")
    parser.add_argument("--all", action="store_true", help="Run all modules")
    parser.add_argument("--dns",        action="store_true", help="DNS enumeration")
    parser.add_argument("--whois",      action="store_true", help="WHOIS lookup")
    parser.add_argument("--http",       action="store_true", help="HTTP headers + tech detection")
    parser.add_argument("--geoip",      action="store_true", help="GeoIP lookup")
    parser.add_argument("--subdomains", action="store_true", help="Subdomain brute-force")
    parser.add_argument("--robots",     action="store_true", help="Fetch robots.txt + sitemap")
    parser.add_argument("-o", "--output", help="Save JSON report to file")
    args = parser.parse_args()

    # Default: run dns + whois + http + geoip
    if not any([args.all, args.dns, args.whois, args.http, args.geoip, args.subdomains, args.robots]):
        args.dns = args.whois = args.http = args.geoip = True

    print(c("cyan", """
╔══════════════════════════════════════╗
║      Basic Info Gathering Tool       ║
║     Batch 1 — Network & Recon        ║
╚══════════════════════════════════════╝"""))

    target = args.target.lstrip("https://").lstrip("http://").rstrip("/")
    is_ip  = re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target) is not None
    report = {"target": target, "timestamp": datetime.now().isoformat()}

    print(c("bold", f"\n[*] Target: {target}"))

    # ── Resolve IP ──
    if not is_ip:
        try:
            ip = socket.gethostbyname(target)
            print(c("dim", f"[*] Resolved IP: {ip}"))
            report["ip"] = ip
        except socket.gaierror:
            ip = None
            print(c("yellow", "[!] Could not resolve hostname"))
    else:
        ip = target

    # ── DNS ──
    if args.dns or args.all:
        section("DNS Records")
        dns_data = gather_dns(target)
        report["dns"] = dns_data
        for rtype, records in dns_data.items():
            for r in records:
                item(rtype, r)
        end_section()

    # ── WHOIS ──
    if (args.whois or args.all) and not is_ip:
        section("WHOIS Information")
        raw = whois_query(target)
        parsed = parse_whois(raw)
        report["whois"] = parsed
        for k, v in parsed.items():
            val = v if isinstance(v, str) else ", ".join(v)
            item(k, val)
        end_section()

    # ── HTTP Headers + Tech ──
    if args.http or args.all:
        section("HTTP Analysis")
        for scheme in ["https", "http"]:
            url = f"{scheme}://{target}"
            result = fetch_http(url)
            if result:
                headers, body, status = result
                report["http"] = {"url": url, "status": status, "headers": headers}
                item("URL", url)
                item("Status", str(status))
                for h in ["Server", "X-Powered-By", "Content-Type", "X-Frame-Options",
                           "Strict-Transport-Security", "Content-Security-Policy"]:
                    val = headers.get(h, "")
                    if val:
                        color = "green" if h in ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options"] else "dim"
                        item(h, c(color, val))
                tech = detect_tech(headers, body)
                if tech:
                    item("Technologies", c("yellow", ", ".join(tech)))
                    report["http"]["technologies"] = tech
                break
        end_section()

    # ── GeoIP ──
    if (args.geoip or args.all) and ip:
        section("GeoIP Information")
        geo = geoip_lookup(ip)
        report["geoip"] = geo
        for k in ["country", "regionName", "city", "isp", "org", "as"]:
            if geo.get(k):
                item(k.replace("Name",""), geo[k])
        end_section()

    # ── Subdomains ──
    if args.subdomains or args.all:
        section("Subdomain Discovery")
        print(c("dim", "│  Checking 30 common subdomains..."))
        subs = discover_subdomains(target)
        report["subdomains"] = subs
        for s in subs:
            item("found", c("green", s))
        if not subs:
            item("result", c("dim", "None found from wordlist"))
        end_section()

    # ── Robots.txt ──
    if args.robots or args.all:
        section("Robots.txt / Sitemap")
        for path in ["/robots.txt", "/sitemap.xml"]:
            result = fetch_http(f"https://{target}{path}")
            if result and result[2] == 200:
                _, body, _ = result
                item(path, c("green", "Found"))
                for line in body.splitlines()[:10]:
                    if line.strip():
                        item("  ", line.strip())
            else:
                item(path, c("dim", "Not found"))
        end_section()

    print(c("green", f"\n[+] Recon complete: {target}\n"))

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(c("cyan", f"[*] Report saved to {args.output}\n"))


if __name__ == "__main__":
    main()
