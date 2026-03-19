#!/usr/bin/env python3
"""
Project #69 — Recon NG / Scripts
Batch 1: Network & Recon Tools
Modular information gathering toolkit with pluggable recon modules.
"""

import argparse
import json
import socket
import re
import sys
import urllib.request
import urllib.parse
from datetime import datetime
from typing import Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

COLORS = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(color, text): return f"{COLORS.get(color,'')}{text}{COLORS['reset']}"
UA = "Mozilla/5.0 (compatible; ReconScripts/1.0)"


# ══════════════════════════════════════════════════
#  MODULE BASE CLASS
# ══════════════════════════════════════════════════

class ReconModule:
    name        = "base"
    description = "Base module"
    category    = "generic"

    def __init__(self, target: str, options: dict = None):
        self.target  = target
        self.options = options or {}
        self.results = {}

    def run(self) -> dict:
        raise NotImplementedError

    def report(self):
        print(c("cyan", f"\n[Module: {self.name}] {self.description}"))
        print("─" * 50)
        for k, v in self.results.items():
            if isinstance(v, list):
                print(f"  {c('bold', k)}:")
                for item in v:
                    print(f"    {c('green','→')} {item}")
            elif v:
                print(f"  {c('dim', k+':')} {v}")


# ══════════════════════════════════════════════════
#  MODULE: IP RESOLUTION
# ══════════════════════════════════════════════════

class IPResolveModule(ReconModule):
    name        = "ip_resolve"
    description = "Resolve hostname to IPs (IPv4 + IPv6)"
    category    = "dns"

    def run(self) -> dict:
        target = self.target
        ips_v4, ips_v6 = [], []
        try:
            infos = socket.getaddrinfo(target, None)
            for info in infos:
                addr = info[4][0]
                if ":" in addr:
                    if addr not in ips_v6: ips_v6.append(addr)
                else:
                    if addr not in ips_v4: ips_v4.append(addr)
        except socket.gaierror as e:
            self.results["error"] = str(e)
            return self.results

        self.results["ipv4"] = ips_v4
        self.results["ipv6"] = ips_v6
        return self.results


# ══════════════════════════════════════════════════
#  MODULE: EMAIL HARVESTING
# ══════════════════════════════════════════════════

class EmailHarvestModule(ReconModule):
    name        = "email_harvest"
    description = "Harvest email addresses from website pages"
    category    = "osint"
    EMAIL_RE    = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")

    def _fetch(self, url: str) -> Optional[str]:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=8) as resp:
                return resp.read(32768).decode("utf-8", errors="ignore")
        except Exception:
            return None

    def run(self) -> dict:
        domain = self.target
        urls_to_check = [
            f"https://{domain}",
            f"https://{domain}/about",
            f"https://{domain}/contact",
            f"https://{domain}/team",
        ]
        emails = set()
        for url in urls_to_check:
            body = self._fetch(url)
            if body:
                found = self.EMAIL_RE.findall(body)
                emails.update(found)

        # Filter out common false positives
        filtered = [e for e in emails if not any(fp in e for fp in
                    ["example.com", "sentry.io", "schema.org", "@2x"])]
        self.results["emails"] = sorted(filtered)
        self.results["pages_checked"] = len(urls_to_check)
        return self.results


# ══════════════════════════════════════════════════
#  MODULE: PORT FINGERPRINTING
# ══════════════════════════════════════════════════

QUICK_PORTS = [21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443,27017]

class PortFingerprintModule(ReconModule):
    name        = "port_fingerprint"
    description = "Quick port scan + service fingerprinting"
    category    = "network"

    def run(self) -> dict:
        ip = socket.gethostbyname(self.target)
        timeout = self.options.get("timeout", 0.8)
        open_ports = []

        def check(port):
            try:
                with socket.create_connection((ip, port), timeout=timeout):
                    return port
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=30) as ex:
            futures = {ex.submit(check, p): p for p in QUICK_PORTS}
            for f in as_completed(futures):
                if f.result():
                    open_ports.append(f.result())

        self.results["open_ports"] = sorted(open_ports)
        self.results["ip"] = ip
        return self.results


# ══════════════════════════════════════════════════
#  MODULE: SSL CERTIFICATE INFO
# ══════════════════════════════════════════════════

class SSLCertModule(ReconModule):
    name        = "ssl_cert"
    description = "Extract SSL certificate metadata"
    category    = "crypto"

    def run(self) -> dict:
        import ssl
        ctx = ssl.create_default_context()
        try:
            with ctx.wrap_socket(socket.create_connection((self.target, 443), timeout=8),
                                 server_hostname=self.target) as s:
                cert = s.getpeercert()

            subject = dict(x[0] for x in cert.get("subject", []))
            issuer  = dict(x[0] for x in cert.get("issuer", []))
            sans    = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]

            self.results["common_name"]    = subject.get("commonName", "")
            self.results["org"]            = subject.get("organizationName", "")
            self.results["issuer"]         = issuer.get("organizationName", "")
            self.results["valid_from"]     = cert.get("notBefore", "")
            self.results["valid_until"]    = cert.get("notAfter", "")
            self.results["san_domains"]    = sans
            self.results["version"]        = cert.get("version", "")
        except Exception as e:
            self.results["error"] = str(e)
        return self.results


# ══════════════════════════════════════════════════
#  MODULE: SOCIAL MEDIA FOOTPRINT
# ══════════════════════════════════════════════════

SOCIAL_PATHS = {
    "Facebook":   "https://www.facebook.com/{target}",
    "Twitter/X":  "https://x.com/{target}",
    "LinkedIn":   "https://www.linkedin.com/company/{target}",
    "GitHub":     "https://github.com/{target}",
    "Instagram":  "https://www.instagram.com/{target}",
    "YouTube":    "https://www.youtube.com/@{target}",
}

class SocialFootprintModule(ReconModule):
    name        = "social_footprint"
    description = "Check social media presence for brand/username"
    category    = "osint"

    def _check(self, platform: str, url: str) -> Optional[str]:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=6) as resp:
                if resp.status == 200:
                    return f"{platform}: {url}"
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
        except Exception:
            pass
        return None

    def run(self) -> dict:
        brand = self.target.split(".")[0]
        present, checked = [], []
        with ThreadPoolExecutor(max_workers=10) as ex:
            futures = {
                ex.submit(self._check, p, url.format(target=brand)): p
                for p, url in SOCIAL_PATHS.items()
            }
            for f in as_completed(futures):
                platform = futures[f]
                checked.append(platform)
                result = f.result()
                if result:
                    present.append(result)

        self.results["brand"]         = brand
        self.results["found"]         = present
        self.results["total_checked"] = len(checked)
        return self.results


# ══════════════════════════════════════════════════
#  MODULE: HEADER SECURITY AUDIT
# ══════════════════════════════════════════════════

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Prevents downgrade attacks (HSTS)",
    "Content-Security-Policy":   "Mitigates XSS",
    "X-Frame-Options":           "Prevents clickjacking",
    "X-Content-Type-Options":    "Prevents MIME sniffing",
    "Referrer-Policy":           "Controls referrer info",
    "Permissions-Policy":        "Restricts browser features",
}

class HeaderAuditModule(ReconModule):
    name        = "header_audit"
    description = "Audit HTTP security headers"
    category    = "web"

    def run(self) -> dict:
        try:
            req = urllib.request.Request(
                f"https://{self.target}", headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=10) as resp:
                headers = dict(resp.headers)
        except Exception as e:
            self.results["error"] = str(e)
            return self.results

        present, missing = [], []
        for h, desc in SECURITY_HEADERS.items():
            if headers.get(h):
                present.append(f"{h}: {headers[h][:60]}")
            else:
                missing.append(f"{h}  ({desc})")

        score = int(len(present) / len(SECURITY_HEADERS) * 100)
        self.results["score"]         = f"{score}/100"
        self.results["present"]       = present
        self.results["missing"]       = missing
        self.results["server"]        = headers.get("Server", "Not disclosed")
        self.results["x_powered_by"]  = headers.get("X-Powered-By", "Not disclosed")
        return self.results


# ══════════════════════════════════════════════════
#  REGISTRY + RUNNER
# ══════════════════════════════════════════════════

MODULES = {
    "ip_resolve":      IPResolveModule,
    "email_harvest":   EmailHarvestModule,
    "port_fingerprint":PortFingerprintModule,
    "ssl_cert":        SSLCertModule,
    "social_footprint":SocialFootprintModule,
    "header_audit":    HeaderAuditModule,
}


def main():
    parser = argparse.ArgumentParser(
        description="Recon Scripts — Batch 1 Project #69",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Available modules: {', '.join(MODULES.keys())}

Examples:
  python recon_scripts.py example.com
  python recon_scripts.py example.com --modules ip_resolve ssl_cert header_audit
  python recon_scripts.py example.com --all -o recon_report.json
  python recon_scripts.py example.com --list-modules
        """
    )
    parser.add_argument("target", nargs="?", help="Target domain")
    parser.add_argument("--modules", nargs="+", choices=list(MODULES.keys()),
                        help="Modules to run")
    parser.add_argument("--all", action="store_true", help="Run all modules")
    parser.add_argument("--list-modules", action="store_true", help="List available modules")
    parser.add_argument("-o", "--output", help="Save report to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║       Recon Scripts Toolkit          ║
║     Batch 1 — Network & Recon        ║
╚══════════════════════════════════════╝"""))

    if args.list_modules:
        print(c("bold", "\nAvailable Modules:\n"))
        for name, cls in MODULES.items():
            print(f"  {c('cyan', name):<30} {c('dim', cls.category):<12} {cls.description}")
        return

    if not args.target:
        parser.print_help()
        return

    selected = MODULES if args.all else {k: MODULES[k] for k in (args.modules or ["ip_resolve", "ssl_cert", "header_audit"])}

    print(c("bold", f"\n[*] Target   : {args.target}"))
    print(c("dim",  f"[*] Modules  : {', '.join(selected.keys())}"))
    print(c("dim",  f"[*] Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"))

    full_report = {"target": args.target, "timestamp": datetime.now().isoformat(), "modules": {}}

    for mod_name, ModClass in selected.items():
        mod = ModClass(args.target)
        try:
            mod.run()
            mod.report()
            full_report["modules"][mod_name] = mod.results
        except Exception as e:
            print(c("red", f"[!] Module {mod_name} failed: {e}"))

    print(c("green", f"\n[+] Recon complete for {args.target}"))

    if args.output:
        with open(args.output, "w") as f:
            json.dump(full_report, f, indent=2)
        print(c("cyan", f"[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
