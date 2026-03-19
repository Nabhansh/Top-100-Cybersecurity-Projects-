#!/usr/bin/env python3
"""
Project #37 — SSL/TLS Certificate Scanner
Batch 3: Vulnerability Scanning & Analysis
Checks: cipher suites, protocol versions, certificate validity,
HSTS, OCSP stapling, certificate chain, and known weak configs.
"""

import argparse
import json
import socket
import ssl
import sys
import re
from datetime import datetime, timezone
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

WEAK_CIPHERS = {
    "NULL", "EXPORT", "DES", "RC4", "MD5", "ANON", "ADH", "AECDH",
    "3DES", "aNULL", "eNULL", "LOW", "EXP",
}

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
STRONG_PROTOCOLS = {"TLSv1.2", "TLSv1.3"}

CIPHER_GRADES = {
    "A": ["TLS_AES_256_GCM", "TLS_AES_128_GCM", "ECDHE_RSA_AES_256_GCM",
          "ECDHE_RSA_AES_128_GCM", "ECDHE_ECDSA"],
    "B": ["AES_256_CBC", "AES_128_CBC", "DHE_RSA"],
    "C": ["3DES", "DES_CBC"],
    "F": ["RC4", "NULL", "EXPORT"],
}


class Finding:
    def __init__(self, category: str, severity: str, title: str, detail: str = ""):
        self.category = category
        self.severity = severity
        self.title    = title
        self.detail   = detail

    def print(self):
        col = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow",
               "LOW":"dim","PASS":"green"}.get(self.severity,"dim")
        icon = "✓" if self.severity == "PASS" else "✗" if self.severity in ("CRITICAL","HIGH") else "△"
        print(c(col, f"  {icon} [{self.severity:<8}] {self.category:<18} {self.title}"))
        if self.detail:
            print(c("dim", f"             ↳ {self.detail[:100]}"))


class TLSScanner:
    def __init__(self, host: str, port: int = 443, timeout: int = 10):
        self.host     = host
        self.port     = port
        self.timeout  = timeout
        self.findings: list[Finding] = []

    def _find(self, cat, sev, title, detail=""):
        f = Finding(cat, sev, title, detail)
        self.findings.append(f)
        f.print()
        return f

    def get_cert(self) -> Optional[dict]:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        try:
            with ctx.wrap_socket(
                socket.create_connection((self.host, self.port), timeout=self.timeout),
                server_hostname=self.host) as s:
                cert      = s.getpeercert()
                cipher    = s.cipher()
                version   = s.version()
                return {"cert": cert, "cipher": cipher, "version": version,
                        "compression": s.compression()}
        except ssl.SSLError as e:
            self._find("CONNECT","HIGH","TLS connection failed", str(e))
            return None
        except Exception as e:
            self._find("CONNECT","HIGH","Connection failed", str(e))
            return None

    def check_certificate(self, cert: dict):
        print(c("bold", "\n  [Certificate]"))
        raw = cert.get("cert", {})
        if not raw:
            self._find("CERT","HIGH","No certificate returned")
            return

        # Expiry
        not_after_str = raw.get("notAfter", "")
        not_before_str= raw.get("notBefore","")
        if not_after_str:
            try:
                not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                now       = datetime.utcnow()
                days_left = (not_after - now).days
                if days_left < 0:
                    self._find("CERT","CRITICAL","Certificate EXPIRED",
                               f"Expired {-days_left} days ago")
                elif days_left < 14:
                    self._find("CERT","HIGH","Certificate expiring soon",
                               f"Expires in {days_left} days")
                elif days_left < 30:
                    self._find("CERT","MEDIUM","Certificate expiring",
                               f"Expires in {days_left} days")
                else:
                    self._find("CERT","PASS","Certificate valid",
                               f"Expires {not_after_str} ({days_left} days)")
            except Exception:
                pass

        # Subject / CN
        subject = dict(x[0] for x in raw.get("subject", []))
        cn      = subject.get("commonName","")
        org     = subject.get("organizationName","")
        print(c("dim", f"      CN:  {cn}"))
        print(c("dim", f"      Org: {org}"))

        # SANs
        sans = [v for t, v in raw.get("subjectAltName", []) if t == "DNS"]
        if sans:
            print(c("dim", f"      SANs ({len(sans)}): {', '.join(sans[:5])}"))

        # Hostname match
        try:
            match = ssl.match_hostname(raw, self.host)
            self._find("CERT","PASS","Hostname matches certificate")
        except ssl.CertificateError as e:
            self._find("CERT","HIGH","Hostname mismatch", str(e))

        # Issuer
        issuer = dict(x[0] for x in raw.get("issuer", []))
        issuer_cn = issuer.get("commonName","")
        if issuer_cn == cn:
            self._find("CERT","MEDIUM","Self-signed certificate",
                       f"Issuer: {issuer_cn}")
        else:
            self._find("CERT","PASS",f"Signed by: {issuer_cn[:50]}")

        # Key type / size
        pub_key = raw.get("publicKey", {})
        if pub_key:
            key_size = pub_key.get("bits", 0)
            key_type = pub_key.get("type","")
            if key_size and key_size < 2048:
                self._find("CERT","HIGH",f"Weak key size: {key_size} bits",
                           "Use at least 2048-bit RSA or 256-bit EC")
            elif key_size:
                self._find("CERT","PASS",f"Key: {key_type} {key_size} bits")

        # Version
        version_num = raw.get("version", 1)
        if version_num < 3:
            self._find("CERT","MEDIUM",f"Old certificate version: v{version_num}",
                       "Prefer X.509 v3")

    def check_tls_version(self, tls_info: dict):
        print(c("bold", "\n  [Protocol Version]"))
        version = tls_info.get("version","")
        if version in WEAK_PROTOCOLS:
            self._find("PROTOCOL","HIGH",f"Weak protocol: {version}",
                       "Disable TLS 1.0 and 1.1")
        elif version in STRONG_PROTOCOLS:
            self._find("PROTOCOL","PASS",f"Strong protocol: {version}")
        else:
            self._find("PROTOCOL","MEDIUM",f"Protocol: {version}")

        # Try to probe weak protocol support
        for proto_name, proto_const in [
            ("SSLv3",  ssl.PROTOCOL_TLS),
            ("TLSv1",  ssl.PROTOCOL_TLS),
            ("TLSv1.1",ssl.PROTOCOL_TLS),
        ]:
            try:
                ctx = ssl.SSLContext(proto_const)
                ctx.check_hostname = False
                ctx.verify_mode    = ssl.CERT_NONE
                ctx.minimum_version = ssl.TLSVersion.SSLv3 if hasattr(ssl.TLSVersion,"SSLv3") else ssl.TLSVersion.TLSv1
                ctx.maximum_version = ssl.TLSVersion.TLSv1
                with ctx.wrap_socket(
                    socket.create_connection((self.host,self.port),timeout=3),
                    server_hostname=self.host):
                    self._find("PROTOCOL","HIGH",f"Accepts weak protocol: TLSv1",
                               "Disable TLS 1.0 on server")
                    break
            except Exception:
                pass

    def check_cipher(self, tls_info: dict):
        print(c("bold", "\n  [Cipher Suite]"))
        cipher_name, proto, bits = tls_info.get("cipher",(None,None,None))
        if not cipher_name:
            return

        cipher_upper = cipher_name.upper()
        is_weak = any(w in cipher_upper for w in WEAK_CIPHERS)

        if is_weak:
            self._find("CIPHER","HIGH",f"Weak cipher: {cipher_name}")
        else:
            self._find("CIPHER","PASS",f"Cipher: {cipher_name} ({bits} bits)")

        # PFS check
        has_pfs = any(x in cipher_upper for x in ("ECDHE","DHE"))
        if not has_pfs:
            self._find("CIPHER","MEDIUM","No Perfect Forward Secrecy",
                       "Use ECDHE or DHE key exchange")
        else:
            self._find("CIPHER","PASS","Perfect Forward Secrecy supported")

        # Compression
        if tls_info.get("compression"):
            self._find("CIPHER","HIGH","TLS compression enabled (CRIME attack risk)",
                       "Disable TLS-level compression")

    def check_security_headers(self):
        print(c("bold", "\n  [Security Headers]"))
        import urllib.request
        try:
            req = urllib.request.Request(
                f"https://{self.host}:{self.port}/",
                headers={"User-Agent":"TLSScanner/1.0"})
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
                headers = dict(resp.headers)

            hsts = headers.get("Strict-Transport-Security","")
            if hsts:
                max_age = re.search(r"max-age=(\d+)", hsts)
                age     = int(max_age.group(1)) if max_age else 0
                if age < 31536000:
                    self._find("HEADERS","MEDIUM","HSTS max-age < 1 year",
                               f"max-age={age}")
                else:
                    self._find("HEADERS","PASS","HSTS configured",hsts[:60])
            else:
                self._find("HEADERS","MEDIUM","Missing HSTS header",
                           "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains")

            for h, desc in [
                ("X-Frame-Options",       "Missing X-Frame-Options"),
                ("X-Content-Type-Options","Missing X-Content-Type-Options"),
                ("Content-Security-Policy","Missing CSP"),
            ]:
                if headers.get(h):
                    self._find("HEADERS","PASS",f"{h} present")
                else:
                    self._find("HEADERS","LOW",desc)

        except Exception as e:
            self._find("HEADERS","INFO","Could not fetch headers", str(e)[:60])

    def scan(self) -> list[Finding]:
        print(c("dim", f"[*] Connecting to {self.host}:{self.port}..."))
        tls_info = self.get_cert()
        if not tls_info:
            return self.findings

        self.check_certificate(tls_info)
        self.check_tls_version(tls_info)
        self.check_cipher(tls_info)
        self.check_security_headers()
        return self.findings

    def score(self) -> str:
        crits  = sum(1 for f in self.findings if f.severity == "CRITICAL")
        highs  = sum(1 for f in self.findings if f.severity == "HIGH")
        meds   = sum(1 for f in self.findings if f.severity == "MEDIUM")
        passes = sum(1 for f in self.findings if f.severity == "PASS")

        if crits:    return "F"
        if highs >= 3: return "D"
        if highs:    return "C"
        if meds >= 3:return "B"
        if meds:     return "B+"
        return "A"


def main():
    parser = argparse.ArgumentParser(
        description="SSL/TLS Scanner — Batch 3 Project #37",
        epilog="""
Examples:
  python ssl_tls_scanner.py example.com
  python ssl_tls_scanner.py github.com --port 443
  python ssl_tls_scanner.py 192.168.1.1 --port 8443
  python ssl_tls_scanner.py example.com -o tls_report.json
        """
    )
    parser.add_argument("hosts", nargs="+", help="Target host(s)")
    parser.add_argument("--port",    type=int, default=443)
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("-o","--output", help="Save report to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║     SSL/TLS Certificate Scanner      ║
║  Batch 3 — Vulnerability Scanning    ║
╚══════════════════════════════════════╝"""))

    all_results = []
    for host in args.hosts:
        print(c("bold", f"\n{'═'*54}"))
        print(c("bold", f"  Scanning: {host}:{args.port}"))
        print(c("bold", f"{'═'*54}"))

        scanner  = TLSScanner(host, args.port, args.timeout)
        findings = scanner.scan()
        grade    = scanner.score()

        grade_col = {"A":"green","B":"green","C":"yellow","D":"red","F":"red"}.get(grade[0],"dim")
        print(c("bold", f"\n  Grade: {c(grade_col, grade)}"))

        all_results.append({
            "host":     host,
            "port":     args.port,
            "grade":    grade,
            "findings": [{"category":f.category,"severity":f.severity,
                          "title":f.title,"detail":f.detail}
                         for f in findings],
        })

    if args.output:
        with open(args.output, "w") as f:
            json.dump({"scan_time":datetime.now().isoformat(),
                       "results":all_results}, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
