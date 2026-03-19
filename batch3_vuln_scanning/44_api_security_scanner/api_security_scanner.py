#!/usr/bin/env python3
"""
Project #44 / #83 / #76 — Full Stack API & Web Application Security Scanner
Batch 3: Vulnerability Scanning & Analysis
Covers: OWASP API Top 10, OWASP Web Top 10, auth bypass,
broken object-level auth, rate limiting, JWT analysis,
mass assignment, and endpoint enumeration.
"""

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

SEV_COL = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim","PASS":"green"}
UA = "Mozilla/5.0 (compatible; APISecurityScanner/1.0)"

# Common API endpoint patterns to probe
API_ENDPOINTS = [
    "/api", "/api/v1", "/api/v2", "/api/v3",
    "/v1", "/v2", "/swagger", "/swagger-ui",
    "/swagger.json", "/openapi.json", "/api-docs",
    "/graphql", "/graphiql", "/.well-known/openid-configuration",
    "/auth", "/login", "/register", "/token", "/oauth/token",
    "/admin", "/admin/api", "/internal",
    "/api/users", "/api/user", "/api/accounts",
    "/api/health", "/api/status", "/api/version",
    "/api/config", "/api/settings", "/api/debug",
    "/api/docs", "/api/swagger",
    "/.env", "/config.json", "/settings.json",
    "/robots.txt", "/sitemap.xml",
    "/.git/config", "/.htaccess",
]

# IDOR test IDs
IDOR_IDS = ["0", "1", "2", "99", "100", "-1", "admin", "test",
            "undefined", "null", "true", "false"]

# Mass assignment test fields
MASS_ASSIGN_FIELDS = {
    "role": "admin",
    "is_admin": "true",
    "admin": "true",
    "isAdmin": "true",
    "group": "admin",
    "privilege": "admin",
    "permissions": "all",
    "user_type": "superuser",
}

# Dangerous HTTP methods
DANGEROUS_METHODS = ["TRACE", "TRACK", "PUT", "DELETE", "CONNECT", "OPTIONS"]


class APIFinding:
    def __init__(self, check: str, severity: str, title: str,
                 url: str = "", detail: str = "", evidence: str = ""):
        self.check    = check
        self.severity = severity
        self.title    = title
        self.url      = url
        self.detail   = detail
        self.evidence = evidence[:200]
        self.time     = datetime.now().isoformat()

    def print(self):
        col = SEV_COL.get(self.severity, "dim")
        icon = {"CRITICAL":"✖","HIGH":"⚠","MEDIUM":"△","LOW":"○","PASS":"✓"}.get(self.severity,"·")
        print(c(col, f"  {icon} [{self.severity:<8}] {self.check:<22} {self.title}"))
        if self.url:
            print(c("dim", f"             URL: {self.url[:80]}"))
        if self.detail:
            print(c("dim", f"             {self.detail[:100]}"))
        if self.evidence and self.severity not in ("PASS","LOW"):
            print(c("red", f"             Evidence: {self.evidence[:80]}"))

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items()}


class APIScanner:
    def __init__(self, base_url: str, token: str = None,
                 delay: float = 0.1, verbose: bool = False):
        self.base     = base_url.rstrip("/")
        self.token    = token
        self.delay    = delay
        self.verbose  = verbose
        self.findings: list[APIFinding] = []
        self.discovered_endpoints: list[str] = []
        self.session_cookies: dict = {}

    def _add(self, check, sev, title, url="", detail="", evidence=""):
        f = APIFinding(check, sev, title, url, detail, evidence)
        self.findings.append(f)
        f.print()
        return f

    def _req(self, method: str, url: str, headers: dict = None,
             data: dict = None, timeout: int = 8) -> Optional[tuple]:
        h = {"User-Agent": UA, "Accept": "application/json, */*"}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        if self.session_cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k,v in self.session_cookies.items())
        if headers:
            h.update(headers)

        try:
            if data is not None:
                payload = json.dumps(data).encode()
                h["Content-Type"] = "application/json"
                req = urllib.request.Request(url, data=payload, headers=h, method=method)
            else:
                req = urllib.request.Request(url, headers=h, method=method)

            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body    = resp.read(32768).decode("utf-8", errors="ignore")
                hdrs    = dict(resp.headers)
                return body, hdrs, resp.status
        except urllib.error.HTTPError as e:
            try:
                body = e.read(4096).decode("utf-8", errors="ignore")
                return body, dict(e.headers), e.code
            except Exception:
                return None, {}, e.code
        except Exception:
            return None, {}, 0

    # ── 1. Endpoint discovery ────────────────────────────

    def discover_endpoints(self):
        print(c("bold", "\n  [API-1] Endpoint Discovery"))
        found = []
        for ep in API_ENDPOINTS:
            url  = self.base + ep
            body, hdrs, status = self._req("GET", url)
            if status in range(200, 500) and status != 404:
                found.append((url, status))
                self.discovered_endpoints.append(url)
                col = "green" if status < 300 else "yellow" if status < 400 else "dim"
                if self.verbose:
                    print(c(col, f"    [{status}] {ep}"))
            time.sleep(self.delay)

        if found:
            self._add("ENDPOINT","INFO",
                      f"Discovered {len(found)} accessible endpoints",
                      detail=", ".join(ep for _, ep in [(u,u.replace(self.base,"")) for u, _ in found[:5]]))
        else:
            self._add("ENDPOINT","INFO","No additional endpoints found")

        # Check for exposed docs
        for doc_path in ["/swagger-ui", "/swagger.json", "/openapi.json",
                          "/api-docs", "/graphiql"]:
            url = self.base + doc_path
            body, _, status = self._req("GET", url)
            if status in (200, 301, 302):
                self._add("EXPOSURE","HIGH","API documentation exposed",
                          url=url,
                          detail=f"Unauthenticated access to API docs at {doc_path}",
                          evidence=str(status))
            time.sleep(self.delay)

    # ── 2. Authentication checks ─────────────────────────

    def check_auth(self):
        print(c("bold", "\n  [API-2] Authentication & Authorization"))

        # No auth access
        for ep in ["/api/users", "/api/admin", "/api/v1/users",
                   "/admin", "/api/config", "/api/settings"]:
            url = self.base + ep
            body, hdrs, status = self._req("GET", url)
            if status in (200, 201) and body:
                # Check if response looks like data
                if re.search(r'"(?:id|user|email|name)":', body or ""):
                    self._add("AUTH","HIGH","Unauthenticated data access",
                              url=url,
                              detail=f"Endpoint returns data without auth",
                              evidence=body[:80])
            time.sleep(self.delay)

        # Broken auth: common credentials
        for login_path in ["/api/login", "/api/auth", "/login",
                            "/api/v1/auth/login", "/auth/token"]:
            url = self.base + login_path
            for cred in [{"username":"admin","password":"admin"},
                         {"username":"admin","password":"password"},
                         {"email":"admin@admin.com","password":"admin"}]:
                body, hdrs, status = self._req("POST", url, data=cred)
                if status in (200,201) and body:
                    if re.search(r'"token"|"access_token"|"jwt"', body or "", re.I):
                        self._add("AUTH","CRITICAL","Default credentials accepted",
                                  url=url,
                                  detail=f"Login with {cred}",
                                  evidence=body[:80])
                time.sleep(self.delay)

    # ── 3. JWT analysis ──────────────────────────────────

    def check_jwt(self):
        print(c("bold", "\n  [API-3] JWT Token Analysis"))
        if not self.token:
            self._add("JWT","INFO","No token provided for JWT analysis",
                      detail="Pass --token <jwt> for JWT checks")
            return

        parts = self.token.split(".")
        if len(parts) != 3:
            self._add("JWT","MEDIUM","Token doesn't appear to be JWT format")
            return

        import base64
        def b64d(s):
            s += "=" * (4 - len(s) % 4)
            try:
                return json.loads(base64.urlsafe_b64decode(s))
            except Exception:
                return {}

        header  = b64d(parts[0])
        payload = b64d(parts[1])

        alg = header.get("alg","")
        if alg.lower() == "none":
            self._add("JWT","CRITICAL","JWT uses 'none' algorithm (no signature)",
                      detail="Attacker can forge tokens without a key")
        elif alg.upper() in ("HS256","HS384","HS512"):
            self._add("JWT","MEDIUM","JWT uses symmetric algorithm",
                      detail=f"alg={alg}. Vulnerable to brute force if weak secret")
        elif alg.upper() in ("RS256","RS384","RS512","ES256"):
            self._add("JWT","PASS",f"JWT uses strong asymmetric algorithm: {alg}")

        # Expiry
        exp = payload.get("exp", 0)
        if exp:
            import time as _time
            if exp < _time.time():
                self._add("JWT","MEDIUM","JWT token is expired",
                          detail=f"exp={datetime.fromtimestamp(exp).isoformat()}")
            else:
                days = (exp - _time.time()) / 86400
                if days > 365:
                    self._add("JWT","MEDIUM","JWT expiry very long",
                              detail=f"Expires in {days:.0f} days")
                else:
                    self._add("JWT","PASS",f"JWT expires in {days:.1f} days")
        else:
            self._add("JWT","HIGH","JWT has no expiry (exp claim missing)",
                      detail="Tokens without expiry are valid forever if compromised")

        # Sensitive data in payload
        sensitive_keys = {"password","passwd","secret","key","ssn","credit_card"}
        for k in payload:
            if k.lower() in sensitive_keys:
                self._add("JWT","HIGH",f"Sensitive data in JWT payload: {k}",
                          detail="Never put sensitive data in JWT payload (base64 is not encryption)")

        if self.verbose:
            print(c("dim", f"    Header:  {json.dumps(header)}"))
            print(c("dim", f"    Payload: {json.dumps({k:v for k,v in list(payload.items())[:5]})}"))

    # ── 4. IDOR / Broken Object Level Auth ───────────────

    def check_idor(self):
        print(c("bold", "\n  [API-4] IDOR / Broken Object-Level Auth"))
        for ep in ["/api/users", "/api/user", "/api/account",
                   "/api/orders", "/api/records", "/api/profile"]:
            for oid in IDOR_IDS[:5]:
                url = f"{self.base}{ep}/{oid}"
                body, _, status = self._req("GET", url)
                if status == 200 and body:
                    if len(body) > 20 and re.search(r'"(?:id|email|name|user)":', body):
                        self._add("IDOR","HIGH",f"Possible IDOR: {ep}/{oid}",
                                  url=url,
                                  detail="Object accessible without verified ownership",
                                  evidence=body[:60])
                time.sleep(self.delay)

    # ── 5. Rate limiting ─────────────────────────────────

    def check_rate_limit(self):
        print(c("bold", "\n  [API-5] Rate Limiting"))
        for ep in ["/api/login", "/login", "/api/auth"]:
            url = self.base + ep
            times   = []
            blocked = False
            for i in range(20):
                start  = time.time()
                _, hdrs, status = self._req(
                    "POST", url,
                    data={"username":"test","password":"wrong"})
                times.append(time.time()-start)
                if status == 429:
                    self._add("RATE_LIMIT","PASS",f"Rate limiting active on {ep}",
                              url=url, detail=f"Got 429 after {i+1} requests")
                    blocked = True
                    break
                # Check for rate limit headers
                if any(h in hdrs for h in ["X-RateLimit-Limit","RateLimit-Limit","Retry-After"]):
                    self._add("RATE_LIMIT","PASS","Rate limit headers present",
                              detail=str({k:hdrs[k] for k in hdrs if "limit" in k.lower() or "rate" in k.lower()}))
                    blocked = True
                    break
            if not blocked and times:
                self._add("RATE_LIMIT","HIGH",f"No rate limiting on {ep}",
                          url=url,
                          detail=f"20 requests allowed without throttling")
            time.sleep(self.delay)

    # ── 6. HTTP Methods ───────────────────────────────────

    def check_http_methods(self):
        print(c("bold", "\n  [API-6] HTTP Methods"))
        for ep in ["/", "/api", "/api/v1"]:
            url = self.base + ep
            for method in DANGEROUS_METHODS:
                body, hdrs, status = self._req(method, url)
                if method == "OPTIONS":
                    allow = hdrs.get("Allow","")
                    if allow:
                        self._add("METHODS","INFO",f"Allowed methods: {allow}",url=url)
                elif method == "TRACE" and status == 200:
                    self._add("METHODS","MEDIUM","TRACE method enabled (XST risk)",
                              url=url, detail="Disable TRACE in web server config")
                elif method in ("PUT","DELETE") and status in (200,201,204):
                    self._add("METHODS","HIGH",f"{method} method allowed without auth",
                              url=url,
                              detail=f"Unauthenticated {method} accepted")
                time.sleep(self.delay)

    # ── 7. Security headers ───────────────────────────────

    def check_security_headers(self):
        print(c("bold", "\n  [API-7] Security Headers"))
        body, hdrs, status = self._req("GET", self.base)
        required = {
            "X-Content-Type-Options":    ("MEDIUM","Prevents MIME sniffing"),
            "X-Frame-Options":           ("LOW",   "Prevents clickjacking"),
            "Strict-Transport-Security": ("MEDIUM","Enforces HTTPS"),
            "Content-Security-Policy":   ("MEDIUM","Mitigates XSS"),
        }
        for h, (sev, desc) in required.items():
            if h in hdrs:
                self._add("HEADERS","PASS",f"{h} present",
                          detail=hdrs[h][:60])
            else:
                self._add("HEADERS",sev,f"Missing: {h}",
                          detail=desc)

        # Server header info disclosure
        server = hdrs.get("Server","")
        if server:
            self._add("HEADERS","LOW","Server header discloses info",
                      detail=f"Server: {server}")

        # X-Powered-By
        xpb = hdrs.get("X-Powered-By","")
        if xpb:
            self._add("HEADERS","LOW","X-Powered-By discloses tech",
                      detail=f"X-Powered-By: {xpb}")

    # ── 8. Mass assignment ────────────────────────────────

    def check_mass_assignment(self):
        print(c("bold", "\n  [API-8] Mass Assignment"))
        for ep in ["/api/register", "/api/user", "/api/profile",
                   "/api/update", "/api/v1/users"]:
            url  = self.base + ep
            body, _, status = self._req("POST", url, data=MASS_ASSIGN_FIELDS)
            if status in (200, 201) and body:
                if re.search(r'"(?:role|admin|privilege)".*admin', body or "", re.I):
                    self._add("MASS_ASSIGN","CRITICAL","Mass assignment to privileged fields",
                              url=url,
                              detail="Server accepted and reflected admin role assignment",
                              evidence=body[:80])
            time.sleep(self.delay)

    # ── 9. GraphQL introspection ─────────────────────────

    def check_graphql(self):
        for ep in ["/graphql", "/api/graphql"]:
            url  = self.base + ep
            body, _, status = self._req("POST", url, data={
                "query": "{ __schema { types { name } } }"})
            if status == 200 and body and "__schema" in (body or ""):
                self._add("GRAPHQL","MEDIUM","GraphQL introspection enabled",
                          url=url,
                          detail="Exposes full schema to attackers",
                          evidence=body[:80])
            time.sleep(self.delay)

    # ── 10. Sensitive data exposure ───────────────────────

    def check_data_exposure(self):
        print(c("bold", "\n  [API-9] Sensitive Data Exposure"))
        for ep in self.discovered_endpoints + [self.base]:
            body, hdrs, status = self._req("GET", ep)
            if not body or status >= 400:
                continue
            # Look for leaked secrets
            patterns = {
                "API Key":     re.compile(r'(?:api[_-]?key|apikey)["\s:=]+["\']?([A-Za-z0-9_\-]{20,})', re.I),
                "Secret":      re.compile(r'(?:secret|password|passwd)["\s:=]+["\']?([^\s"\']{8,})', re.I),
                "JWT":         re.compile(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'),
                "AWS Key":     re.compile(r'AKIA[0-9A-Z]{16}'),
                "Private Key": re.compile(r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----'),
            }
            for name, pat in patterns.items():
                m = pat.search(body)
                if m:
                    self._add("DATA_EXPOSURE","CRITICAL",
                              f"Exposed {name} in response",
                              url=ep,
                              evidence=m.group(0)[:40] + "...")
            time.sleep(self.delay)

    def run_all(self):
        print(c("dim", f"[*] Target: {self.base}"))
        print(c("dim", f"[*] Token:  {'set' if self.token else 'none'}"))
        print(c("dim", f"[*] Delay:  {self.delay}s\n"))
        print(f"  {'Status':<12} {'Check':<24} {'Finding'}")
        print("  " + "─" * 70)

        self.discover_endpoints()
        self.check_auth()
        self.check_jwt()
        self.check_idor()
        self.check_rate_limit()
        self.check_http_methods()
        self.check_security_headers()
        self.check_mass_assignment()
        self.check_graphql()
        self.check_data_exposure()

        return self.findings


def main():
    parser = argparse.ArgumentParser(
        description="API Security Scanner — Batch 3 Projects #44/#76/#83",
        epilog="""
Examples:
  python api_security_scanner.py http://localhost:8080
  python api_security_scanner.py https://api.target.com --token eyJ...
  python api_security_scanner.py http://target.com --checks auth jwt rate
  python api_security_scanner.py http://target.com -o report.json
        """
    )
    parser.add_argument("target", help="Base URL of target API")
    parser.add_argument("--token",   help="JWT/Bearer token for auth checks")
    parser.add_argument("--delay",   type=float, default=0.15)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("-o","--output")
    args = parser.parse_args()

    if not args.target.startswith(("http://","https://")):
        args.target = "http://" + args.target

    print(c("cyan", """
╔══════════════════════════════════════╗
║   Full-Stack API Security Scanner    ║
║  Batch 3 — Vulnerability Scanning    ║
║  Covers: OWASP API Top 10 + Web Top  ║
╚══════════════════════════════════════╝"""))

    scanner  = APIScanner(args.target, args.token, args.delay, args.verbose)
    start    = time.time()
    findings = scanner.run_all()
    elapsed  = time.time() - start

    by_sev = defaultdict(list)
    for f in findings:
        by_sev[f.severity].append(f)

    print(c("bold", f"\n══ Scan Complete ═══════════════════════════════"))
    print(f"  Target   : {args.target}")
    print(f"  Duration : {elapsed:.1f}s")
    print(f"  Findings : {len(findings)}")
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        if by_sev[sev]:
            print(f"    {c(SEV_COL[sev],sev):<22} {len(by_sev[sev])}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump({
                "target":    args.target,
                "scan_time": datetime.now().isoformat(),
                "duration_s":round(elapsed,1),
                "findings":  [f.to_dict() for f in findings],
            }, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
