#!/usr/bin/env python3
"""
Project #91 — CAPTCHA Breaking Analysis Tool
Batch 3: Vulnerability Scanning & Analysis
Studies CAPTCHA implementations for weaknesses:
  - reCAPTCHA v2/v3 bypass detection
  - Audio CAPTCHA availability
  - Token reuse analysis
  - Missing CAPTCHA on critical forms
  - Weak custom CAPTCHA implementations
"""

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from html.parser import HTMLParser
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

UA = "Mozilla/5.0 (compatible; CAPTCHAAnalyzer/1.0)"

# CAPTCHA signatures
CAPTCHA_SIGS = {
    "recaptcha_v2": [
        re.compile(r'class="g-recaptcha"', re.I),
        re.compile(r'data-sitekey=', re.I),
        re.compile(r'api\.js\?render=', re.I),
        re.compile(r'google\.com/recaptcha/api\.js', re.I),
    ],
    "recaptcha_v3": [
        re.compile(r'grecaptcha\.execute\s*\(', re.I),
        re.compile(r'api\.js\?render=', re.I),
    ],
    "hcaptcha": [
        re.compile(r'hcaptcha\.com/1/api\.js', re.I),
        re.compile(r'class="h-captcha"', re.I),
    ],
    "cloudflare_turnstile": [
        re.compile(r'challenges\.cloudflare\.com', re.I),
        re.compile(r'cf-turnstile', re.I),
    ],
    "custom_math": [
        re.compile(r'(\d+)\s*[\+\-\*]\s*(\d+)\s*[=?]', re.I),
        re.compile(r'what is \d+', re.I),
    ],
    "image_captcha": [
        re.compile(r'captcha\.png|captcha\.jpg|captcha\.gif', re.I),
        re.compile(r'name="captcha".*type="text"', re.I),
        re.compile(r'<img[^>]+captcha', re.I),
    ],
    "text_captcha": [
        re.compile(r'type="text".*captcha|captcha.*type="text"', re.I),
        re.compile(r'name="captcha_code"', re.I),
    ],
    "audio_captcha": [
        re.compile(r'audio.*captcha|captcha.*audio', re.I),
    ],
}

WEAK_INDICATORS = {
    "simple_math": re.compile(r'(\d+)\s*[\+\-\*]\s*(\d+)', re.I),
    "sequential_token": re.compile(r'captcha.*?value="(\d{4,8})"', re.I),
    "hidden_answer": re.compile(r'type="hidden".*?captcha_answer|captcha_answer.*?type="hidden"', re.I),
    "no_expiry": re.compile(r'captcha.*?max_time|captcha.*?expires', re.I),
}

CRITICAL_FORMS = {
    "login",    "signin",  "register", "signup",
    "password", "reset",   "payment",  "checkout",
    "contact",  "comment", "feedback", "submit",
}


class FormInfo:
    def __init__(self):
        self.action      = ""
        self.method      = "GET"
        self.inputs      = []
        self.has_captcha = False
        self.captcha_type= ""


class PageAnalyzer(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.forms:   list[FormInfo] = []
        self.scripts: list[str]      = []
        self._cur_form: Optional[FormInfo] = None

    def handle_starttag(self, tag, attrs):
        attrs_d = dict(attrs)
        if tag == "form":
            self._cur_form = FormInfo()
            self._cur_form.action = attrs_d.get("action","")
            self._cur_form.method = attrs_d.get("method","get").upper()
            self.forms.append(self._cur_form)
        elif tag == "input" and self._cur_form:
            iname = attrs_d.get("name","").lower()
            itype = attrs_d.get("type","text").lower()
            self._cur_form.inputs.append({
                "name": iname, "type": itype,
                "value": attrs_d.get("value","")
            })
            if "captcha" in iname:
                self._cur_form.has_captcha = True
        elif tag == "div":
            cls = attrs_d.get("class","").lower()
            if "g-recaptcha" in cls or "h-captcha" in cls or "cf-turnstile" in cls:
                if self._cur_form:
                    self._cur_form.has_captcha = True
        elif tag == "script":
            src = attrs_d.get("src","")
            if src:
                self.scripts.append(src)

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur_form = None


def fetch(url: str) -> Optional[tuple]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read(65536).decode("utf-8", errors="ignore")
            return body, dict(resp.headers), resp.status
    except Exception:
        return None


def detect_captcha_type(body: str, scripts: list) -> list[str]:
    found = []
    combined = body + " ".join(scripts)
    for ctype, patterns in CAPTCHA_SIGS.items():
        for pat in patterns:
            if pat.search(combined):
                found.append(ctype)
                break
    return list(set(found))


def extract_sitekey(body: str) -> Optional[str]:
    m = re.search(r'data-sitekey=["\']([^"\']+)', body)
    if m:
        return m.group(1)
    m = re.search(r'grecaptcha\.execute\(["\']([^"\']+)', body)
    if m:
        return m.group(1)
    return None


class CAPTCHAAnalyzer:
    def __init__(self, target: str, verbose: bool):
        self.target   = target.rstrip("/")
        self.verbose  = verbose
        self.findings: list[dict] = []
        self.pages_checked = 0

    def _add(self, sev: str, title: str, url: str = "",
              detail: str = "", recommendation: str = ""):
        entry = {
            "severity": sev, "title": title,
            "url": url, "detail": detail,
            "recommendation": recommendation,
            "time": datetime.now().isoformat(),
        }
        self.findings.append(entry)
        col = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow",
               "LOW":"dim","INFO":"dim","PASS":"green"}.get(sev,"dim")
        icon = {"CRITICAL":"✖","HIGH":"⚠","MEDIUM":"△","LOW":"○",
                "INFO":"·","PASS":"✓"}.get(sev,"·")
        print(c(col, f"  {icon} [{sev:<8}] {title}"))
        if url and self.verbose:
            print(c("dim", f"             URL: {url[:70]}"))
        if detail:
            print(c("dim", f"             {detail[:100]}"))
        if recommendation and sev not in ("PASS","INFO"):
            print(c("cyan", f"             Rec: {recommendation[:100]}"))

    def analyze_page(self, url: str, label: str = ""):
        result = fetch(url)
        if not result:
            return
        body, headers, status = result
        self.pages_checked += 1
        page_label = label or url.replace(self.target,"") or "/"

        # Detect CAPTCHA
        parser = PageAnalyzer(url)
        try:
            parser.feed(body)
        except Exception:
            pass
        captcha_types = detect_captcha_type(body, parser.scripts)

        if self.verbose:
            print(c("dim", f"\n  [*] Analyzing: {page_label}"))

        # Check each form
        for i, form in enumerate(parser.forms):
            form_name = form.action.split("/")[-1].lower() or f"form{i}"
            is_critical = any(kw in form_name or
                              any(kw in inp["name"] for inp in form.inputs)
                              for kw in CRITICAL_FORMS)

            has_captcha = (form.has_captcha or
                           any(ctype for ctype in captcha_types))

            if is_critical:
                if not has_captcha:
                    self._add("HIGH",
                              f"Critical form without CAPTCHA: {page_label}",
                              url=url,
                              detail=f"Form action={form.action} has {len(form.inputs)} inputs",
                              recommendation="Add CAPTCHA to protect against automated abuse")
                else:
                    self._add("PASS",
                              f"CAPTCHA present on critical form: {page_label}",
                              url=url)

        # Analyze CAPTCHA quality
        for ctype in captcha_types:
            if ctype == "recaptcha_v2":
                sitekey = extract_sitekey(body)
                self._add("INFO",
                          f"reCAPTCHA v2 detected",
                          url=url,
                          detail=f"Sitekey: {sitekey[:30] + '...' if sitekey else 'not found'}")

                # Check for audio fallback (accessibility bypass vector)
                if "audio" in body.lower() and "recaptcha" in body.lower():
                    self._add("MEDIUM",
                              "reCAPTCHA audio challenge available",
                              url=url,
                              detail="Audio CAPTCHAs can be transcribed by services like Google STT",
                              recommendation="Consider reCAPTCHA v3 for higher security")

            elif ctype == "recaptcha_v3":
                self._add("INFO","reCAPTCHA v3 detected (score-based)",url=url)

                # Check score threshold hints
                m = re.search(r"(?:threshold|score)['\"\s:=]+([0-9.]+)", body, re.I)
                if m:
                    score = float(m.group(1))
                    if score < 0.5:
                        self._add("MEDIUM",
                                  f"reCAPTCHA v3 low threshold: {score}",
                                  url=url,
                                  recommendation="Use threshold ≥ 0.5 for bot detection")

            elif ctype == "custom_math":
                self._add("HIGH",
                          "Weak math CAPTCHA detected",
                          url=url,
                          detail="Simple arithmetic CAPTCHAs are trivially solvable by bots",
                          recommendation="Replace with reCAPTCHA v3 or hCaptcha")

            elif ctype == "image_captcha":
                self._add("MEDIUM",
                          "Custom image CAPTCHA detected",
                          url=url,
                          detail="Custom image CAPTCHAs may be weaker than enterprise solutions",
                          recommendation="Consider Google reCAPTCHA or hCaptcha")

            elif ctype == "hcaptcha":
                self._add("INFO","hCaptcha detected (privacy-friendly alternative)",url=url)

            elif ctype == "cloudflare_turnstile":
                self._add("INFO","Cloudflare Turnstile detected",url=url)

        # Weak CAPTCHA patterns
        for weak_name, pat in WEAK_INDICATORS.items():
            if pat.search(body):
                if weak_name == "hidden_answer":
                    self._add("CRITICAL",
                              "CAPTCHA answer in hidden form field",
                              url=url,
                              detail="Answer is visible in page source — trivially bypassable",
                              recommendation="Never expose CAPTCHA answer client-side")
                elif weak_name == "sequential_token":
                    self._add("HIGH",
                              "Sequential/numeric CAPTCHA token",
                              url=url,
                              detail="Predictable tokens can be enumerated",
                              recommendation="Use cryptographically random tokens")

        # Check CAPTCHA on login/register without form detection
        if not parser.forms and any(kw in url.lower() for kw in CRITICAL_FORMS):
            if not captcha_types:
                self._add("MEDIUM",
                          f"Possible critical page without CAPTCHA: {page_label}",
                          url=url,
                          detail="Page URL suggests sensitive form, no CAPTCHA signatures found")

        # Token reuse check (same CAPTCHA on multiple requests)
        if captcha_types and "recaptcha_v2" in captcha_types:
            # Check if form action validates token server-side hint
            if "g-recaptcha-response" not in body:
                self._add("INFO",
                          "reCAPTCHA server-side validation cannot be confirmed",
                          url=url,
                          detail="Ensure g-recaptcha-response is validated on backend",
                          recommendation="Always validate reCAPTCHA tokens server-side")

    def check_bypass_indicators(self):
        """Check for common server-side bypass indicators."""
        print(c("bold", "\n  [Bypass Indicators]"))

        # Submit without CAPTCHA token
        for ep in ["/login", "/register", "/contact", "/comment"]:
            url = self.target + ep
            result = fetch(url)
            if not result:
                continue
            body, hdrs, status = result

            if status == 200:
                # Try POST without captcha token
                import urllib.parse as up
                data = up.urlencode({"username":"test","password":"test"}).encode()
                try:
                    req  = urllib.request.Request(
                        url, data=data, method="POST",
                        headers={"User-Agent":UA,
                                 "Content-Type":"application/x-www-form-urlencoded"})
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        resp_body = resp.read(4096).decode("utf-8","ignore")
                        # If we get a response suggesting success (redirect, token, etc.)
                        if resp.status in (200, 302) and "captcha" not in resp_body.lower():
                            self._add("HIGH",
                                      f"POST to {ep} accepted without CAPTCHA",
                                      url=url,
                                      detail="Server did not reject request missing CAPTCHA token",
                                      recommendation="Validate CAPTCHA token on every POST")
                except Exception:
                    pass
            time.sleep(0.1)

    def run(self) -> list[dict]:
        print(c("dim", f"[*] Analyzing CAPTCHA implementations on: {self.target}"))

        # Check key pages
        pages_to_check = {
            "/":           "Homepage",
            "/login":      "Login",
            "/register":   "Register",
            "/signup":     "Signup",
            "/contact":    "Contact",
            "/password":   "Password Reset",
            "/forgot":     "Forgot Password",
            "/comment":    "Comment",
            "/checkout":   "Checkout",
        }
        print(c("bold", "\n  [Page Analysis]"))
        for path, label in pages_to_check.items():
            self.analyze_page(self.target + path, label)
            time.sleep(0.05)

        self.check_bypass_indicators()
        return self.findings


def main():
    parser = argparse.ArgumentParser(
        description="CAPTCHA Analysis Tool — Batch 3 Project #91",
        epilog="""
Examples:
  python captcha_analyzer.py https://example.com
  python captcha_analyzer.py http://localhost:8080 --verbose
  python captcha_analyzer.py https://target.com -o captcha_report.json
        """
    )
    parser.add_argument("target", help="Target base URL")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("-o","--output")
    args = parser.parse_args()

    if not args.target.startswith(("http://","https://")):
        args.target = "https://" + args.target

    print(c("cyan", """
╔══════════════════════════════════════╗
║    CAPTCHA Breaking Analysis Tool    ║
║  Batch 3 — Vulnerability Scanning    ║
╚══════════════════════════════════════╝"""))
    print(c("dim", "[*] Note: This tool analyzes CAPTCHA weakness, not bypasses."))
    print(c("dim", "[*] For security research and penetration testing only.\n"))
    print(f"  {'Severity':<12} {'Finding'}")
    print("  " + "─" * 65)

    analyzer = CAPTCHAAnalyzer(args.target, args.verbose)
    findings = analyzer.run()

    from collections import Counter
    by_sev   = Counter(f["severity"] for f in findings)

    print(c("bold", f"\n══ Analysis Complete ══════════════════════════"))
    print(f"  Pages analyzed : {analyzer.pages_checked}")
    print(f"  Total findings : {len(findings)}")
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        if by_sev[sev]:
            col = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim"}[sev]
            print(f"    {c(col,sev):<22} {by_sev[sev]}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump({
                "target":    args.target,
                "scan_time": datetime.now().isoformat(),
                "findings":  findings,
            }, f, indent=2)
        print(c("cyan", f"\n[*] Report saved to {args.output}"))


if __name__ == "__main__":
    main()
