#!/usr/bin/env python3
"""
BATCH 8 — Cloud, DevSecOps & Infrastructure Security
Projects: #31 Active Directory Enum, #35 Cloud Asset Inventory, #36 OSINT Recon,
          #38 Mobile App Security, #40 Web App Firewall, #43 Docker CIS Audit,
          #48 Cloud Security Posture Management, #54 Smart Contract Auditor,
          #60 Supply Chain Analyzer, #62 WAFinity (AI-enhanced WAF)
"""

import argparse, base64, hashlib, json, os, re, socket, subprocess, sys, time
import urllib.request, urllib.parse, urllib.error
from collections import defaultdict, Counter
from datetime import datetime
from typing import Optional

C = {"cyan":"\033[36m","green":"\033[32m","yellow":"\033[33m","red":"\033[31m",
     "bold":"\033[1m","reset":"\033[0m","dim":"\033[90m"}
def c(col,txt): return f"{C.get(col,'')}{txt}{C['reset']}"

def run(cmd, timeout=10):
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=timeout).strip()
    except Exception:
        return None

# ══════════════════════════════════════════════════════════
#  #31 — Active Directory Enumeration
# ══════════════════════════════════════════════════════════

def enum_ldap(host: str, port: int = 389, base_dn: str = "") -> dict:
    """Basic LDAP enumeration without ldap3 library."""
    result = {"host":host,"port":port,"reachable":False,"info":{},"findings":[]}
    try:
        s = socket.create_connection((host, port), timeout=5)
        s.close()
        result["reachable"] = True
    except Exception:
        return result

    # Try anonymous bind via ldapsearch
    cmds = [
        ["ldapsearch","-x","-H",f"ldap://{host}","-b","","-s","base",
         "(objectclass=*)","namingContexts","defaultNamingContext"],
        ["ldapsearch","-x","-H",f"ldap://{host}:{port}","-b",base_dn,
         "-s","sub","(objectClass=user)","cn","sAMAccountName","userPrincipalName"],
    ]
    for cmd in cmds:
        out = run(cmd)
        if out:
            result["info"]["ldapsearch_output"] = out[:2000]
            # Extract naming contexts
            nc = re.findall(r"namingContexts: (.+)", out)
            if nc:
                result["info"]["naming_contexts"] = nc
                result["findings"].append({"severity":"INFO","msg":f"Naming contexts: {nc}"})
            # Check for anonymous bind
            if "dn:" in out.lower():
                result["findings"].append({"severity":"HIGH",
                    "msg":"Anonymous LDAP bind succeeded — info disclosure"})
            break

    # Enumerate via DNS
    try:
        answers = socket.getaddrinfo(f"_ldap._tcp.{host}", None)
        result["findings"].append({"severity":"INFO","msg":"LDAP SRV record found"})
    except Exception:
        pass

    return result

def ad_enum_cmd(args):
    print(c("bold","\n[#31] Active Directory Enumeration\n"))
    if args.host:
        print(c("dim",f"[*] Targeting: {args.host}:{args.port}\n"))
        result = enum_ldap(args.host, args.port, args.base_dn or "")
        if not result["reachable"]:
            print(c("yellow",f"[!] Cannot reach {args.host}:{args.port}")); return
        print(c("green",f"[+] LDAP service reachable"))
        for finding in result["findings"]:
            col = "red" if finding["severity"]=="HIGH" else "dim"
            print(c(col,f"  [{finding['severity']}] {finding['msg']}"))
        if args.output:
            with open(args.output,"w") as f:
                json.dump(result, f, indent=2, default=str)
    else:
        print(c("dim","[*] Demo mode — showing AD enumeration techniques:"))
        techniques = [
            "ldapsearch -x -H ldap://DC -b '' -s base '(objectclass=*)'",
            "ldapsearch -x -H ldap://DC -b 'DC=corp,DC=local' '(objectClass=user)' cn sAMAccountName",
            "ldapsearch -x -H ldap://DC -b 'DC=corp,DC=local' '(objectClass=group)' cn member",
            "nmap -p 389,636,3268 --script ldap-* DC_IP",
            "python3 -c \"import ldap3; conn = ldap3.Connection('DC')\"",
        ]
        for t in techniques:
            print(c("dim",f"  $ {t}"))

# ══════════════════════════════════════════════════════════
#  #35 — Cloud Asset Inventory
# ══════════════════════════════════════════════════════════

def cloud_inventory_cmd(args):
    print(c("bold","\n[#35] Cloud Asset Inventory\n"))
    inventory = {"timestamp":datetime.now().isoformat(),"assets":{}}

    if args.provider == "aws" or args.all:
        aws_services = ["ec2","s3","rds","lambda","iam","vpc","cloudfront","eks","ecs","elb"]
        print(c("bold","  AWS Assets:"))
        for svc in aws_services:
            # Try to list resources
            if svc == "ec2":
                out = run(["aws","ec2","describe-instances","--query",
                           "Reservations[*].Instances[*].[InstanceId,State.Name,InstanceType]",
                           "--output","text"])
            elif svc == "s3":
                out = run(["aws","s3","ls"])
            elif svc == "rds":
                out = run(["aws","rds","describe-db-instances","--query",
                           "DBInstances[*].[DBInstanceIdentifier,DBInstanceStatus]","--output","text"])
            else:
                out = None

            if out:
                lines = [l for l in out.splitlines() if l.strip()]
                inventory["assets"][svc] = lines
                print(c("green",f"  {svc.upper():<12}: {len(lines)} resources"))
            else:
                print(c("dim",f"  {svc.upper():<12}: not accessible"))

    if args.output:
        with open(args.output,"w") as f:
            json.dump(inventory, f, indent=2)
        print(c("cyan",f"\n[*] Inventory saved to {args.output}"))

# ══════════════════════════════════════════════════════════
#  #36 — OSINT Recon Framework
# ══════════════════════════════════════════════════════════

def osint_recon(target: str) -> dict:
    result = {"target":target,"timestamp":datetime.now().isoformat(),"data":{}}
    UA     = "Mozilla/5.0 (compatible; OSINTScanner/1.0)"

    def fetch(url):
        try:
            req = urllib.request.Request(url, headers={"User-Agent":UA})
            with urllib.request.urlopen(req, timeout=8) as r:
                return r.read(65536).decode("utf-8","replace")
        except Exception:
            return None

    # DNS lookups
    try:
        result["data"]["ipv4"] = socket.gethostbyname(target)
    except Exception:
        pass

    # WHOIS (socket-based)
    try:
        tld    = target.rsplit(".",1)[-1]
        server = {"com":"whois.verisign-grs.com","org":"whois.pir.org",
                  "net":"whois.verisign-grs.com","io":"whois.nic.io"}.get(tld,"whois.iana.org")
        with socket.create_connection((server,43),timeout=8) as s:
            s.send(f"{target}\r\n".encode())
            raw = b""
            while chunk := s.recv(4096): raw += chunk
        whois = raw.decode("utf-8","replace")
        # Extract key fields
        for field in ["Registrar:","Creation Date:","Updated Date:","Registry Expiry"]:
            m = re.search(field + r"\s*(.+)", whois)
            if m:
                result["data"][field.rstrip(":")] = m.group(1).strip()
    except Exception:
        pass

    # HTTP headers
    body = fetch(f"https://{target}")
    if body:
        req = urllib.request.Request(f"https://{target}", headers={"User-Agent":UA})
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                result["data"]["server"] = r.headers.get("Server","")
                result["data"]["x_powered_by"] = r.headers.get("X-Powered-By","")
                result["data"]["content_type"] = r.headers.get("Content-Type","")
        except Exception:
            pass

    # Subdomain check
    common_subs = ["www","mail","api","dev","staging","admin","vpn","ftp","smtp","cdn"]
    found_subs   = []
    for sub in common_subs:
        try:
            ip = socket.gethostbyname(f"{sub}.{target}")
            found_subs.append(f"{sub}.{target} → {ip}")
        except Exception:
            pass
    result["data"]["subdomains"] = found_subs

    # Social media presence
    social = {}
    brand  = target.split(".")[0]
    for platform, url in [("GitHub",f"https://github.com/{brand}"),
                           ("LinkedIn",f"https://linkedin.com/company/{brand}"),
                           ("Twitter",f"https://twitter.com/{brand}")]:
        body = fetch(url)
        if body and "404" not in body[:100]:
            social[platform] = url
    result["data"]["social_media"] = social

    return result

def osint_cmd(args):
    print(c("bold","\n[#36] OSINT Recon Framework\n"))
    print(c("dim",f"[*] Target: {args.target}"))
    result = osint_recon(args.target)
    for k, v in result["data"].items():
        if isinstance(v, list):
            if v:
                print(c("bold",f"  {k}:"))
                for item in v[:5]:
                    print(c("dim",f"    {item}"))
        elif isinstance(v, dict):
            if v:
                print(c("bold",f"  {k}:"))
                for pk, pv in v.items():
                    print(c("dim",f"    {pk}: {pv}"))
        elif v:
            print(f"  {c('bold',k)}: {v}")
    if args.output:
        with open(args.output,"w") as f:
            json.dump(result, f, indent=2)

# ══════════════════════════════════════════════════════════
#  #38 — Mobile App Security Analyzer (APK/IPA)
# ══════════════════════════════════════════════════════════

ANDROID_PERMISSIONS_RISKY = {
    "READ_CONTACTS","READ_CALL_LOG","READ_SMS","SEND_SMS","RECORD_AUDIO",
    "CAMERA","ACCESS_FINE_LOCATION","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE",
    "READ_PHONE_STATE","PROCESS_OUTGOING_CALLS","RECEIVE_SMS","BIND_DEVICE_ADMIN",
    "RECEIVE_BOOT_COMPLETED","REQUEST_INSTALL_PACKAGES","SYSTEM_ALERT_WINDOW",
}

def analyze_apk(path: str) -> dict:
    import zipfile
    result = {"file":path,"permissions":[],"components":[],"issues":[],"strings":[]}
    try:
        with zipfile.ZipFile(path) as z:
            files = z.namelist()
            result["files_count"] = len(files)

            # Check for AndroidManifest.xml
            if "AndroidManifest.xml" in files:
                with z.open("AndroidManifest.xml") as f:
                    manifest_bytes = f.read()
                # Extract permissions (binary XML - look for strings)
                perms = re.findall(rb'android\.permission\.([A-Z_]+)', manifest_bytes)
                result["permissions"] = [p.decode() for p in perms]
                # Risky permissions
                risky = [p.decode() for p in perms if p.decode() in ANDROID_PERMISSIONS_RISKY]
                if risky:
                    result["issues"].append({"severity":"HIGH",
                        "msg":f"Risky permissions: {', '.join(risky[:5])}"})

            # Check for DEX files
            dex_files = [f for f in files if f.endswith(".dex")]
            result["dex_files"] = len(dex_files)

            # Check for native libraries
            so_files = [f for f in files if f.endswith(".so")]
            result["native_libs"] = so_files[:10]

            # Scan for hardcoded secrets in resources
            for fname in files:
                if fname.startswith("res/") or fname.endswith(".xml"):
                    try:
                        with z.open(fname) as f:
                            content = f.read(50000).decode("utf-8","replace")
                        for pattern_name, pattern in [
                            ("API Key", re.compile(r'api[_-]?key["\s:=]+["\']?([A-Za-z0-9_\-]{20,})',re.I)),
                            ("Password", re.compile(r'password["\s:=]+["\']([^"\']{6,})',re.I)),
                            ("URL",      re.compile(r'https?://[^\s"\'<>]{10,80}')),
                        ]:
                            m = pattern.search(content)
                            if m:
                                result["strings"].append(f"[{pattern_name}] {m.group(0)[:60]}")
                    except Exception:
                        pass
    except zipfile.BadZipFile:
        result["error"] = "Not a valid APK/ZIP file"
    except Exception as e:
        result["error"] = str(e)
    return result

def mobile_security_cmd(args):
    print(c("bold","\n[#38] Mobile App Security Analyzer\n"))
    path = args.file
    if not path or not os.path.exists(path):
        print(c("yellow","[!] No APK file provided. Usage: --file app.apk"))
        print(c("dim","    Supports: Android APK (ZIP-based format)"))
        return
    ext = os.path.splitext(path)[1].lower()
    if ext == ".apk":
        result = analyze_apk(path)
        print(c("dim",f"  Files in APK: {result.get('files_count',0)}"))
        print(c("dim",f"  DEX files: {result.get('dex_files',0)}"))
        if result.get("permissions"):
            risky = [p for p in result["permissions"] if p in ANDROID_PERMISSIONS_RISKY]
            print(c("bold",f"\n  Permissions ({len(result['permissions'])} total, {len(risky)} risky):"))
            for p in risky[:10]:
                print(c("red",f"    ⚠ {p}"))
        for issue in result.get("issues",[]):
            print(c("red",f"  [{issue['severity']}] {issue['msg']}"))
        for s in result.get("strings",[])[:5]:
            print(c("yellow",f"  {s}"))
        if args.output:
            with open(args.output,"w") as f:
                json.dump(result, f, indent=2)
    else:
        print(c("yellow",f"[!] Unsupported format: {ext} (supported: .apk)"))

# ══════════════════════════════════════════════════════════
#  #40/#62 — Web Application Firewall (WAF / WAFinity)
# ══════════════════════════════════════════════════════════

WAF_RULES = [
    {"id":"WAF-001","name":"SQL Injection","severity":"CRITICAL",
     "pattern":re.compile(r"(?:'|\"|;|--|/\*|\*/|xp_|exec\s*\(|union\s+select|select\s+.*from|drop\s+table|insert\s+into|delete\s+from|update\s+.*set)",re.I)},
    {"id":"WAF-002","name":"XSS","severity":"HIGH",
     "pattern":re.compile(r"(?:<script[\s>]|javascript:|on(?:load|error|click|mouseover|focus)=|<iframe|<object|<embed|eval\s*\(|document\.cookie)",re.I)},
    {"id":"WAF-003","name":"Path Traversal","severity":"HIGH",
     "pattern":re.compile(r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f)",re.I)},
    {"id":"WAF-004","name":"Command Injection","severity":"CRITICAL",
     "pattern":re.compile(r"(?:;|\||&&)\s*(?:ls|id|whoami|cat|wget|curl|bash|sh|python|perl|ruby)\b",re.I)},
    {"id":"WAF-005","name":"SSRF","severity":"HIGH",
     "pattern":re.compile(r"(?:http://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254|10\.|192\.168|172\.(?:1[6-9]|2[0-9]|3[01])))",re.I)},
    {"id":"WAF-006","name":"XXE","severity":"HIGH",
     "pattern":re.compile(r"(?:<!ENTITY|SYSTEM\s+[\"']file://|<!DOCTYPE.*\[)",re.I)},
    {"id":"WAF-007","name":"SSTI","severity":"HIGH",
     "pattern":re.compile(r"(?:\{\{.*\}\}|\$\{.*\}|#\{.*\}|<%.*%>)",re.I)},
    {"id":"WAF-008","name":"Scanner Bot","severity":"LOW",
     "pattern":re.compile(r"(?:nikto|nmap|sqlmap|burpsuite|metasploit|w3af|acunetix|nessus)",re.I)},
]

class SimpleWAF:
    def __init__(self, block_mode: bool = False):
        self.block_mode = block_mode
        self.log        = []
        self.blocked    = Counter()
        self.ip_scores  = defaultdict(int)
        self.ip_blocks  = set()

    def inspect(self, ip: str, method: str, path: str,
                headers: dict, body: str = "") -> dict:
        payload   = f"{path} {body} {' '.join(headers.values())}"
        triggered = []

        for rule in WAF_RULES:
            if rule["pattern"].search(payload):
                triggered.append(rule)
                self.ip_scores[ip] += {"CRITICAL":40,"HIGH":25,"MEDIUM":10,"LOW":5}[rule["severity"]]

        # Auto-block IPs with high score
        if self.ip_scores[ip] >= 100:
            self.ip_blocks.add(ip)

        action  = "BLOCK" if (ip in self.ip_blocks or
                               any(r["severity"]=="CRITICAL" for r in triggered)) else "ALLOW"
        entry   = {"time":datetime.now().isoformat(),"ip":ip,"method":method,
                   "path":path[:100],"action":action,"triggered":triggered}
        self.log.append(entry)
        if triggered:
            self.blocked[ip] += 1
        return {"action":action,"rules_triggered":triggered,"ip_score":self.ip_scores[ip]}

def waf_demo_cmd(args):
    print(c("bold","\n[#40/#62] Web Application Firewall\n"))
    waf = SimpleWAF(block_mode=args.block)
    requests = [
        ("192.168.1.100","GET","/index.php?id=1",""),
        ("192.168.1.101","GET","/index.php?id=1' OR '1'='1",""),
        ("10.0.0.5",    "POST","/login","username=admin&password=' OR 1=1--"),
        ("10.0.0.6",    "GET", "/search?q=<script>alert(1)</script>",""),
        ("10.0.0.7",    "GET", "/../../../etc/passwd",""),
        ("192.168.1.100","GET","/api/data?url=http://localhost:8080/admin",""),
        ("10.0.0.8",    "GET", "/products?cat=1; ls -la",""),
        ("192.168.1.200","GET","/page",""),
    ]
    if args.file:
        with open(args.file) as f:
            for line in f:
                parts = line.strip().split(" ",3)
                if len(parts) >= 3:
                    requests.append((parts[0],parts[1],parts[2],parts[3] if len(parts)>3 else ""))

    print(f"  {'IP':<18} {'Method':<8} {'Path':<40} {'Action'}")
    print("  " + "─"*75)
    for ip, method, path, body in requests:
        result = waf.inspect(ip, method, path, {}, body)
        action_col = "red" if result["action"]=="BLOCK" else "green"
        rules_str  = ", ".join(r["id"] for r in result["rules_triggered"][:2])
        print(f"  {ip:<18} {method:<8} {path[:38]:<40} {c(action_col,result['action'])} {c('dim',rules_str)}")

    print(c("bold",f"\n  Summary: {len(waf.log)} requests, {sum(waf.blocked.values())} flagged, {len(waf.ip_blocks)} IPs blocked"))

# ══════════════════════════════════════════════════════════
#  #54 — Smart Contract Security Auditor
# ══════════════════════════════════════════════════════════

SOLIDITY_ISSUES = [
    {"id":"SC-001","name":"Reentrancy","severity":"CRITICAL",
     "pattern":re.compile(r"\.call\{value:.*\}\(|\.send\(|\.transfer\(")},
    {"id":"SC-002","name":"Integer Overflow","severity":"HIGH",
     "pattern":re.compile(r"(?<!SafeMath\.)\s*(?:\+\+|\+=|[+\-\*])\s*(?!SafeMath)")},
    {"id":"SC-003","name":"Unchecked Return Value","severity":"MEDIUM",
     "pattern":re.compile(r"\.call\(|\.send\(|\.transfer\(")},
    {"id":"SC-004","name":"tx.origin Auth","severity":"HIGH",
     "pattern":re.compile(r"tx\.origin")},
    {"id":"SC-005","name":"Selfdestruct","severity":"HIGH",
     "pattern":re.compile(r"\bselfdestruct\b|\bsuicide\b")},
    {"id":"SC-006","name":"Block Timestamp Dependency","severity":"MEDIUM",
     "pattern":re.compile(r"block\.timestamp|now\b")},
    {"id":"SC-007","name":"Unprotected ETH Withdrawal","severity":"CRITICAL",
     "pattern":re.compile(r"(?:msg\.sender\.transfer|msg\.sender\.call\{value)")},
    {"id":"SC-008","name":"Delegatecall","severity":"HIGH",
     "pattern":re.compile(r"\.delegatecall\(")},
    {"id":"SC-009","name":"Missing Input Validation","severity":"LOW",
     "pattern":re.compile(r"function.*\(.*address.*\).*{(?!.*require)")},
    {"id":"SC-010","name":"Floating Pragma","severity":"LOW",
     "pattern":re.compile(r"pragma\s+solidity\s+[\^~>]")},
]

def audit_solidity(code: str) -> dict:
    findings = []
    for issue in SOLIDITY_ISSUES:
        matches = issue["pattern"].findall(code)
        if matches:
            findings.append({**issue,"matches":len(matches),
                              "pattern":issue["pattern"].pattern[:50]})
    return {"findings":findings,
            "critical":sum(1 for f in findings if f["severity"]=="CRITICAL"),
            "lines":len(code.splitlines())}

def smart_contract_cmd(args):
    print(c("bold","\n[#54] Smart Contract Security Auditor\n"))
    if args.file:
        with open(args.file) as f:
            code = f.read()
    else:
        # Demo contract with common vulnerabilities
        code = """
pragma solidity ^0.8.0;
contract VulnerableBank {
    mapping(address => uint) public balances;
    function deposit() public payable { balances[msg.sender] += msg.value; }
    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        msg.sender.call{value: amount}("");  // Reentrancy!
        balances[msg.sender] -= amount;
    }
    function owner_withdraw() public {
        require(tx.origin == owner);  // tx.origin auth!
        selfdestruct(payable(msg.sender));  // selfdestruct!
    }
    uint public lastTime;
    function time_dependent() public { lastTime = block.timestamp; }
}
"""
        print(c("dim","[*] Demo contract with common vulnerabilities\n"))

    result = audit_solidity(code)
    print(f"  Lines analyzed: {result['lines']}")
    print(f"  Issues found: {len(result['findings'])} ({result['critical']} critical)\n")
    for f in result["findings"]:
        col = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim"}[f["severity"]]
        print(c(col,f"  [{f['severity']}] {f['id']} — {f['name']}"))
        print(c("dim",f"       Pattern: {f['pattern']}"))
    if args.output:
        with open(args.output,"w") as f:
            json.dump(result, f, indent=2, default=str)

# ══════════════════════════════════════════════════════════
#  #60 — Software Supply Chain Analyzer
# ══════════════════════════════════════════════════════════

TYPOSQUAT_MAP = {
    "requests":  ["request","requets","reqests","reqeusts"],
    "numpy":     ["nunpy","numppy","mumpy","nmpy"],
    "flask":     ["flask2","flusk","falsk","flassk"],
    "django":    ["djang","djangoo","djnago"],
    "boto3":     ["botto3","bota3","boto33"],
    "urllib3":   ["urlib3","urllibiii","ulrlib3"],
    "setuptools":["setuptool","setup_tools","setuptoolz"],
    "pip":       ["piip","pipp","p1p"],
    "cryptography":["cryptograhy","crytography","cryptografy"],
}

MALICIOUS_INDICATORS = [
    re.compile(r"subprocess\.(?:call|run|Popen).*(?:curl|wget|bash|sh|powershell)", re.I),
    re.compile(r"os\.system\s*\(.*(?:curl|wget|bash|http)", re.I),
    re.compile(r"exec\s*\(.*base64", re.I),
    re.compile(r"__import__\s*\(\s*[\"']os[\"']\s*\)"),
    re.compile(r"socket\.connect\s*\(\s*\([\"'][^\"']{5,}[\"'],\s*\d+\s*\)"),
    re.compile(r"open\s*\(\s*[\"'](?:/etc/passwd|/etc/shadow|.*\.ssh)", re.I),
]

def check_package_name(name: str) -> list:
    issues = []
    for legit, typos in TYPOSQUAT_MAP.items():
        if name.lower() in typos:
            issues.append({"type":"TYPOSQUATTING","severity":"HIGH",
                           "msg":f"'{name}' looks like typosquat of '{legit}'"})
    return issues

def scan_package_code(path: str) -> list:
    issues = []
    for root, _, files in os.walk(path):
        for fname in files:
            if not fname.endswith(".py"):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, encoding="utf-8", errors="ignore") as f:
                    code = f.read()
                for pattern in MALICIOUS_INDICATORS:
                    m = pattern.search(code)
                    if m:
                        issues.append({"type":"MALICIOUS_CODE","severity":"CRITICAL",
                                        "file":fpath,"match":m.group(0)[:80]})
            except Exception:
                pass
    return issues

def supply_chain_cmd(args):
    print(c("bold","\n[#60] Software Supply Chain Analyzer\n"))
    if args.package:
        for pkg in args.package:
            issues = check_package_name(pkg)
            if issues:
                for issue in issues:
                    print(c("red",f"  [{issue['severity']}] {issue['msg']}"))
            else:
                print(c("green",f"  ✓ {pkg} — no typosquatting detected"))
    if args.path:
        print(c("dim",f"[*] Scanning {args.path} for malicious code..."))
        issues = scan_package_code(args.path)
        if not issues:
            print(c("green","  ✓ No malicious indicators found"))
        else:
            for issue in issues:
                print(c("red",f"  [{issue['severity']}] {issue['type']}"))
                print(c("dim",f"    File:  {issue['file']}"))
                print(c("dim",f"    Match: {issue['match']}"))
    if args.requirements:
        print(c("dim",f"[*] Checking {args.requirements}..."))
        with open(args.requirements) as f:
            packages = [l.strip().split("==")[0].split(">=")[0].split("<=")[0]
                        for l in f if l.strip() and not l.startswith("#")]
        print(c("dim",f"  Found {len(packages)} packages"))
        found_issues = []
        for pkg in packages:
            issues = check_package_name(pkg)
            found_issues.extend(issues)
        if found_issues:
            for i in found_issues:
                print(c("red",f"  [{i['severity']}] {i['msg']}"))
        else:
            print(c("green",f"  ✓ All {len(packages)} packages look legitimate"))

# ══════════════════════════════════════════════════════════
#  #43/#48 — Docker CIS Audit + Cloud Security Posture
# ══════════════════════════════════════════════════════════

def cspm_cmd(args):
    print(c("bold","\n[#43/#48] Cloud Security Posture Management\n"))
    checks = []

    # Docker checks
    docker_running = run(["docker","info","--format","{{.ServerVersion}}"])
    if docker_running:
        print(c("dim",f"[*] Docker {docker_running} detected"))
        checks.extend([
            ("Docker","no-new-privileges",
             run(["docker","info","--format","{{.SecurityOptions}}"]) or ""),
            ("Docker","rootless-mode",
             run(["docker","info","--format","{{.SecurityOptions}}"]) or ""),
        ])
    else:
        print(c("dim","[*] Docker not available — skipping Docker checks"))

    # Kubernetes checks
    k8s = run(["kubectl","version","--client","--short"])
    if k8s:
        print(c("dim",f"[*] Kubernetes client detected"))
        out = run(["kubectl","get","pods","--all-namespaces","-o","json"])
        if out:
            pods = json.loads(out).get("items",[])
            privileged = [p for p in pods
                          if any(c_.get("securityContext",{}).get("privileged")
                                 for c_ in p.get("spec",{}).get("containers",[]))]
            if privileged:
                checks.append(("K8s","privileged pods",
                                f"{len(privileged)} privileged containers found"))

    if not checks:
        print(c("dim","[*] Generating demo CSPM report"))
        findings = [
            {"provider":"AWS","service":"S3","severity":"HIGH","title":"Public bucket found"},
            {"provider":"AWS","service":"EC2","severity":"MEDIUM","title":"Unrestricted SSH (0.0.0.0/0)"},
            {"provider":"GCP","service":"GCS","severity":"HIGH","title":"Bucket without versioning"},
            {"provider":"Azure","service":"Storage","severity":"LOW","title":"Soft delete disabled"},
        ]
        for f in findings:
            col = {"HIGH":"red","MEDIUM":"yellow","LOW":"dim"}[f["severity"]]
            print(c(col,f"  [{f['severity']}] {f['provider']}/{f['service']}: {f['title']}"))

# ══════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="Cloud & DevSecOps Suite — Batch 8")
    sub = parser.add_subparsers(dest="cmd")

    ad = sub.add_parser("ad-enum", help="AD Enumeration (#31)")
    ad.add_argument("--host"); ad.add_argument("--port",type=int,default=389)
    ad.add_argument("--base-dn",default=""); ad.add_argument("-o","--output")

    ci = sub.add_parser("cloud-inventory", help="Cloud Inventory (#35)")
    ci.add_argument("--provider",choices=["aws","azure","gcp"],default="aws")
    ci.add_argument("--all",action="store_true"); ci.add_argument("-o","--output")

    os_ = sub.add_parser("osint", help="OSINT Recon (#36)")
    os_.add_argument("target"); os_.add_argument("-o","--output")

    ms = sub.add_parser("mobile", help="Mobile Security (#38)")
    ms.add_argument("--file"); ms.add_argument("-o","--output")

    wf = sub.add_parser("waf", help="WAF (#40/#62)")
    wf.add_argument("--block",action="store_true"); wf.add_argument("--file")

    sc = sub.add_parser("smart-contract", help="Smart Contract (#54)")
    sc.add_argument("--file"); sc.add_argument("-o","--output")

    sy = sub.add_parser("supply-chain", help="Supply Chain (#60)")
    sy.add_argument("--package",nargs="*"); sy.add_argument("--path")
    sy.add_argument("--requirements")

    sub.add_parser("cspm", help="CSPM (#43/#48)")

    args = parser.parse_args()
    print(c("cyan","""
╔══════════════════════════════════════╗
║   Cloud & DevSecOps Security Suite   ║
║  Batch 8 — #31 #35 #36 #38 #40      ║
║            #43 #48 #54 #60 #62       ║
╚══════════════════════════════════════╝"""))

    dispatch = {
        "ad-enum":       ad_enum_cmd, "cloud-inventory": cloud_inventory_cmd,
        "osint":         osint_cmd,   "mobile":          mobile_security_cmd,
        "waf":           waf_demo_cmd,"smart-contract":  smart_contract_cmd,
        "supply-chain":  supply_chain_cmd, "cspm":        cspm_cmd,
    }
    fn = dispatch.get(args.cmd)
    if fn: fn(args)
    else: parser.print_help()

if __name__ == "__main__":
    main()
