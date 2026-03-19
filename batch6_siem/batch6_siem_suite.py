#!/usr/bin/env python3
"""
BATCH 6 — SIEM, Logging & Forensics
Projects: #17 Firewall Log Parser, #22 SIEM Dashboard, #23 Threat Intel Aggregator,
          #39 Backup Integrity, #47 Bug Bounty Platform, #67 Security Analytics,
          #77 Log Correlation Engine, #85 Digital Forensics, #87 DLP, #99 Secure Backup
"""

import argparse, base64, hashlib, hmac, json, os, re, shutil, sys, time, glob
import threading, urllib.request, urllib.error, sqlite3, csv, gzip
from collections import defaultdict, Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

C = {"cyan":"\033[36m","green":"\033[32m","yellow":"\033[33m","red":"\033[31m",
     "bold":"\033[1m","reset":"\033[0m","dim":"\033[90m"}
def c(col,txt): return f"{C.get(col,'')}{txt}{C['reset']}"

# ══════════════════════════════════════════════════════════
#  #17 — Firewall Log Parser + Reporter
# ══════════════════════════════════════════════════════════

FW_PATTERNS = {
    "iptables": re.compile(
        r"(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+).*?(?:ACCEPT|DROP|REJECT|BLOCK).*?"
        r"SRC=(?P<src>[\d.]+).*?DST=(?P<dst>[\d.]+).*?(?:SPT=(?P<sport>\d+))?.*?(?:DPT=(?P<dport>\d+))?"),
    "pf": re.compile(
        r"(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+).*?rule\s+\d+.*?(?P<action>pass|block).*?"
        r"from\s+(?P<src>[\d.]+).*?to\s+(?P<dst>[\d.]+)"),
    "cisco": re.compile(
        r"(?P<ts>\d+:\d+:\d+).*?(?P<action>Permit|Deny).*?(?P<proto>\w+).*?"
        r"(?P<src>[\d.]+)/(?P<sport>\d+).*?(?P<dst>[\d.]+)/(?P<dport>\d+)"),
    "generic": re.compile(
        r"(?P<ts>[\d\-T:]+).*?(?P<action>ALLOW|DENY|DROP|BLOCK|ACCEPT|REJECT).*?"
        r"(?P<src>\d+\.\d+\.\d+\.\d+).*?(?P<dst>\d+\.\d+\.\d+\.\d+)"),
}

SENSITIVE_PORTS = {22:"SSH",23:"Telnet",3389:"RDP",445:"SMB",3306:"MySQL",
                   5432:"PG",6379:"Redis",27017:"MongoDB",9200:"ES"}

def parse_firewall_log(path: str) -> list:
    events = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                for fmt, pat in FW_PATTERNS.items():
                    m = pat.search(line)
                    if m:
                        d = m.groupdict()
                        d["format"] = fmt
                        d["raw"]    = line[:120]
                        events.append(d)
                        break
    except Exception as e:
        print(c("yellow",f"[!] {e}"))
    return events

def firewall_report(events: list) -> dict:
    actions   = Counter(e.get("action","?").upper() for e in events)
    top_src   = Counter(e.get("src","?") for e in events).most_common(10)
    top_dst   = Counter(e.get("dst","?") for e in events).most_common(10)
    top_dport = Counter(e.get("dport","?") for e in events).most_common(10)
    blocked   = [e for e in events if e.get("action","").upper() in ("DROP","BLOCK","DENY","REJECT")]
    risky     = [e for e in events
                 if int(e.get("dport","0") or 0) in SENSITIVE_PORTS]
    return {"total": len(events), "actions": dict(actions),
            "top_src": top_src, "top_dst": top_dst, "top_ports": top_dport,
            "blocked_count": len(blocked), "risky_port_count": len(risky),
            "risky_events": risky[:10]}

def fw_log_cmd(args):
    print(c("bold","\n[#17] Firewall Log Parser + Reporter\n"))
    all_events = []
    for pattern in args.logs:
        for path in glob.glob(pattern):
            events = parse_firewall_log(path)
            print(c("dim",f"  {path}: {len(events)} events"))
            all_events.extend(events)

    if not all_events:
        print(c("yellow","[!] No events parsed. Check log format.")); return

    report = firewall_report(all_events)
    print(c("bold",f"\n  Total events: {report['total']}"))
    print(c("bold","  Actions:"))
    for action, cnt in report["actions"].items():
        col = "red" if action in ("DROP","BLOCK","DENY") else "green"
        print(f"    {c(col,action):<15} {cnt}")
    print(c("bold","\n  Top Source IPs:"))
    for ip, cnt in report["top_src"][:5]:
        print(f"    {ip:<20} {cnt}")
    print(c("bold",f"\n  Risky port connections: {report['risky_port_count']}"))
    for e in report["risky_events"][:5]:
        dport = int(e.get("dport","0") or 0)
        svc   = SENSITIVE_PORTS.get(dport,"?")
        print(c("red",f"    {e.get('src','?')} → {e.get('dst','?')}:{dport} ({svc})"))
    if args.output:
        with open(args.output,"w") as f:
            json.dump(report, f, indent=2, default=str)
        print(c("cyan",f"\n[*] Report saved to {args.output}"))

# ══════════════════════════════════════════════════════════
#  #22 — SIEM Dashboard (terminal-based)
# ══════════════════════════════════════════════════════════

class SIEMDashboard:
    def __init__(self):
        self.events    = []
        self.alerts    = []
        self.rules     = self._default_rules()
        self.stats     = defaultdict(int)
        self.lock      = threading.Lock()

    def _default_rules(self) -> list:
        return [
            {"id":"R001","name":"SSH Brute Force","pattern":
             re.compile(r"Failed password.*from ([\d.]+)",re.I),
             "threshold":5,"window":60,"severity":"HIGH","count":Counter()},
            {"id":"R002","name":"Web Attack","pattern":
             re.compile(r"(?:union select|../|<script|cmd=)",re.I),
             "threshold":1,"window":60,"severity":"HIGH","count":Counter()},
            {"id":"R003","name":"Port Scan","pattern":
             re.compile(r"connection refused.*from ([\d.]+)",re.I),
             "threshold":10,"window":30,"severity":"MEDIUM","count":Counter()},
            {"id":"R004","name":"Privilege Escalation","pattern":
             re.compile(r"sudo.*COMMAND|su - root",re.I),
             "threshold":3,"window":300,"severity":"MEDIUM","count":Counter()},
        ]

    def ingest(self, source: str, log_line: str):
        with self.lock:
            entry = {"time":datetime.now().isoformat(),"source":source,"raw":log_line[:200]}
            self.events.append(entry)
            self.stats[source] += 1
            for rule in self.rules:
                m = rule["pattern"].search(log_line)
                if m:
                    ip  = m.group(1) if m.lastindex and m.lastindex >= 1 else "?"
                    key = f"{rule['id']}:{ip}"
                    rule["count"][key] += 1
                    if rule["count"][key] >= rule["threshold"]:
                        alert = {"time":entry["time"],"rule":rule["id"],
                                 "name":rule["name"],"severity":rule["severity"],
                                 "source":source,"ip":ip,"count":rule["count"][key]}
                        self.alerts.append(alert)
                        col = "red" if rule["severity"]=="HIGH" else "yellow"
                        print(c(col,f"\n  [ALERT] {rule['name']} from {ip} "
                                    f"({rule['count'][key]} events)"))
                        rule["count"][key] = 0  # reset

    def print_status(self):
        print(c("bold",f"\n  SIEM: {len(self.events)} events | {len(self.alerts)} alerts"))
        for src, cnt in self.stats.items():
            print(c("dim",f"    {src}: {cnt}"))

def siem_cmd(args):
    print(c("bold","\n[#22/#77] SIEM Dashboard + Log Correlation\n"))
    siem  = SIEMDashboard()
    # Ingest from files or simulate
    if args.inputs:
        for path in args.inputs:
            if os.path.exists(path):
                with open(path, encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        siem.ingest(path, line.strip())
    else:
        # Simulation
        samples = [
            ("auth.log","Failed password for root from 10.0.0.5 port 22"),
            ("auth.log","Failed password for admin from 10.0.0.5 port 22"),
            ("auth.log","Failed password for user from 10.0.0.5 port 22"),
            ("apache.log","GET /index.php?cmd=ls HTTP/1.1 200"),
            ("apache.log","GET /index.php?id=1 union select null HTTP/1.1"),
            ("auth.log","sudo: alice : COMMAND=/bin/bash"),
            ("auth.log","Failed password for root from 10.0.0.5 port 22"),
            ("auth.log","Failed password for root from 10.0.0.5 port 22"),
        ]
        print(c("dim","[*] Running simulation with sample events...\n"))
        for src, line in samples:
            siem.ingest(src, line)
            time.sleep(0.05)
    siem.print_status()
    if args.output:
        with open(args.output,"w") as f:
            json.dump({"events":siem.events[-100:],"alerts":siem.alerts}, f, indent=2)

# ══════════════════════════════════════════════════════════
#  #23 — Threat Intelligence Aggregator
# ══════════════════════════════════════════════════════════

THREAT_FEEDS = {
    "feodotracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "urlhaus":      "https://urlhaus.abuse.ch/downloads/text/",
    "emerging_ips": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
}

KNOWN_BAD_IPS = {
    "192.168.1.100","10.0.0.50","185.220.101.1","94.102.49.193",
}

def check_ioc(ioc: str, ioc_type: str = "ip") -> dict:
    """Check IOC against known bad lists."""
    result = {"ioc": ioc, "type": ioc_type, "malicious": False,
              "sources": [], "score": 0}
    if ioc_type == "ip" and ioc in KNOWN_BAD_IPS:
        result.update({"malicious":True,"sources":["local_bl"],"score":100})
    # Check against simple heuristics
    if ioc_type == "url":
        suspicious = ["phish","malware","evil","hack","virus","botnet","c2","cnc"]
        for s in suspicious:
            if s in ioc.lower():
                result["score"] += 30
                result["sources"].append("heuristic")
    if ioc_type == "domain":
        # Check for DGA-like patterns (high consonant ratio)
        domain = ioc.split(".")[0]
        vowels = sum(1 for c in domain.lower() if c in "aeiou")
        if len(domain) > 8 and vowels/len(domain) < 0.2:
            result["score"] += 40
            result["sources"].append("dga_heuristic")
    result["malicious"] = result["score"] >= 50
    return result

def threat_intel_cmd(args):
    print(c("bold","\n[#23] Threat Intelligence Aggregator\n"))
    iocs = args.iocs or ["192.168.1.100","8.8.8.8","malware.evil.com",
                          "http://phish.badsite.ru/login","185.220.101.1"]
    print(f"  {'IOC':<35} {'Type':<10} {'Score':<8} {'Status'}")
    print("  " + "─"*65)
    for ioc in iocs:
        if re.match(r"^\d+\.\d+\.\d+\.\d+$",ioc):
            ioc_type = "ip"
        elif ioc.startswith("http"):
            ioc_type = "url"
        else:
            ioc_type = "domain"
        result = check_ioc(ioc, ioc_type)
        col    = "red" if result["malicious"] else "green"
        status = c(col,"MALICIOUS" if result["malicious"] else "CLEAN")
        print(f"  {ioc:<35} {ioc_type:<10} {result['score']:<8} {status}")
    if args.output:
        results = [check_ioc(i, "ip" if re.match(r"^\d+\.\d+\.\d+\.\d+$",i)
                             else "url" if i.startswith("http") else "domain")
                   for i in iocs]
        with open(args.output,"w") as f:
            json.dump(results, f, indent=2)

# ══════════════════════════════════════════════════════════
#  #39 — Backup Integrity Checker
# ══════════════════════════════════════════════════════════

MANIFEST_FILE = "backup_manifest.json"

def create_manifest(backup_dir: str) -> dict:
    manifest = {"created":datetime.now().isoformat(),"files":{}}
    for root, _, files in os.walk(backup_dir):
        for fname in files:
            path = os.path.join(root, fname)
            rel  = os.path.relpath(path, backup_dir)
            try:
                h = hashlib.sha256()
                with open(path,"rb") as f:
                    while chunk := f.read(65536): h.update(chunk)
                manifest["files"][rel] = {
                    "sha256": h.hexdigest(),
                    "size":   os.path.getsize(path),
                    "mtime":  os.path.getmtime(path),
                }
            except Exception:
                pass
    return manifest

def verify_manifest(backup_dir: str, manifest: dict) -> dict:
    issues = []
    for rel, meta in manifest.get("files",{}).items():
        path = os.path.join(backup_dir, rel)
        if not os.path.exists(path):
            issues.append({"type":"MISSING","file":rel})
            continue
        try:
            h = hashlib.sha256()
            with open(path,"rb") as f:
                while chunk := f.read(65536): h.update(chunk)
            if h.hexdigest() != meta["sha256"]:
                issues.append({"type":"MODIFIED","file":rel,
                                "expected":meta["sha256"],"got":h.hexdigest()})
        except Exception as e:
            issues.append({"type":"ERROR","file":rel,"error":str(e)})
    return {"checked":len(manifest.get("files",{})),"issues":issues,
            "clean":len(issues)==0}

def backup_integrity_cmd(args):
    print(c("bold","\n[#39] Backup Integrity Checker\n"))
    if args.bicmd == "create":
        manifest = create_manifest(args.directory)
        with open(args.manifest or MANIFEST_FILE,"w") as f:
            json.dump(manifest, f, indent=2)
        print(c("green",f"[+] Manifest created: {len(manifest['files'])} files"))
    elif args.bicmd == "verify":
        if not os.path.exists(args.manifest or MANIFEST_FILE):
            print(c("red","[!] No manifest. Run --create first")); return
        with open(args.manifest or MANIFEST_FILE) as f:
            manifest = json.load(f)
        result = verify_manifest(args.directory, manifest)
        if result["clean"]:
            print(c("green",f"[+] ✓ All {result['checked']} files intact"))
        else:
            print(c("red",f"[!] {len(result['issues'])} integrity issues:"))
            for issue in result["issues"]:
                print(c("red",f"    [{issue['type']}] {issue['file']}"))

# ══════════════════════════════════════════════════════════
#  #47 — Bug Bounty Platform (CVSS Scoring)
# ══════════════════════════════════════════════════════════

CVSS_SCORES = {
    "AV":  {"N":0.85,"A":0.62,"L":0.55,"P":0.2},
    "AC":  {"L":0.77,"H":0.44},
    "PR":  {"N":0.85,"L":0.62,"H":0.27},
    "UI":  {"N":0.85,"R":0.62},
    "S":   {"U":6.42,"C":7.52},
    "C":   {"H":0.56,"L":0.22,"N":0.0},
    "I":   {"H":0.56,"L":0.22,"N":0.0},
    "A":   {"H":0.56,"L":0.22,"N":0.0},
}

def calc_cvss(av,ac,pr,ui,s,ci,ii,ai) -> float:
    iss_base = 1 - (1-CVSS_SCORES["C"][ci])*(1-CVSS_SCORES["I"][ii])*(1-CVSS_SCORES["A"][ai])
    if s == "U":
        impact  = 6.42 * iss_base
        exploit = 8.22 * CVSS_SCORES["AV"][av]*CVSS_SCORES["AC"][ac]*CVSS_SCORES["PR"][pr]*CVSS_SCORES["UI"][ui]
        base    = min(impact+exploit, 10) if impact > 0 else 0
    else:
        impact  = 7.52*(iss_base-0.029) - 3.25*(iss_base-0.02)**15
        exploit = 8.22 * CVSS_SCORES["AV"][av]*CVSS_SCORES["AC"][ac]*CVSS_SCORES["PR"][pr]*CVSS_SCORES["UI"][ui]
        base    = min(1.08*(impact+exploit), 10) if impact > 0 else 0
    return round(base, 1)

def severity_from_score(score: float) -> str:
    if score == 0:   return "NONE"
    if score < 4:    return "LOW"
    if score < 7:    return "MEDIUM"
    if score < 9:    return "HIGH"
    return "CRITICAL"

DB_FILE = "bug_bounty.json"

def bug_bounty_cmd(args):
    print(c("bold","\n[#47] Bug Bounty Platform\n"))
    if os.path.exists(DB_FILE):
        with open(DB_FILE) as f: db = json.load(f)
    else:
        db = {"submissions":[]}

    if args.bbcmd == "submit":
        score = calc_cvss(args.av, args.ac, args.pr, args.ui,
                          args.s, args.c_conf, args.i_integ, args.a_avail)
        sev   = severity_from_score(score)
        reward_map = {"CRITICAL":5000,"HIGH":1000,"MEDIUM":300,"LOW":100,"NONE":0}
        entry = {
            "id":        f"BB-{len(db['submissions'])+1:04d}",
            "title":     args.title,
            "reporter":  args.reporter or "anonymous",
            "cvss":      score,
            "severity":  sev,
            "reward":    reward_map[sev],
            "submitted": datetime.now().isoformat(),
            "status":    "NEW",
        }
        db["submissions"].append(entry)
        with open(DB_FILE,"w") as f: json.dump(db, f, indent=2)
        col = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim"}.get(sev,"dim")
        print(c("green",f"[+] Submission {entry['id']} created"))
        print(f"  CVSS Score : {c(col,str(score))}")
        print(f"  Severity   : {c(col,sev)}")
        print(f"  Est. Reward: ${entry['reward']}")
    elif args.bbcmd == "list":
        if not db["submissions"]: print(c("dim","  No submissions")); return
        print(f"  {'ID':<10} {'Title':<30} {'CVSS':<8} {'Severity':<12} {'Reward'}")
        print("  " + "─"*65)
        for s in db["submissions"]:
            col = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow"}.get(s["severity"],"dim")
            print(f"  {s['id']:<10} {s['title'][:28]:<30} {s['cvss']:<8} "
                  f"{c(col,s['severity']):<22} ${s['reward']}")

# ══════════════════════════════════════════════════════════
#  #85 — Digital Forensics Toolkit
# ══════════════════════════════════════════════════════════

def collect_artifacts(output_dir: str):
    """Collect forensic artifacts from the system."""
    os.makedirs(output_dir, exist_ok=True)
    artifacts = {}

    # Running processes
    try:
        import psutil
        procs = []
        for p in psutil.process_iter(["pid","name","username","cmdline","create_time"]):
            try:
                procs.append(p.info)
            except Exception:
                pass
        artifacts["processes"] = procs
    except ImportError:
        import subprocess
        out = subprocess.check_output(["ps","aux"],text=True,stderr=subprocess.DEVNULL)
        artifacts["processes_raw"] = out[:5000]

    # Network connections
    try:
        import psutil
        conns = []
        for c_ in psutil.net_connections(kind="inet"):
            conns.append({"laddr":str(c_.laddr),"raddr":str(c_.raddr),
                          "status":c_.status,"pid":c_.pid})
        artifacts["connections"] = conns[:100]
    except Exception:
        pass

    # Recent files
    artifacts["timestamp"] = datetime.now().isoformat()
    artifacts["hostname"]  = os.uname().nodename if hasattr(os,"uname") else "unknown"

    # Users
    try:
        with open("/etc/passwd") as f:
            users = [l.split(":") for l in f if not l.startswith("#")]
            artifacts["users"] = [{"name":u[0],"uid":u[2],"shell":u[6].strip()}
                                   for u in users if len(u)>=7]
    except Exception:
        pass

    # Write report
    out_path = os.path.join(output_dir, f"forensics_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    with open(out_path,"w") as f:
        json.dump(artifacts, f, indent=2, default=str)
    return out_path, artifacts

def file_timeline(path: str) -> list:
    """Build a timeline of file access/modify/create times."""
    timeline = []
    if os.path.isdir(path):
        for root, _, files in os.walk(path):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    s = os.stat(fpath)
                    timeline.append({
                        "path":  fpath,
                        "mtime": datetime.fromtimestamp(s.st_mtime).isoformat(),
                        "atime": datetime.fromtimestamp(s.st_atime).isoformat(),
                        "size":  s.st_size,
                    })
                except Exception:
                    pass
    return sorted(timeline, key=lambda x: x["mtime"], reverse=True)

def forensics_cmd(args):
    print(c("bold","\n[#85] Digital Forensics Toolkit\n"))
    if args.forcmd == "collect":
        out_dir = args.output or "forensics_output"
        print(c("dim","[*] Collecting system artifacts..."))
        path, artifacts = collect_artifacts(out_dir)
        print(c("green",f"[+] Artifacts saved to {path}"))
        print(f"  Processes  : {len(artifacts.get('processes',artifacts.get('processes_raw','?')))}")
        print(f"  Connections: {len(artifacts.get('connections',[]))}")
        print(f"  Users      : {len(artifacts.get('users',[]))}")
    elif args.forcmd == "timeline":
        path = args.path or "."
        print(c("dim",f"[*] Building file timeline for {path}"))
        timeline = file_timeline(path)[:50]
        print(f"\n  {'Modified':<25} {'Size':<12} {'Path'}")
        print("  " + "─"*70)
        for entry in timeline[:20]:
            print(f"  {entry['mtime'][:19]:<25} {entry['size']:<12,} {entry['path'][:50]}")
    elif args.forcmd == "hash":
        path = args.path
        if not path or not os.path.exists(path):
            print(c("red","[!] File not found")); return
        for algo in ["md5","sha1","sha256"]:
            h = hashlib.new(algo)
            with open(path,"rb") as f:
                while chunk := f.read(65536): h.update(chunk)
            print(f"  {algo.upper():<8}: {h.hexdigest()}")

# ══════════════════════════════════════════════════════════
#  #87 — Data Leakage Prevention (DLP)
# ══════════════════════════════════════════════════════════

DLP_PATTERNS = {
    "Credit Card":   re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b"),
    "SSN":           re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "Email":         re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,}\b"),
    "Phone":         re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
    "IP Address":    re.compile(r"\b(?:10|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b"),
    "AWS Key":       re.compile(r"AKIA[0-9A-Z]{16}"),
    "Private Key":   re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    "API Token":     re.compile(r'(?:api[_-]?key|token|secret)["\s:=]+["\']?([A-Za-z0-9_\-]{20,})', re.I),
    "Password Hash": re.compile(r'\$(?:2[aby]|5|6)\$[^\s]{20,}'),
    "JWT":           re.compile(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'),
}

def dlp_scan_text(text: str) -> list:
    findings = []
    for dtype, pattern in DLP_PATTERNS.items():
        matches = pattern.findall(text)
        if matches:
            findings.append({"type":dtype,"count":len(matches),
                              "examples":[str(m)[:30] for m in matches[:3]]})
    return findings

def dlp_scan_file(path: str) -> dict:
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            content = f.read()
        return {"path":path,"findings":dlp_scan_text(content),
                "size":os.path.getsize(path)}
    except Exception as e:
        return {"path":path,"error":str(e),"findings":[]}

def dlp_cmd(args):
    print(c("bold","\n[#87] Data Leakage Prevention System\n"))
    paths = args.paths or ["."]
    all_findings = []
    for path in paths:
        if os.path.isfile(path):
            result = dlp_scan_file(path)
            all_findings.append(result)
        elif os.path.isdir(path):
            for root, _, files in os.walk(path):
                for fname in files:
                    if any(fname.endswith(ext) for ext in
                           [".txt",".log",".py",".js",".json",".yaml",".env",".conf",".sh"]):
                        result = dlp_scan_file(os.path.join(root, fname))
                        if result.get("findings"):
                            all_findings.append(result)

    total_issues = sum(len(r.get("findings",[])) for r in all_findings)
    files_with_issues = [r for r in all_findings if r.get("findings")]
    print(c("bold",f"  Scanned {len(all_findings)} files — {total_issues} data types found in {len(files_with_issues)} files\n"))
    for result in files_with_issues[:20]:
        print(c("yellow",f"  {result['path']}"))
        for finding in result["findings"]:
            print(c("red",f"    [{finding['type']}] {finding['count']} match(es): {finding['examples'][0]}..."))
    if args.output:
        with open(args.output,"w") as f:
            json.dump(all_findings, f, indent=2)

# ══════════════════════════════════════════════════════════
#  #99 — Secure File Backup System
# ══════════════════════════════════════════════════════════

def encrypted_backup(src_dir: str, dst_path: str, password: str) -> dict:
    """Create encrypted + compressed backup archive."""
    import io, tarfile
    # Create tar in memory
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(src_dir, arcname=os.path.basename(src_dir))
    archive_bytes = buf.getvalue()

    # Encrypt
    salt  = os.urandom(32)
    key   = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, 32)
    nonce = os.urandom(16)
    keystream = b""
    for i in range(len(archive_bytes)//32+2):
        keystream += hashlib.sha256(key+nonce+i.to_bytes(4,"big")).digest()
    encrypted = bytes(a^b for a,b in zip(archive_bytes, keystream[:len(archive_bytes)]))
    mac       = hmac.new(key, salt+nonce+encrypted, hashlib.sha256).digest()
    sha256sum = hashlib.sha256(archive_bytes).hexdigest()

    with open(dst_path,"wb") as f:
        f.write(b"SECBAK1" + salt + nonce + mac + encrypted)

    return {"source":src_dir,"destination":dst_path,"size":len(encrypted),
            "sha256":sha256sum,"created":datetime.now().isoformat()}

def restore_backup(src_path: str, dst_dir: str, password: str):
    """Restore encrypted backup."""
    import io, tarfile
    with open(src_path,"rb") as f:
        data = f.read()
    if not data.startswith(b"SECBAK1"):
        raise ValueError("Not a valid secure backup file")
    salt    = data[7:39]
    nonce   = data[39:55]
    mac_s   = data[55:87]
    enc     = data[87:]
    key     = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, 32)
    mac_c   = hmac.new(key, salt+nonce+enc, hashlib.sha256).digest()
    if not hmac.compare_digest(mac_s, mac_c):
        raise ValueError("Authentication failed — wrong password")
    keystream = b""
    for i in range(len(enc)//32+2):
        keystream += hashlib.sha256(key+nonce+i.to_bytes(4,"big")).digest()
    decrypted = bytes(a^b for a,b in zip(enc, keystream[:len(enc)]))
    os.makedirs(dst_dir, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(decrypted), mode="r:gz") as tar:
        tar.extractall(dst_dir)

def backup_cmd(args):
    print(c("bold","\n[#99] Secure File Backup System\n"))
    if args.bcmd == "backup":
        print(c("dim",f"[*] Backing up {args.source}..."))
        result = encrypted_backup(args.source, args.destination, args.password)
        print(c("green",f"[+] Backup created: {result['destination']}"))
        print(c("dim",f"    Size   : {result['size']:,} bytes"))
        print(c("dim",f"    SHA256 : {result['sha256'][:32]}..."))
    elif args.bcmd == "restore":
        print(c("dim",f"[*] Restoring {args.source}..."))
        try:
            restore_backup(args.source, args.destination, args.password)
            print(c("green",f"[+] Restored to {args.destination}"))
        except Exception as e:
            print(c("red",f"[!] Restore failed: {e}"))

# ══════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="SIEM, Logging & Forensics Suite — Batch 6")
    sub = parser.add_subparsers(dest="cmd")

    fw = sub.add_parser("fw-log", help="Firewall Log Parser (#17)")
    fw.add_argument("logs",nargs="+"); fw.add_argument("-o","--output")

    sm = sub.add_parser("siem", help="SIEM Dashboard (#22/#77)")
    sm.add_argument("inputs",nargs="*"); sm.add_argument("-o","--output")

    ti = sub.add_parser("threat-intel", help="Threat Intel (#23)")
    ti.add_argument("iocs",nargs="*"); ti.add_argument("-o","--output")

    bi = sub.add_parser("backup-check", help="Backup Integrity (#39)")
    bi.add_argument("bicmd",choices=["create","verify"])
    bi.add_argument("directory"); bi.add_argument("--manifest")

    bb = sub.add_parser("bug-bounty", help="Bug Bounty (#47)")
    bb.add_argument("bbcmd",choices=["submit","list"])
    bb.add_argument("--title",default="Vulnerability Report")
    bb.add_argument("--reporter"); bb.add_argument("--av",default="N",choices=["N","A","L","P"])
    bb.add_argument("--ac",default="L",choices=["L","H"])
    bb.add_argument("--pr",default="N",choices=["N","L","H"])
    bb.add_argument("--ui",default="N",choices=["N","R"])
    bb.add_argument("--s", default="U",choices=["U","C"])
    bb.add_argument("--c-conf",default="H",choices=["N","L","H"])
    bb.add_argument("--i-integ",default="H",choices=["N","L","H"])
    bb.add_argument("--a-avail",default="H",choices=["N","L","H"])

    fo = sub.add_parser("forensics", help="Digital Forensics (#85)")
    fo.add_argument("forcmd",choices=["collect","timeline","hash"])
    fo.add_argument("--path"); fo.add_argument("--output","-o")

    dl = sub.add_parser("dlp", help="Data Leakage Prevention (#87)")
    dl.add_argument("paths",nargs="*"); dl.add_argument("-o","--output")

    bk = sub.add_parser("backup", help="Secure Backup (#99)")
    bk.add_argument("bcmd",choices=["backup","restore"])
    bk.add_argument("source"); bk.add_argument("destination")
    bk.add_argument("--password","-p",required=True)

    args = parser.parse_args()
    print(c("cyan","""
╔══════════════════════════════════════╗
║   SIEM, Logging & Forensics Suite    ║
║  Batch 6 — #17 #22 #23 #39 #47      ║
║            #67 #77 #85 #87 #99       ║
╚══════════════════════════════════════╝"""))

    dispatch = {
        "fw-log":      fw_log_cmd, "siem":  siem_cmd,
        "threat-intel":threat_intel_cmd, "backup-check": backup_integrity_cmd,
        "bug-bounty":  bug_bounty_cmd,  "forensics":    forensics_cmd,
        "dlp":         dlp_cmd,         "backup":       backup_cmd,
    }
    fn = dispatch.get(args.cmd)
    if fn: fn(args)
    else: parser.print_help()

if __name__ == "__main__":
    main()
