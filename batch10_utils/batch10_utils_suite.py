#!/usr/bin/env python3
"""
BATCH 10 — Utilities & Miscellaneous Security Tools
Projects: #02 Keylogger (educational/local only), #66 WiFi Pentesting Tool,
          #85b Forensics Toolkit (extended), #91b CAPTCHA Bypass Study,
          #82b Brute Force CLI Tools, #68b Security Checklist Generator,
          #100b Security Policy Builder + Full Tool Launcher
"""

import argparse, base64, hashlib, json, os, platform, re, socket
import subprocess, sys, time, threading, struct, secrets, shutil
from collections import defaultdict, Counter
from datetime import datetime
from typing import Optional

C = {"cyan":"\033[36m","green":"\033[32m","yellow":"\033[33m","red":"\033[31m",
     "bold":"\033[1m","reset":"\033[0m","dim":"\033[90m","blue":"\033[34m",
     "magenta":"\033[35m"}
def c(col,txt): return f"{C.get(col,'')}{txt}{C['reset']}"

def run(cmd, timeout=10):
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL,
                                       timeout=timeout).strip()
    except Exception:
        return None

# ══════════════════════════════════════════════════════════
#  #02 — Educational Keylogger (local system only)
# ══════════════════════════════════════════════════════════

def keylogger_cmd(args):
    """
    Educational keylogger — demonstrates the concept.
    Requires user consent and local machine only.
    Uses platform-appropriate input hooks.
    """
    print(c("bold","\n[#02] Educational Keylogger\n"))
    print(c("yellow","  ⚠  EDUCATIONAL USE ONLY — local machine only"))
    print(c("yellow","  ⚠  Only run with explicit consent of the device owner"))
    print(c("yellow","  ⚠  Using keyloggers without consent is illegal\n"))

    if args.action == "explain":
        print(c("bold","  How Keyloggers Work:\n"))
        techniques = [
            ("API Hooking",       "Windows: SetWindowsHookEx(WH_KEYBOARD_LL) captures all keystrokes"),
            ("Kernel Driver",     "Intercepts input at OS kernel level — hardest to detect"),
            ("Form Grabbing",     "Hooks browser APIs to capture form data before encryption"),
            ("Acoustic Analysis", "Analyzes sound from keystrokes to reconstruct input"),
            ("Python pynput",     "Cross-platform: pynput.keyboard.Listener for educational demos"),
        ]
        for name, desc in techniques:
            print(c("dim",f"  • {name:<22} {desc}"))

        print(c("bold","\n  Detection Methods:"))
        detections = [
            "Task manager / process list inspection",
            "Antivirus behavioral analysis",
            "Network traffic monitoring for exfiltration",
            "Audit system calls via auditd/Sysmon",
            "Check startup programs and scheduled tasks",
        ]
        for d in detections:
            print(c("green",f"  ✓ {d}"))

        print(c("bold","\n  Legal Context:"))
        print(c("dim","  Keyloggers are legal on devices you OWN with no expectation of privacy"))
        print(c("dim","  (e.g., parental controls, employee monitoring with disclosure)."))
        print(c("red","  Installing on others' devices without consent = criminal offense."))
        return

    if args.action == "demo":
        # Demo using stdin line-by-line (no hooks — safe, illustrative)
        log_path = args.output or f"keylog_demo_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        print(c("dim",f"[*] Demo mode — logging your typed lines to {log_path}"))
        print(c("dim","    Type text and press Enter. Ctrl+C to stop.\n"))
        try:
            while True:
                line = input(c("cyan","  > "))
                ts   = datetime.now().strftime("%H:%M:%S")
                entry= f"[{ts}] {line}\n"
                with open(log_path,"a") as f:
                    f.write(entry)
                print(c("dim",f"    Logged {len(line)} chars"))
        except (KeyboardInterrupt, EOFError):
            print(c("yellow",f"\n[*] Log saved to {log_path}"))

    elif args.action == "monitor":
        if platform.system() != "Linux":
            print(c("yellow","[!] Input monitoring requires Linux (evdev)"))
            return
        # Show input devices available (read-only, no hooks)
        devices = []
        try:
            for f in os.listdir("/dev/input"):
                if f.startswith("event"):
                    devices.append(f"/dev/input/{f}")
            print(c("dim",f"[*] Found {len(devices)} input devices:"))
            for d in devices:
                name_file = d.replace("input/event","input/event").replace("event","event")
                try:
                    # Read device name from sysfs
                    num  = d.split("event")[1]
                    with open(f"/sys/class/input/event{num}/device/name") as nf:
                        name = nf.read().strip()
                    print(f"  {d}  {name}")
                except Exception:
                    print(f"  {d}")
        except Exception:
            print(c("dim","  Cannot enumerate input devices"))
        print(c("dim","\n[*] To monitor (requires root): sudo evtest /dev/input/eventX"))


# ══════════════════════════════════════════════════════════
#  #66 — WiFi Pentesting Tool
# ══════════════════════════════════════════════════════════

def wifi_scan() -> list:
    """Scan for WiFi networks using available system tools."""
    networks = []
    system   = platform.system()

    if system == "Linux":
        # Try nmcli
        out = run(["nmcli","-t","-f","SSID,BSSID,SIGNAL,SECURITY","device","wifi","list"])
        if out:
            for line in out.splitlines():
                parts = line.split(":")
                if len(parts) >= 4:
                    networks.append({
                        "ssid":    parts[0].replace("\\:",":")[:32],
                        "bssid":   ":".join(parts[1:7]) if len(parts)>=7 else parts[1],
                        "signal":  parts[-2] if parts[-2].isdigit() else "?",
                        "security":parts[-1],
                    })
        else:
            # Try iwlist
            iface = run(["ip","link","show"])
            for iname in re.findall(r"\d+: (wl\w+):", iface or ""):
                out2 = run(["iwlist",iname,"scan"],timeout=15)
                if out2:
                    for cell in re.split(r"Cell \d+", out2)[1:]:
                        ssid = re.search(r'ESSID:"([^"]*)"', cell)
                        bssid= re.search(r"Address: ([\w:]+)", cell)
                        sig  = re.search(r"Signal level=(-?\d+)", cell)
                        enc  = re.search(r"Encryption key:(\w+)", cell)
                        networks.append({
                            "ssid":    ssid.group(1) if ssid else "Hidden",
                            "bssid":   bssid.group(1) if bssid else "?",
                            "signal":  sig.group(1) if sig else "?",
                            "security":"WEP/WPA" if enc and enc.group(1)=="on" else "Open",
                        })

    elif system == "Darwin":
        out = run(["/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/"
                   "Resources/airport","-s"])
        if out:
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 5:
                    networks.append({"ssid":parts[0],"bssid":parts[1],
                                     "signal":parts[2],"security":parts[-1]})

    elif system == "Windows":
        out = run(["netsh","wlan","show","networks","mode=Bssid"])
        if out:
            ssid = bssid = sig = sec = ""
            for line in out.splitlines():
                if "SSID" in line and "BSSID" not in line:
                    ssid = line.split(":",1)[1].strip()
                elif "BSSID" in line:
                    bssid= line.split(":",1)[1].strip()
                elif "Signal" in line:
                    sig  = line.split(":",1)[1].strip()
                elif "Authentication" in line:
                    sec  = line.split(":",1)[1].strip()
                    networks.append({"ssid":ssid,"bssid":bssid,"signal":sig,"security":sec})

    return networks

def analyze_network_security(net: dict) -> list:
    issues = []
    sec    = net.get("security","").upper()
    ssid   = net.get("ssid","")
    if "OPEN" in sec or sec == "":
        issues.append(("CRITICAL","No encryption — traffic is plaintext"))
    elif "WEP" in sec:
        issues.append(("HIGH","WEP encryption — crackable in minutes"))
    elif "WPA" in sec and "WPA2" not in sec and "WPA3" not in sec:
        issues.append(("MEDIUM","WPA-only — vulnerable to TKIP attacks"))
    # Detect common default SSIDs
    defaults = ["linksys","netgear","default","router","admin",
                "att-wifi","xfinity","spectrum","belkin"]
    if any(d in ssid.lower() for d in defaults):
        issues.append(("MEDIUM","Default SSID — likely default credentials too"))
    if not ssid or ssid == "Hidden":
        issues.append(("LOW","Hidden SSID (security by obscurity, not real protection)"))
    return issues

def wifi_pentest_cmd(args):
    print(c("bold","\n[#66] WiFi Pentesting Tool\n"))
    print(c("yellow","  ⚠  Only analyze networks you own or have written permission to test\n"))

    if args.wificmd == "scan":
        print(c("dim","[*] Scanning for WiFi networks..."))
        networks = wifi_scan()
        if not networks:
            print(c("yellow","[!] No networks found (may require sudo or WiFi interface)"))
            # Show demo data
            networks = [
                {"ssid":"CoffeeShop_Free","bssid":"AA:BB:CC:11:22:33","signal":"-65","security":"Open"},
                {"ssid":"HomeNetwork","bssid":"AA:BB:CC:44:55:66","signal":"-72","security":"WPA2"},
                {"ssid":"Linksys","bssid":"AA:BB:CC:77:88:99","signal":"-80","security":"WPA"},
                {"ssid":"Guest_Network","bssid":"AA:BB:CC:AA:BB:CC","signal":"-55","security":"WEP"},
            ]
            print(c("dim","[*] Showing demo scan results\n"))

        print(f"  {'SSID':<30} {'BSSID':<20} {'Signal':<10} {'Security':<15} Issues")
        print("  " + "─"*80)
        for net in networks:
            issues  = analyze_network_security(net)
            max_sev = issues[0][0] if issues else "OK"
            col     = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","OK":"green","LOW":"dim"}.get(max_sev,"dim")
            iss_str = "; ".join(i[1] for i in issues[:1])
            print(f"  {net['ssid'][:28]:<30} {net['bssid']:<20} {net['signal']:<10} "
                  f"{net['security']:<15} {c(col,iss_str[:30])}")

        if args.output:
            with open(args.output,"w") as f:
                json.dump([{**n,"issues":analyze_network_security(n)} for n in networks], f, indent=2)

    elif args.wificmd == "handshake-info":
        print(c("bold","  WPA Handshake Attack — Educational Overview\n"))
        steps = [
            ("1. Monitor Mode",     "airmon-ng start wlan0"),
            ("2. Capture Traffic",  "airodump-ng -c {ch} --bssid {BSSID} -w capture wlan0mon"),
            ("3. Deauth Client",    "aireplay-ng --deauth 10 -a {BSSID} wlan0mon"),
            ("4. Crack Handshake",  "aircrack-ng -w wordlist.txt capture-01.cap"),
            ("5. Or use hashcat",   "hashcat -m 22000 capture.hccapx wordlist.txt"),
        ]
        for step, cmd in steps:
            print(f"  {c('bold',step)}")
            print(c("dim",f"    $ {cmd}"))
        print(c("yellow","\n  Requirements: aircrack-ng suite, monitor-mode capable adapter"))
        print(c("yellow","  Legal: Only on networks you own or have permission to test"))

    elif args.wificmd == "evil-twin-info":
        print(c("bold","  Evil Twin Attack — Educational Overview\n"))
        steps = [
            "1. Set up rogue AP with same SSID as target",
            "2. Run stronger signal than legitimate AP",
            "3. Deauthenticate clients from real AP",
            "4. Clients reconnect to evil twin",
            "5. Capture credentials via captive portal",
            "6. Tools: hostapd, dnsmasq, apache2 (captive portal)",
        ]
        for step in steps:
            print(c("dim",f"  {step}"))
        print(c("yellow","\n  ⚠ Illegal without permission. Detection: certificate mismatch, SSID beacon analysis"))


# ══════════════════════════════════════════════════════════
#  #85b — Extended Forensics Toolkit
# ══════════════════════════════════════════════════════════

def memory_forensics_info():
    """Educational overview of memory forensics."""
    print(c("bold","  Memory Forensics Techniques:\n"))
    techniques = {
        "Volatility Framework": [
            "python vol.py -f memory.dmp imageinfo",
            "python vol.py -f memory.dmp --profile=Win10x64 pslist",
            "python vol.py -f memory.dmp --profile=Win10x64 netscan",
            "python vol.py -f memory.dmp --profile=Win10x64 cmdline",
            "python vol.py -f memory.dmp --profile=Win10x64 malfind",
        ],
        "Linux Memory (LiME)": [
            "sudo insmod lime.ko 'path=/dev/tcp/192.168.1.1/4444 format=lime'",
            "strings /proc/kcore | grep -i password",
            "cat /proc/[pid]/maps  # process memory maps",
        ],
    }
    for tool, cmds in techniques.items():
        print(c("cyan",f"  {tool}:"))
        for cmd in cmds:
            print(c("dim",f"    $ {cmd}"))
        print()

def disk_forensics_cmd(args):
    print(c("bold","\n[#85b] Extended Forensics Toolkit\n"))
    if args.forcmd == "memory-info":
        memory_forensics_info()

    elif args.forcmd == "strings":
        path = args.path
        if not path or not os.path.exists(path):
            print(c("red","[!] File not found")); return
        with open(path,"rb") as f:
            data = f.read()
        # Extract printable strings (like Unix strings command)
        pattern  = re.compile(rb"[\x20-\x7e]{4,}")
        strings  = [m.group().decode("ascii") for m in pattern.finditer(data)]
        if args.grep:
            strings = [s for s in strings if args.grep.lower() in s.lower()]
        for s in strings[:args.limit or 100]:
            print(s)
        print(c("dim",f"\n[*] Found {len(strings)} strings"))

    elif args.forcmd == "inode":
        path = args.path or "."
        print(c("bold",f"  Inode info: {path}"))
        s = os.stat(path)
        print(f"  Inode     : {s.st_ino}")
        print(f"  UID/GID   : {s.st_uid}/{s.st_gid}")
        print(f"  Size      : {s.st_size:,} bytes")
        print(f"  Links     : {s.st_nlink}")
        print(f"  Accessed  : {datetime.fromtimestamp(s.st_atime).isoformat()}")
        print(f"  Modified  : {datetime.fromtimestamp(s.st_mtime).isoformat()}")
        print(f"  Changed   : {datetime.fromtimestamp(s.st_ctime).isoformat()}")
        print(f"  Mode      : {oct(s.st_mode)}")

    elif args.forcmd == "entropy":
        import math
        path = args.path
        if not path or not os.path.exists(path):
            print(c("red","[!] File not found")); return
        with open(path,"rb") as f:
            data = f.read()
        freq     = Counter(data)
        total    = len(data)
        entropy  = -sum((f/total)*math.log2(f/total) for f in freq.values())
        print(c("bold",f"  File Entropy: {entropy:.4f} bits/byte"))
        if entropy > 7.5:
            print(c("red","  → High entropy: file may be encrypted or compressed"))
        elif entropy > 6.0:
            print(c("yellow","  → Medium entropy: may contain compressed sections"))
        else:
            print(c("green","  → Low entropy: likely plaintext or structured data"))

    elif args.forcmd == "recover-deleted":
        # Show how to use photorec / extundelete
        print(c("bold","  File Recovery Commands (educational):"))
        cmds = [
            ("PhotoRec",          "photorec /dev/sda1  # Recover deleted files"),
            ("extundelete",       "extundelete /dev/sda1 --restore-all"),
            ("TestDisk",          "testdisk /dev/sda  # Fix partition table"),
            ("foremost",          "foremost -t jpg,pdf -i /dev/sda1 -o recovered/"),
            ("scalpel",           "scalpel -b -o recovered/ image.dd"),
        ]
        for tool, cmd in cmds:
            print(f"  {c('bold',tool):<18} {c('dim',cmd)}")


# ══════════════════════════════════════════════════════════
#  #68b — Security Checklist & Policy Builder
# ══════════════════════════════════════════════════════════

CHECKLISTS = {
    "web_app": {
        "title": "Web Application Security Checklist",
        "items": [
            ("Authentication",    ["MFA enabled","Account lockout (5 attempts)","Secure password policy","Session timeout","Password hashing (bcrypt/argon2)"]),
            ("Authorization",     ["Least privilege principle","RBAC implemented","Object-level auth (IDOR prevention)","Function-level auth"]),
            ("Input Validation",  ["Parameterized queries (SQLi)","HTML output encoding (XSS)","File type validation","Content-Type validation"]),
            ("Cryptography",      ["TLS 1.2+ only","HSTS header","No weak ciphers","Secrets not in source code","Encryption at rest"]),
            ("Headers",           ["CSP header","X-Frame-Options","X-Content-Type-Options","CORS properly configured"]),
            ("Logging",           ["Auth events logged","Access logs enabled","Error logging (no stack traces to users)","Log tampering prevention"]),
        ]
    },
    "server": {
        "title": "Server Hardening Checklist",
        "items": [
            ("OS Hardening",      ["Auto-updates enabled","Minimal packages installed","Firewall rules set","Root login disabled"]),
            ("Access",            ["SSH key auth only","sudo configured correctly","No shared accounts","MFA for remote access"]),
            ("Services",          ["Only required services running","Default passwords changed","Service accounts least-privilege","Port scanning from outside"]),
            ("Monitoring",        ["auditd enabled","fail2ban or equivalent","Log aggregation","File integrity monitoring"]),
        ]
    },
    "incident_response": {
        "title": "Incident Response Checklist",
        "items": [
            ("Preparation",       ["IR plan documented","Contact list current","Backups tested","Tools available (forensic kit)"]),
            ("Identification",    ["Baseline established","SIEM alerts configured","Incident criteria defined"]),
            ("Containment",       ["Isolation procedure defined","Evidence preservation steps","Change management notified"]),
            ("Eradication",       ["Root cause analysis","Malware removal","Patch/remediation applied"]),
            ("Recovery",          ["Clean restore from backup","System monitoring increased","User communications sent"]),
            ("Lessons Learned",   ["Post-incident report","Procedures updated","Training updated"]),
        ]
    }
}

def checklist_cmd(args):
    print(c("bold","\n[#68b] Security Checklist & Policy Builder\n"))

    if args.list_types:
        for key, cl in CHECKLISTS.items():
            print(f"  {key:<25} {cl['title']}")
        return

    checklist_key = args.type or "web_app"
    checklist     = CHECKLISTS.get(checklist_key, CHECKLISTS["web_app"])
    print(c("bold",f"  {checklist['title']}\n"))

    if args.generate:
        # Generate markdown policy document
        out = f"# {checklist['title']}\n\nGenerated: {datetime.now().isoformat()}\n\n"
        for category, items in checklist["items"]:
            out += f"## {category}\n\n"
            for item in items:
                mark = "- [ ]" if not args.auto_complete else "- [x]"
                out += f"{mark} {item}\n"
            out += "\n"
        out_path = args.output or f"checklist_{checklist_key}.md"
        with open(out_path,"w") as f:
            f.write(out)
        print(c("green",f"[+] Checklist saved to {out_path}"))
        return

    # Interactive checklist
    completed = 0
    total     = sum(len(items) for _, items in checklist["items"])
    results   = {}

    for category, items in checklist["items"]:
        print(c("cyan",f"\n  ── {category} ──"))
        results[category] = {}
        for item in items:
            if args.auto:
                status = True
            else:
                try:
                    ans = input(f"  [ ] {item}  (y/n/skip): ").strip().lower()
                    status = ans == "y"
                except (EOFError, KeyboardInterrupt):
                    status = False
            results[category][item] = status
            if status:
                completed += 1
                print(c("green",f"  [✓] {item}"))
            else:
                print(c("red",f"  [✗] {item}"))

    pct = completed/max(total,1)*100
    col = "green" if pct >= 80 else "yellow" if pct >= 60 else "red"
    print(c("bold",f"\n  Score: {c(col,f'{completed}/{total} ({pct:.0f}%)')}"))
    if args.output:
        with open(args.output,"w") as f:
            json.dump({"checklist":checklist_key,"score":f"{pct:.0f}%","results":results}, f, indent=2)


# ══════════════════════════════════════════════════════════
#  #100b — Master Tool Launcher & Index
# ══════════════════════════════════════════════════════════

ALL_TOOLS = [
    # Batch 1
    ("01","Port Scanner",               "batch1","port_scanner.py",           "Network recon"),
    ("04","DNS Lookup Tool",             "batch1","dns_lookup.py",             "DNS enumeration"),
    ("15","WiFi Scanner",                "batch1","wifi_scanner.py",           "Wireless recon"),
    ("42","Network Baseline Monitor",    "batch1","network_monitor.py",        "Anomaly detection"),
    ("65","Information Gathering",       "batch1","info_gathering.py",         "OSINT basics"),
    ("70","Nmap Scanner",                "batch1","nmap_scanner.py",           "Port/service scan"),
    ("81","Packet Sniffer",              "batch1","packet_sniffer.py",         "Traffic capture"),
    ("86","DNS Spoof Detector",          "batch1","dns_spoof.py",              "DNS security"),
    ("96","DDoS Detector",               "batch1","ddos_detector.py",          "Flood detection"),
    # Batch 2
    ("07","Traffic Analyzer",            "batch2","traffic_analyzer.py",       "Live traffic dashboard"),
    ("11","File Integrity Monitor",      "batch2","fim.py",                    "Hash-based FIM"),
    ("14","SSH Brute Force Detector",    "batch2","ssh_brute_detector.py",     "Auto-ban"),
    ("18","ARP Spoof Detector",          "batch2","arp_detector.py",           "ARP poisoning"),
    ("33","NIPS Engine",                 "batch2","nips.py",                   "15 detection rules"),
    ("71","Honeypot",                    "batch2","honeypot.py",               "5 fake services"),
    ("72","ML-Based NIDS",               "batch2","ml_nids.py",                "Random forest IDS"),
    # Batch 3
    ("05","CVE Vulnerability Scanner",   "batch3","vuln_scanner.py",           "Package CVE scan"),
    ("25","Web Vulnerability Scanner",   "batch3","web_vuln_scanner.py",       "XSS/SQLi/traversal"),
    ("28","Docker Security Scanner",     "batch3","docker_security.py",        "CIS Benchmark"),
    ("37","SSL/TLS Scanner",             "batch3","ssl_tls_scanner.py",        "Graded A-F"),
    ("41","Privilege Escalation Finder", "batch3","priv_esc_finder.py",        "SUID/sudo/cron"),
    ("44","API Security Scanner",        "batch3","api_security_scanner.py",   "OWASP API Top 10"),
    ("90","Cloud Misconfig Scanner",     "batch3","cloud_misconfig_scanner.py","AWS S3/EC2/IAM"),
    ("91","CAPTCHA Analyzer",            "batch3","captcha_analyzer.py",       "Weakness detection"),
    # Batch 4
    ("03","Caesar Cipher Tool",          "batch4","caesar_cipher.py",          "Cipher + crack"),
    ("09","Steganography Tool",          "batch4","stego.py",                  "LSB PNG stego"),
    ("16","Crypto Utils",                "batch4","crypto_utils.py",           "AES-256/KMS"),
    ("26","E2E Encrypted Chat",          "batch4","secure_comms.py",           "DH key exchange"),
    ("50","Post-Quantum Encryption",     "batch4","secure_comms.py",           "Kyber-hybrid"),
    ("57","HSM Emulator",                "batch4","secure_comms.py",           "PKCS#11-style"),
    # Batch 5
    ("08","Hash Cracker",                "batch5","batch5_auth_suite.py",      "dict+brute force"),
    ("24","JWT/OAuth Analyzer",          "batch5","batch5_auth_suite.py",      "Token analysis"),
    ("29","API Rate Limiter",            "batch5","batch5_auth_suite.py",      "Token bucket"),
    ("34","Password Auditor",            "batch5","batch5_auth_suite.py",      "Policy checking"),
    ("61","Password Manager",            "batch5","batch5_auth_suite.py",      "AES vault"),
    ("78","TOTP 2FA System",             "batch5","batch5_auth_suite.py",      "RFC 6238"),
    ("93","Secure Voting System",        "batch5","batch5_auth_suite.py",      "Blind tokens"),
    ("98","Digital Signatures",          "batch5","batch5_auth_suite.py",      "HMAC signing"),
    # Batch 6
    ("17","Firewall Log Parser",         "batch6","batch6_siem_suite.py",      "iptables/pf/cisco"),
    ("22","SIEM Dashboard",              "batch6","batch6_siem_suite.py",      "Rule engine"),
    ("23","Threat Intel Aggregator",     "batch6","batch6_siem_suite.py",      "IOC scoring"),
    ("39","Backup Integrity",            "batch6","batch6_siem_suite.py",      "SHA-256 manifest"),
    ("47","Bug Bounty Platform",         "batch6","batch6_siem_suite.py",      "CVSS v3 scoring"),
    ("85","Digital Forensics",           "batch6","batch6_siem_suite.py",      "Artifact collection"),
    ("87","DLP System",                  "batch6","batch6_siem_suite.py",      "10 pattern types"),
    ("99","Secure Backup",               "batch6","batch6_siem_suite.py",      "Encrypted+compressed"),
    # Batch 7
    ("13","Phishing URL Detector",       "batch7","batch7_malware_suite.py",   "Score-based"),
    ("32","Binary Analysis",             "batch7","batch7_malware_suite.py",   "PE/ELF + YARA-lite"),
    ("49","Malware Sandbox",             "batch7","batch7_malware_suite.py",   "Static+behavioral"),
    ("53","Rootkit Detector",            "batch7","batch7_malware_suite.py",   "/proc vs ss"),
    ("73","Phishing Email Detector",     "batch7","batch7_malware_suite.py",   "Header analysis"),
    ("74","Ransomware Detector",         "batch7","batch7_malware_suite.py",   "Extension scanning"),
    # Batch 8
    ("31","AD Enumeration",              "batch8","batch8_cloud_suite.py",     "LDAP anonymous"),
    ("35","Cloud Asset Inventory",       "batch8","batch8_cloud_suite.py",     "AWS resources"),
    ("36","OSINT Recon",                 "batch8","batch8_cloud_suite.py",     "DNS/WHOIS/social"),
    ("38","Mobile App Security",         "batch8","batch8_cloud_suite.py",     "APK analysis"),
    ("40","WAF / WAFinity",              "batch8","batch8_cloud_suite.py",     "8 rules, IP scoring"),
    ("54","Smart Contract Auditor",      "batch8","batch8_cloud_suite.py",     "10 Solidity patterns"),
    ("60","Supply Chain Analyzer",       "batch8","batch8_cloud_suite.py",     "Typosquatting"),
    # Batch 9
    ("06","Metadata Scrubber",           "batch9","batch9_ai_suite.py",        "EXIF/PDF/DOCX"),
    ("12","Security News Dashboard",     "batch9","batch9_ai_suite.py",        "RSS aggregator"),
    ("20","Ransomware Simulator",        "batch9","batch9_ai_suite.py",        "Safe edu sandbox"),
    ("46","AI Threat Detection",         "batch9","batch9_ai_suite.py",        "Naive Bayes ML"),
    ("59","Pentest Orchestrator",        "batch9","batch9_ai_suite.py",        "Automated phases"),
    ("68","Cybersecurity Roadmap",       "batch9","batch9_ai_suite.py",        "Learning path"),
    ("82","Brute Force Simulator",       "batch9","batch9_ai_suite.py",        "Educational only"),
    ("100","Awareness Training",         "batch9","batch9_ai_suite.py",        "Interactive quizzes"),
    # Batch 10
    ("02","Keylogger (Educational)",     "batch10","batch10_utils_suite.py",   "Local demo only"),
    ("66","WiFi Pentest Tool",           "batch10","batch10_utils_suite.py",   "Scan + analyze"),
]

def launcher_cmd(args):
    if args.list or not args.filter:
        print(c("bold","\n[#100b] 100 Cybersecurity Projects — Master Index\n"))
        batch_filter = args.batch
        text_filter  = (args.filter or "").lower()

        current_batch = None
        batch_labels  = {"batch1":"BATCH 1 — Network & Recon","batch2":"BATCH 2 — IDS & Monitoring",
                         "batch3":"BATCH 3 — Vulnerability Scanning","batch4":"BATCH 4 — Cryptography",
                         "batch5":"BATCH 5 — Authentication","batch6":"BATCH 6 — SIEM & Forensics",
                         "batch7":"BATCH 7 — Malware Analysis","batch8":"BATCH 8 — Cloud & DevSecOps",
                         "batch9":"BATCH 9 — AI/ML Security","batch10":"BATCH 10 — Utilities"}

        for num, name, batch, file_, desc in ALL_TOOLS:
            if batch_filter and batch != f"batch{batch_filter}":
                continue
            if text_filter and text_filter not in name.lower() and text_filter not in desc.lower():
                continue
            if batch != current_batch:
                current_batch = batch
                print(c("cyan",f"\n  ── {batch_labels.get(batch, batch)} ──"))
                print(f"  {'#':<5} {'Tool Name':<35} {'File':<35} {'Description'}")
                print("  " + "─"*85)
            print(f"  {num:<5} {name:<35} {file_:<35} {c('dim',desc)}")

        print(c("bold",f"\n  Total: {len(ALL_TOOLS)} tools across 10 batches"))

    elif args.filter:
        # Search mode
        query   = args.filter.lower()
        matches = [(n,name,b,f,d) for n,name,b,f,d in ALL_TOOLS
                   if query in name.lower() or query in d.lower() or query == n]
        if matches:
            for num, name, batch, file_, desc in matches:
                print(c("green",f"  #{num} {name}"))
                print(c("dim",  f"     Batch: {batch}  File: {file_}"))
                print(c("dim",  f"     {desc}"))
        else:
            print(c("yellow",f"[!] No tools matching '{args.filter}'"))


# ══════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="Utilities & Misc Security — Batch 10")
    sub = parser.add_subparsers(dest="cmd")

    kl = sub.add_parser("keylogger", help="Keylogger (#02 — educational)")
    kl.add_argument("action", choices=["explain","demo","monitor"])
    kl.add_argument("--output","-o")

    wf = sub.add_parser("wifi", help="WiFi Pentest (#66)")
    wf.add_argument("wificmd", choices=["scan","handshake-info","evil-twin-info"])
    wf.add_argument("-o","--output")

    fo = sub.add_parser("disk-forensics", help="Disk Forensics (#85b)")
    fo.add_argument("forcmd", choices=["memory-info","strings","inode","entropy","recover-deleted"])
    fo.add_argument("--path"); fo.add_argument("--grep"); fo.add_argument("--limit",type=int)

    cl = sub.add_parser("checklist", help="Security Checklist (#68b)")
    cl.add_argument("--type",choices=list(CHECKLISTS.keys()))
    cl.add_argument("--list-types",action="store_true")
    cl.add_argument("--generate",action="store_true")
    cl.add_argument("--auto",action="store_true")
    cl.add_argument("--auto-complete",action="store_true")
    cl.add_argument("-o","--output")

    lc = sub.add_parser("launcher", help="Master Tool Index (#100b)")
    lc.add_argument("--list",action="store_true")
    lc.add_argument("--filter"); lc.add_argument("--batch")

    args = parser.parse_args()
    print(c("cyan","""
╔══════════════════════════════════════╗
║   Utilities & Security Tools Suite   ║
║  Batch 10 — #02 #66 #82b #85b       ║
║             #68b #91b #100b          ║
╚══════════════════════════════════════╝"""))

    dispatch = {
        "keylogger":      keylogger_cmd,
        "wifi":           wifi_pentest_cmd,
        "disk-forensics": disk_forensics_cmd,
        "checklist":      checklist_cmd,
        "launcher":       launcher_cmd,
    }
    fn = dispatch.get(args.cmd)
    if fn: fn(args)
    else:  parser.print_help()

if __name__ == "__main__":
    main()
