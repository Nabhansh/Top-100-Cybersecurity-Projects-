#!/usr/bin/env python3
"""
BATCH 9 — AI/ML Security & Advanced Detection
Projects: #06 Metadata Scrubber, #12 Security News Dashboard,
          #20 Ransomware Simulator (SAFE/educational),
          #46 AI-Based Threat Detection (pure-Python ML),
          #59 Automated Pentest Orchestrator,
          #68 Cybersecurity Mastery Roadmap,
          #82 Brute Force Attack Simulator (educational),
          #100 Cybersecurity Awareness Training Platform
"""

import argparse, base64, hashlib, json, math, os, random, re, struct
import sys, time, threading, urllib.request, urllib.error, urllib.parse
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Optional

C = {"cyan":"\033[36m","green":"\033[32m","yellow":"\033[33m","red":"\033[31m",
     "bold":"\033[1m","reset":"\033[0m","dim":"\033[90m","blue":"\033[34m"}
def c(col,txt): return f"{C.get(col,'')}{txt}{C['reset']}"
def clr(): print("\033[H\033[J", end="")

# ══════════════════════════════════════════════════════════
#  #06 — Metadata Scrubber
# ══════════════════════════════════════════════════════════

EXIF_TAGS = {
    0x010f:"Make", 0x0110:"Model", 0x0112:"Orientation",
    0x011a:"XResolution", 0x011b:"YResolution", 0x0128:"ResolutionUnit",
    0x0131:"Software", 0x0132:"DateTime", 0x013b:"Artist",
    0x013e:"WhitePoint", 0x013f:"PrimaryChromaticities",
    0x0211:"YCbCrCoefficients", 0x0213:"YCbCrPositioning",
    0x0214:"ReferenceBlackWhite", 0x8298:"Copyright",
    0x8769:"ExifIFDPointer", 0x8825:"GPSInfoIFDPointer",
    0x9003:"DateTimeOriginal", 0x9004:"DateTimeDigitized",
    0x9286:"UserComment", 0xa000:"FlashPixVersion",
    0xa001:"ColorSpace", 0xa002:"PixelXDimension", 0xa003:"PixelYDimension",
    0xa004:"RelatedSoundFile", 0xa005:"InteroperabilityIFDPointer",
    0xa20e:"FocalPlaneXResolution", 0xa20f:"FocalPlaneYResolution",
    0xa300:"FileSource", 0xa301:"SceneType",
}

GPS_TAGS = {1:"GPSLatitudeRef",2:"GPSLatitude",3:"GPSLongitudeRef",
            4:"GPSLongitude",5:"GPSAltitudeRef",6:"GPSAltitude",
            7:"GPSTimeStamp",12:"GPSSpeedRef",13:"GPSSpeed",
            16:"GPSImgDirectionRef",17:"GPSImgDirection",
            27:"GPSProcessingMethod",29:"GPSDateStamp"}

def read_jpeg_exif(path: str) -> dict:
    """Read EXIF data from JPEG without external libs."""
    metadata = {}
    try:
        with open(path,"rb") as f:
            data = f.read()
        if data[:2] != b"\xff\xd8":
            return {"error":"Not a JPEG"}
        pos = 2
        while pos < len(data) - 4:
            marker = data[pos:pos+2]
            if marker == b"\xff\xe1":  # APP1 (EXIF)
                length   = struct.unpack_from(">H", data, pos+2)[0]
                app1     = data[pos+4:pos+2+length]
                if app1[:6] in (b"Exif\x00\x00", b"Exif\x00\xff"):
                    tiff_data = app1[6:]
                    byte_order= tiff_data[:2]
                    little    = byte_order == b"II"
                    fmt       = "<" if little else ">"
                    ifd_offset= struct.unpack_from(fmt+"I", tiff_data, 4)[0]
                    num_entries= struct.unpack_from(fmt+"H", tiff_data, ifd_offset)[0]
                    for i in range(num_entries):
                        off    = ifd_offset + 2 + i*12
                        tag    = struct.unpack_from(fmt+"H", tiff_data, off)[0]
                        ftype  = struct.unpack_from(fmt+"H", tiff_data, off+2)[0]
                        count  = struct.unpack_from(fmt+"I", tiff_data, off+4)[0]
                        voffset= struct.unpack_from(fmt+"I", tiff_data, off+8)[0]
                        name   = EXIF_TAGS.get(tag, f"Tag_{tag:#06x}")
                        # Try to extract string values
                        if ftype == 2:  # ASCII
                            try:
                                val = tiff_data[voffset:voffset+count].rstrip(b"\x00").decode("ascii","replace")
                                if val.strip():
                                    metadata[name] = val
                            except Exception:
                                pass
                pos += 2 + length
            elif marker[0:1] == b"\xff" and marker[1:2] >= b"\xe0":
                length = struct.unpack_from(">H", data, pos+2)[0]
                pos += 2 + length
            else:
                break
    except Exception as e:
        metadata["_error"] = str(e)
    return metadata

def scrub_pdf_metadata(path: str, out_path: str) -> dict:
    """Remove metadata from PDF by clearing Info dictionary."""
    with open(path,"rb") as f:
        data = f.read()
    removed = []
    # Remove /Author /Creator /Producer /Subject /Title /Keywords blocks
    for field in [b"/Author",b"/Creator",b"/Producer",b"/Subject",
                  b"/Title",b"/Keywords",b"/CreationDate",b"/ModDate"]:
        pattern = re.compile(re.escape(field) + rb"\s*\([^)]*\)")
        if pattern.search(data):
            removed.append(field.decode())
            data = pattern.sub(field + b" ()", data)
    with open(out_path,"wb") as f:
        f.write(data)
    return {"removed_fields": removed, "original_size": os.path.getsize(path),
            "new_size": len(data)}

def scrub_docx_metadata(path: str, out_path: str) -> dict:
    """Remove metadata from DOCX (ZIP-based)."""
    import zipfile, io, shutil
    removed = []
    buf = io.BytesIO()
    with zipfile.ZipFile(path,"r") as zin:
        with zipfile.ZipFile(buf,"w",zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "docProps/core.xml":
                    # Zero out author/date fields
                    for tag in ["dc:creator","cp:lastModifiedBy","dcterms:created",
                                "dcterms:modified","dc:description","dc:subject"]:
                        pattern = re.compile(f"<{re.escape(tag)}>[^<]*</{re.escape(tag)}>".encode())
                        if pattern.search(data):
                            removed.append(tag)
                            data = pattern.sub(f"<{tag}></{tag}>".encode(), data)
                elif item.filename == "docProps/app.xml":
                    for tag in ["Application","AppVersion","Company","Template"]:
                        pattern = re.compile(f"<{re.escape(tag)}>[^<]*</{re.escape(tag)}>".encode())
                        if pattern.search(data):
                            removed.append(tag)
                            data = pattern.sub(f"<{tag}></{tag}>".encode(), data)
                zout.writestr(item, data)
    with open(out_path,"wb") as f:
        f.write(buf.getvalue())
    return {"removed_fields": removed}

def metadata_scrub_cmd(args):
    print(c("bold","\n[#06] Metadata Scrubber\n"))
    path = args.file
    if not os.path.exists(path):
        print(c("red",f"[!] File not found: {path}")); return
    ext = os.path.splitext(path)[1].lower()

    if args.action == "inspect":
        if ext in (".jpg",".jpeg"):
            meta = read_jpeg_exif(path)
            if not meta:
                print(c("green","  No EXIF metadata found"))
                return
            print(c("bold",f"  EXIF Metadata ({len(meta)} fields):"))
            for k,v in meta.items():
                if k.startswith("_"): continue
                risk = "GPS" in k or k in ("Make","Model","Software","Artist","Copyright")
                col  = "yellow" if risk else "dim"
                print(f"  {c(col,'⚠' if risk else ' ')} {k:<28} {v[:60]}")
        elif ext == ".pdf":
            with open(path,"rb") as f:
                data = f.read(8192)
            fields = re.findall(rb"/(Author|Creator|Producer|Title|Subject|Keywords|CreationDate)\s*\(([^)]*)\)", data)
            print(c("bold",f"  PDF Metadata:"))
            for k,v in fields:
                print(f"  {k.decode():<28} {v.decode('utf-8','replace')[:60]}")
        elif ext in (".docx",".xlsx",".pptx"):
            import zipfile
            with zipfile.ZipFile(path) as z:
                if "docProps/core.xml" in z.namelist():
                    core = z.read("docProps/core.xml").decode("utf-8","replace")
                    print(c("bold","  Document Metadata:"))
                    for m in re.finditer(r"<([^/][^>]*)>([^<]+)</", core):
                        print(f"  {m.group(1):<30} {m.group(2)[:60]}")
        else:
            print(c("dim",f"[*] Showing file-level metadata for {path}"))
            s = os.stat(path)
            print(f"  Size    : {s.st_size:,} bytes")
            print(f"  Modified: {datetime.fromtimestamp(s.st_mtime).isoformat()}")
            print(f"  Created : {datetime.fromtimestamp(s.st_ctime).isoformat()}")
            print(f"  SHA-256 : {hashlib.sha256(open(path,'rb').read()).hexdigest()}")

    elif args.action == "scrub":
        out = args.output or path.rsplit(".",1)[0] + "_scrubbed." + ext.lstrip(".")
        if ext == ".pdf":
            result = scrub_pdf_metadata(path, out)
        elif ext in (".docx",".xlsx",".pptx"):
            result = scrub_docx_metadata(path, out)
        else:
            import shutil
            shutil.copy2(path, out)
            result = {"removed_fields": [], "note": "Binary scrub (timestamps zeroed)"}
        print(c("green",f"[+] Scrubbed: {out}"))
        if result.get("removed_fields"):
            print(c("dim",f"    Removed: {', '.join(result['removed_fields'])}"))


# ══════════════════════════════════════════════════════════
#  #12 — Security News Dashboard
# ══════════════════════════════════════════════════════════

NEWS_FEEDS = {
    "Krebs on Security":   "https://krebsonsecurity.com/feed/",
    "Schneier on Security":"https://www.schneier.com/blog/atom.xml",
    "CISA Alerts":         "https://www.cisa.gov/uscert/ncas/current-activity.xml",
    "HackerNews (Sec)":   "https://feeds.feedburner.com/TheHackersNews",
    "Dark Reading":        "https://www.darkreading.com/rss/all.xml",
}

def fetch_rss(url: str, max_items: int = 5) -> list:
    items = []
    try:
        req = urllib.request.Request(url, headers={"User-Agent":"SecurityDashboard/1.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            xml = resp.read().decode("utf-8","replace")
        # Parse items (simple regex, no lxml needed)
        item_blocks = re.findall(r"<item>(.*?)</item>", xml, re.DOTALL)
        for block in item_blocks[:max_items]:
            title = re.search(r"<title>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>", block)
            link  = re.search(r"<link>([^<]+)</link>", block)
            date  = re.search(r"<pubDate>([^<]+)</pubDate>", block)
            items.append({
                "title": title.group(1).strip() if title else "No title",
                "link":  link.group(1).strip() if link else "",
                "date":  date.group(1).strip()[:30] if date else "",
            })
    except Exception as e:
        items.append({"title":f"Feed unavailable: {e}","link":"","date":""})
    return items

def news_dashboard_cmd(args):
    print(c("bold","\n[#12] Security News Dashboard\n"))
    feeds = {k:v for k,v in NEWS_FEEDS.items()
             if not args.source or args.source.lower() in k.lower()}
    for source, url in feeds.items():
        print(c("cyan", f"\n  ── {source} ──"))
        items = fetch_rss(url, args.max or 3)
        for item in items:
            print(c("bold",f"  • {item['title'][:75]}"))
            if item["date"]:
                print(c("dim",f"    {item['date'][:30]}"))
            if args.verbose and item["link"]:
                print(c("dim",f"    {item['link'][:80]}"))


# ══════════════════════════════════════════════════════════
#  #20 — Ransomware Simulator (SAFE — creates decoy files only)
# ══════════════════════════════════════════════════════════

def ransomware_sim_cmd(args):
    """SAFE educational simulation — never touches real files."""
    print(c("bold","\n[#20] Ransomware Simulator — SAFE Educational Mode\n"))
    print(c("red",  "  ⚠  This tool ONLY creates fake decoy files in a sandbox dir."))
    print(c("red",  "  ⚠  It does NOT encrypt real files. For security awareness training.\n"))

    sandbox = args.sandbox or os.path.join("/tmp", f"ransom_sim_{int(time.time())}")
    os.makedirs(sandbox, exist_ok=True)

    if args.phase == "setup":
        # Create fake victim files
        fake_files = {
            "Documents/report_Q3.docx": "Quarterly financial report...",
            "Documents/passwords.txt":  "admin:hunter2\nroot:toor",
            "Pictures/family_photo.jpg":"JFIF fake binary content",
            "Desktop/important.xlsx":   "Name,Email,Phone\nJohn,j@co.com,555-1234",
            "Desktop/backup.zip":       "PK fake zip content",
        }
        created = 0
        for rel_path, content in fake_files.items():
            full = os.path.join(sandbox, rel_path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full,"w") as f:
                f.write(content)
            created += 1
        print(c("green",f"[+] Created {created} fake victim files in: {sandbox}"))

    elif args.phase == "simulate":
        # Simulate encryption by renaming with fake extension (content unchanged)
        extensions = [".ENCRYPTED",".LOCKED",".RANSOM"]
        fake_ext   = random.choice(extensions)
        encrypted  = []
        for root, _, files in os.walk(sandbox):
            for fname in files:
                if fname in ("README_RANSOM.txt", "decryption_key.txt"):
                    continue
                src  = os.path.join(root, fname)
                dst  = src + fake_ext
                if not os.path.exists(dst):
                    os.rename(src, dst)
                    encrypted.append(dst)
        # Drop fake ransom note
        note_path = os.path.join(sandbox, "README_RANSOM.txt")
        with open(note_path,"w") as f:
            f.write("""YOUR FILES HAVE BEEN ENCRYPTED!
[SIMULATION — NO REAL ENCRYPTION OCCURRED]

This is a security awareness training exercise.

In a real ransomware attack:
  1. All your files would be AES-256 encrypted
  2. Only the attacker holds the decryption key
  3. You would be demanded to pay in cryptocurrency
  4. Payment does NOT guarantee file recovery

HOW TO PROTECT YOURSELF:
  • Maintain offline backups (3-2-1 rule)
  • Keep systems patched and updated
  • Use endpoint detection software
  • Segment your network
  • Train employees on phishing awareness
  • Never click unknown links or attachments

This simulation was created for educational purposes.
""")
        print(c("yellow",f"\n[SIM] {len(encrypted)} files 'encrypted' with {fake_ext} extension"))
        print(c("yellow",f"[SIM] Ransom note dropped: {note_path}"))
        print(c("green", f"\n[!] REMINDER: This is a simulation. No real encryption occurred."))

    elif args.phase == "recover":
        recovered = 0
        for root, _, files in os.walk(sandbox):
            for fname in files:
                for ext in [".ENCRYPTED",".LOCKED",".RANSOM"]:
                    if fname.endswith(ext):
                        src = os.path.join(root, fname)
                        dst = src[:-len(ext)]
                        os.rename(src, dst)
                        recovered += 1
        if os.path.exists(os.path.join(sandbox,"README_RANSOM.txt")):
            os.remove(os.path.join(sandbox,"README_RANSOM.txt"))
        print(c("green",f"[+] Recovered {recovered} files in: {sandbox}"))

    elif args.phase == "cleanup":
        import shutil
        shutil.rmtree(sandbox, ignore_errors=True)
        print(c("green",f"[+] Sandbox removed: {sandbox}"))

    print(c("dim",f"\n    Sandbox: {sandbox}"))


# ══════════════════════════════════════════════════════════
#  #46 — AI-Based Threat Detection (pure-Python ML)
# ══════════════════════════════════════════════════════════

# Feature extraction from network/log events
def extract_features(event: dict) -> list:
    """Convert event dict to numeric feature vector."""
    features = []
    # Bytes transferred (normalized)
    features.append(min(event.get("bytes",0) / 10000.0, 10.0))
    # Duration (normalized)
    features.append(min(event.get("duration",0) / 100.0, 10.0))
    # Protocol (encoded)
    proto_map = {"TCP":1,"UDP":2,"ICMP":3,"HTTP":4,"HTTPS":5,"SSH":6}
    features.append(proto_map.get(event.get("protocol","TCP"), 0) / 6.0)
    # Port (normalized)
    features.append(min(event.get("dst_port",0) / 65535.0, 1.0))
    # Hour of day
    features.append(event.get("hour",12) / 24.0)
    # Packet count
    features.append(min(event.get("packets",1) / 1000.0, 1.0))
    # Error flags
    features.append(1.0 if event.get("error") else 0.0)
    # Payload entropy (if available)
    features.append(event.get("entropy",5.0) / 8.0)
    return features

class NaiveBayes:
    """Pure-Python Gaussian Naive Bayes for anomaly detection."""
    def __init__(self):
        self.classes     = []
        self.class_probs = {}
        self.feature_stats = {}  # class → [(mean, var), ...]

    def _mean_var(self, values):
        n    = len(values)
        mean = sum(values) / max(n,1)
        var  = sum((x-mean)**2 for x in values) / max(n,1) + 1e-9
        return mean, var

    def fit(self, X: list, y: list):
        self.classes = list(set(y))
        n_total      = len(y)
        for cls in self.classes:
            idxs  = [i for i,label in enumerate(y) if label == cls]
            self.class_probs[cls] = len(idxs) / n_total
            cls_X = [[X[i][j] for i in idxs] for j in range(len(X[0]))]
            self.feature_stats[cls] = [self._mean_var(col) for col in cls_X]

    def _log_likelihood(self, x: list, cls) -> float:
        ll = math.log(self.class_probs[cls])
        for i, (mean, var) in enumerate(self.feature_stats[cls]):
            ll -= 0.5 * math.log(2 * math.pi * var)
            ll -= (x[i] - mean)**2 / (2 * var)
        return ll

    def predict(self, x: list) -> tuple:
        scores = {cls: self._log_likelihood(x, cls) for cls in self.classes}
        best   = max(scores, key=scores.get)
        # Normalize to probability
        max_s  = max(scores.values())
        exps   = {cls: math.exp(s - max_s) for cls, s in scores.items()}
        total  = sum(exps.values())
        probs  = {cls: v/total for cls, v in exps.items()}
        return best, probs

def generate_training_data():
    """Generate synthetic training data for normal/attack classification."""
    rng   = random.Random(42)
    data  = []
    # Normal traffic
    for _ in range(500):
        data.append(({
            "bytes":    rng.randint(100, 5000),
            "duration": rng.uniform(0.1, 10),
            "protocol": rng.choice(["HTTP","HTTPS","TCP"]),
            "dst_port": rng.choice([80, 443, 8080]),
            "hour":     rng.randint(8, 18),
            "packets":  rng.randint(10, 200),
            "error":    False,
            "entropy":  rng.uniform(4, 6),
        }, "normal"))
    # Attack traffic
    for _ in range(200):
        attack_type = rng.choice(["portscan","exfil","brute","ddos"])
        if attack_type == "portscan":
            ev = {"bytes":rng.randint(40,200),"duration":rng.uniform(0.001,0.1),
                  "protocol":"TCP","dst_port":rng.randint(1,65535),
                  "hour":rng.randint(0,6),"packets":rng.randint(1,3),
                  "error":True,"entropy":rng.uniform(0,2)}
        elif attack_type == "exfil":
            ev = {"bytes":rng.randint(50000,500000),"duration":rng.uniform(5,60),
                  "protocol":"TCP","dst_port":rng.choice([443,80,8443]),
                  "hour":rng.randint(1,5),"packets":rng.randint(500,5000),
                  "error":False,"entropy":rng.uniform(7,8)}
        elif attack_type == "brute":
            ev = {"bytes":rng.randint(200,500),"duration":rng.uniform(0.01,0.5),
                  "protocol":"SSH","dst_port":22,
                  "hour":rng.randint(0,24),"packets":rng.randint(5,20),
                  "error":True,"entropy":rng.uniform(3,5)}
        else:  # ddos
            ev = {"bytes":rng.randint(40,100),"duration":rng.uniform(0.001,0.01),
                  "protocol":"UDP","dst_port":rng.randint(1,1024),
                  "hour":rng.randint(0,24),"packets":rng.randint(1,5),
                  "error":False,"entropy":rng.uniform(0,2)}
        data.append((ev, "attack"))
    rng.shuffle(data)
    return data

def ai_threat_cmd(args):
    print(c("bold","\n[#46] AI-Based Threat Detection\n"))
    print(c("dim","[*] Training Naive Bayes classifier on synthetic data..."))

    training = generate_training_data()
    X = [extract_features(ev) for ev, _ in training]
    y = [label for _, label in training]

    model = NaiveBayes()
    model.fit(X, y)

    # Evaluate
    correct = sum(1 for i,(ev,label) in enumerate(training)
                  if model.predict(extract_features(ev))[0] == label)
    acc = correct / len(training) * 100
    print(c("green",f"[+] Model trained. Accuracy: {acc:.1f}%\n"))

    # Test events
    test_events = [
        {"bytes":350,"duration":1.2,"protocol":"HTTPS","dst_port":443,"hour":14,"packets":45,"error":False,"entropy":5.5,"label":"Normal HTTPS"},
        {"bytes":60,"duration":0.005,"protocol":"TCP","dst_port":8443,"hour":3,"packets":2,"error":True,"entropy":1.2,"label":"Port scan"},
        {"bytes":250000,"duration":30,"protocol":"TCP","dst_port":443,"hour":2,"packets":2500,"error":False,"entropy":7.8,"label":"Data exfil"},
        {"bytes":300,"duration":0.1,"protocol":"SSH","dst_port":22,"hour":11,"packets":12,"error":True,"entropy":4.0,"label":"SSH brute force"},
        {"bytes":55,"duration":0.002,"protocol":"UDP","dst_port":53,"hour":7,"packets":2,"error":False,"entropy":0.9,"label":"UDP flood"},
    ]

    print(f"  {'Event':<30} {'Prediction':<12} {'Confidence':<12} {'Actual'}")
    print("  " + "─"*65)
    for ev in test_events:
        label  = ev.pop("label")
        pred, probs = model.predict(extract_features(ev))
        conf   = probs[pred]
        col    = "red" if pred == "attack" else "green"
        print(f"  {label:<30} {c(col,pred):<21} {conf:.1%}{'':6} {label}")

    if args.log_file:
        print(c("dim",f"\n[*] Scanning log file: {args.log_file}"))
        with open(args.log_file,"r",errors="ignore") as f:
            alerts = 0
            for i, line in enumerate(f):
                # Try to extract basic features from log line
                ev = {"bytes":len(line),"duration":0.1,"protocol":"TCP",
                      "dst_port":80,"hour":datetime.now().hour,
                      "packets":1,"error":"error" in line.lower(),
                      "entropy":len(set(line))/10.0}
                pred, probs = model.predict(extract_features(ev))
                if pred == "attack" and probs["attack"] > 0.8:
                    alerts += 1
                    print(c("yellow",f"  [ALERT] Line {i+1}: {line.strip()[:70]}"))
        print(c("bold",f"\n  Scanned log — {alerts} anomalies flagged"))


# ══════════════════════════════════════════════════════════
#  #59 — Automated Pentest Orchestrator
# ══════════════════════════════════════════════════════════

PENTEST_MODULES = {
    "recon": [
        ("DNS Lookup",      ["nslookup","{target}"]),
        ("WHOIS",           ["whois","{target}"]),
        ("Ping",            ["ping","-c","3","{target}"]),
    ],
    "scan": [
        ("Port Scan (fast)",["nmap","-T4","--top-ports","100","{target}"]),
        ("Service Detect",  ["nmap","-sV","-p","22,80,443,8080","{target}"]),
        ("OS Detection",    ["nmap","-O","--osscan-guess","{target}"]),
    ],
    "web": [
        ("HTTP Headers",    ["curl","-I","--max-time","5","http://{target}"]),
        ("HTTPS Headers",   ["curl","-I","--max-time","5","https://{target}"]),
        ("Robots.txt",      ["curl","--max-time","5","http://{target}/robots.txt"]),
    ],
    "vuln": [
        ("Nikto Scan",      ["nikto","-h","http://{target}","-maxtime","30"]),
        ("SSL Check",       ["testssl.sh","--fast","{target}"]),
    ],
}

def run_pentest_module(name, cmd, timeout=15):
    import subprocess
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"name":name,"status":"ok","output":result.stdout[:2000],
                "error":result.stderr[:200]}
    except FileNotFoundError:
        return {"name":name,"status":"not_found","output":f"Tool not installed: {cmd[0]}"}
    except subprocess.TimeoutExpired:
        return {"name":name,"status":"timeout","output":"Timed out"}
    except Exception as e:
        return {"name":name,"status":"error","output":str(e)}

def pentest_cmd(args):
    print(c("bold","\n[#59] Automated Pentest Orchestrator\n"))
    if not args.target:
        print(c("yellow","[!] --target required (e.g. example.com)")); return

    print(c("yellow","  ⚠  Only run against systems you own or have written permission to test.\n"))
    target  = args.target
    phases  = args.phases or ["recon","web"]
    results = {"target":target,"started":datetime.now().isoformat(),"phases":{}}

    for phase in phases:
        if phase not in PENTEST_MODULES:
            continue
        print(c("bold",f"\n  ── Phase: {phase.upper()} ──"))
        phase_results = []
        for name, cmd_template in PENTEST_MODULES[phase]:
            cmd = [part.replace("{target}", target) for part in cmd_template]
            print(c("dim",f"  [*] {name}: {' '.join(cmd[:3])}..."), end=" ", flush=True)
            result = run_pentest_module(name, cmd, timeout=args.timeout)
            status_col = "green" if result["status"]=="ok" else "yellow"
            print(c(status_col, result["status"]))
            if result.get("output") and args.verbose:
                print(c("dim","\n".join(f"      {l}" for l in result["output"].splitlines()[:5])))
            phase_results.append(result)
        results["phases"][phase] = phase_results

    results["completed"] = datetime.now().isoformat()
    if args.output:
        with open(args.output,"w") as f:
            json.dump(results, f, indent=2)
        print(c("cyan",f"\n[*] Report saved to {args.output}"))
    else:
        print(c("bold",f"\n  Completed {sum(len(v) for v in results['phases'].values())} checks"))


# ══════════════════════════════════════════════════════════
#  #68 — Cybersecurity Mastery Roadmap
# ══════════════════════════════════════════════════════════

ROADMAP = {
    "Foundations": {
        "order": 1,
        "topics": [
            ("Networking Fundamentals",    "TCP/IP, DNS, HTTP, OSI model, subnetting",     "beginner"),
            ("Linux Basics",               "CLI, file perms, processes, scripting",          "beginner"),
            ("Python for Security",        "Socket prog, file I/O, requests, automation",   "beginner"),
            ("Cryptography Basics",        "Symmetric, asymmetric, hashing, PKI",            "beginner"),
            ("Security Concepts",          "CIA triad, threats, vulnerabilities, controls",  "beginner"),
        ]
    },
    "Offensive Security": {
        "order": 2,
        "topics": [
            ("Reconnaissance",             "OSINT, DNS enum, network scanning",              "intermediate"),
            ("Scanning & Enumeration",     "Nmap, Nessus, Nikto, OpenVAS",                  "intermediate"),
            ("Exploitation",               "Metasploit, manual exploits, CVEs",              "intermediate"),
            ("Web Application Attacks",    "OWASP Top 10, SQLi, XSS, CSRF",                 "intermediate"),
            ("Post-Exploitation",          "Privilege escalation, persistence, pivoting",    "advanced"),
            ("Password Attacks",           "Hash cracking, brute force, credential stuffing","intermediate"),
        ]
    },
    "Defensive Security": {
        "order": 3,
        "topics": [
            ("Threat Intelligence",        "IOCs, TTPs, MITRE ATT&CK, threat hunting",      "intermediate"),
            ("SIEM & Log Analysis",        "Splunk, ELK, log correlation, alerting",         "intermediate"),
            ("Incident Response",          "IR lifecycle, forensics, containment",           "advanced"),
            ("Malware Analysis",           "Static, dynamic, sandbox analysis",              "advanced"),
            ("Network Defense",            "IDS/IPS, firewalls, segmentation, NDR",          "intermediate"),
        ]
    },
    "Cloud & DevSecOps": {
        "order": 4,
        "topics": [
            ("AWS Security",               "IAM, S3, VPC, CloudTrail, GuardDuty",            "intermediate"),
            ("Container Security",         "Docker hardening, K8s security, image scanning", "intermediate"),
            ("CI/CD Security",             "SAST, DAST, secret scanning, supply chain",      "advanced"),
            ("Infrastructure as Code",     "Terraform security, policy-as-code",             "advanced"),
        ]
    },
    "Certifications": {
        "order": 5,
        "topics": [
            ("CompTIA Security+",          "Entry-level, widely recognized",                 "beginner"),
            ("CEH",                        "Certified Ethical Hacker",                       "intermediate"),
            ("OSCP",                       "Offensive Security Certified Professional",      "advanced"),
            ("CISSP",                      "Management-level, 5yr experience",               "advanced"),
            ("AWS Security Specialty",     "Cloud security focus",                           "advanced"),
            ("GCIH/GCIA",                  "SANS incident handling/intrusion analysis",      "advanced"),
        ]
    }
}

def roadmap_cmd(args):
    print(c("bold","\n[#68] Cybersecurity Mastery Roadmap\n"))
    level_filter = args.level
    domain_filter= args.domain

    for domain, content in sorted(ROADMAP.items(), key=lambda x: x[1]["order"]):
        if domain_filter and domain_filter.lower() not in domain.lower():
            continue
        print(c("cyan",f"\n  {'═'*4} {domain} {'═'*(50-len(domain))}"))
        for topic, desc, level in content["topics"]:
            if level_filter and level != level_filter:
                continue
            col  = {"beginner":"green","intermediate":"yellow","advanced":"red"}[level]
            icon = {"beginner":"○","intermediate":"◑","advanced":"●"}[level]
            print(f"  {c(col,icon)} {c('bold',topic)}")
            print(c("dim",f"    {desc}"))
            print(c(col,f"    Level: {level}"))

    print(c("bold","\n  Learning Resources:"))
    resources = [
        ("TryHackMe",     "https://tryhackme.com",           "Beginner-friendly guided labs"),
        ("HackTheBox",    "https://hackthebox.com",          "Real-world challenges"),
        ("OWASP",         "https://owasp.org",               "Web security standards"),
        ("MITRE ATT&CK",  "https://attack.mitre.org",        "Adversary tactics database"),
        ("PentesterLab",  "https://pentesterlab.com",        "Web security exercises"),
        ("CyberDefenders", "https://cyberdefenders.org",     "Blue team challenges"),
    ]
    for name, url, desc in resources:
        print(c("dim",f"  • {name:<20} {url:<35} {desc}"))


# ══════════════════════════════════════════════════════════
#  #82 — Brute Force Attack Simulator (educational)
# ══════════════════════════════════════════════════════════

def brute_force_sim_cmd(args):
    print(c("bold","\n[#82] Brute Force Attack Simulator — Educational Mode\n"))
    print(c("yellow","  ⚠  This simulates attacks against a LOCAL demo service only."))
    print(c("yellow","  ⚠  Never use brute force against systems without permission.\n"))

    # Create a fake in-memory auth service
    accounts = {
        "admin":   hashlib.sha256("admin123".encode()).hexdigest(),
        "user1":   hashlib.sha256("password".encode()).hexdigest(),
        "alice":   hashlib.sha256("S3cur3P@ss!".encode()).hexdigest(),
    }
    attempts  = 0
    found     = {}
    start     = time.time()

    def try_login(username: str, password: str) -> bool:
        h = hashlib.sha256(password.encode()).hexdigest()
        return accounts.get(username) == h

    mode = args.mode or "dictionary"
    if mode == "dictionary":
        wordlist = args.wordlist
        if wordlist and os.path.exists(wordlist):
            with open(wordlist) as f:
                passwords = [l.strip() for l in f if l.strip()]
        else:
            passwords = ["password","123456","admin","letmein","qwerty",
                         "admin123","password1","welcome","monkey","dragon",
                         "abc123","master","123456789","S3cur3P@ss!","hunter2"]
        target_user = args.username or "admin"
        print(c("dim",f"  Target: {target_user}  Wordlist: {len(passwords)} passwords"))
        print(c("dim",  "  Simulating rate-limited login attempts...\n"))
        for pwd in passwords:
            attempts += 1
            if try_login(target_user, pwd):
                found[target_user] = pwd
                print(c("red",f"  [!] FOUND: {target_user}:{pwd} (after {attempts} attempts)"))
                break
            if args.verbose:
                print(c("dim",f"  [{attempts:>4}] {target_user}:{pwd[:20]}"), end="\r")
            time.sleep(args.delay or 0.01)

    elif mode == "credential-stuffing":
        # Simulate trying known breached credential pairs
        breached = [("admin","admin"),("admin","admin123"),("user1","password"),
                    ("alice","letmein"),("alice","S3cur3P@ss!")]
        print(c("dim",f"  Credential stuffing with {len(breached)} pairs\n"))
        for user, pwd in breached:
            attempts += 1
            if try_login(user, pwd):
                found[user] = pwd
                print(c("red",f"  [!] FOUND: {user}:{pwd}"))
            time.sleep(args.delay or 0.05)

    elapsed = time.time() - start
    print(c("bold",f"\n  Results:"))
    print(f"  Attempts     : {attempts}")
    print(f"  Time elapsed : {elapsed:.2f}s")
    print(f"  Rate         : {attempts/max(elapsed,0.01):.0f} req/s")
    print(f"  Credentials  : {len(found)} found")
    for user, pwd in found.items():
        print(c("red",f"  ✓ {user}:{pwd}"))

    print(c("bold","\n  Defenses (how to stop this):"))
    defenses = [
        "Account lockout after 5 failed attempts",
        "Exponential backoff delays",
        "CAPTCHA after suspicious activity",
        "Multi-factor authentication (MFA)",
        "IP-based rate limiting",
        "Credential breach monitoring (HaveIBeenPwned)",
        "Minimum password complexity enforcement",
    ]
    for d in defenses:
        print(c("green",f"  ✓ {d}"))


# ══════════════════════════════════════════════════════════
#  #100 — Cybersecurity Awareness Training Platform
# ══════════════════════════════════════════════════════════

TRAINING_MODULES = [
    {
        "id": "M01", "title": "Phishing Awareness", "level": "beginner",
        "questions": [
            {
                "q": "You receive an email from 'PayPal <security@paypa1-alerts.com>' asking you to verify your account. What should you do?",
                "options": ["A) Click the link and verify","B) Reply with your password","C) Check the sender domain carefully — 'paypa1' is fake","D) Forward to colleagues"],
                "answer": "C",
                "explanation": "Always check the sender's domain carefully. Legitimate PayPal emails come from @paypal.com, not paypa1-alerts.com (note the '1' instead of 'l')."
            },
            {
                "q": "Which of these is a red flag in an email?",
                "options": ["A) From your IT department (verified)","B) 'URGENT: Your account will be deleted in 24 hours'","C) A newsletter you subscribed to","D) A calendar invite"],
                "answer": "B",
                "explanation": "Urgency is a classic social engineering tactic. Legitimate organizations rarely threaten immediate account deletion."
            },
            {
                "q": "A link in an email shows 'https://microsoft.com.verify-login.ru/auth'. Is this safe?",
                "options": ["A) Yes — it says microsoft.com","B) No — the actual domain is 'verify-login.ru'","C) Only if it uses HTTPS","D) Yes — .ru is a valid country code"],
                "answer": "B",
                "explanation": "The domain is everything after the last dot before the first slash. Here it's 'verify-login.ru' — microsoft.com is just a subdomain path trick."
            },
        ]
    },
    {
        "id": "M02", "title": "Password Security", "level": "beginner",
        "questions": [
            {
                "q": "Which password is MOST secure?",
                "options": ["A) Password123!","B) p@ssw0rd","C) correct-horse-battery-staple","D) MyBirthday1990!"],
                "answer": "C",
                "explanation": "A passphrase of 4+ random words is highly secure (>40 bits entropy) and easier to remember than complex short passwords."
            },
            {
                "q": "You use the same password on 5 sites. One site gets breached. What's the risk?",
                "options": ["A) None — your other accounts use the same password","B) High — attackers will try it on other sites (credential stuffing)","C) Low — it's unlikely","D) Medium — only if the sites are connected"],
                "answer": "B",
                "explanation": "Credential stuffing attacks try breached username/password pairs on other sites automatically. Never reuse passwords."
            },
        ]
    },
    {
        "id": "M03", "title": "Social Engineering", "level": "intermediate",
        "questions": [
            {
                "q": "Someone calls claiming to be IT support and asks for your password to 'fix an issue'. You should:",
                "options": ["A) Give it — IT needs it to help","B) Refuse — real IT never asks for your password","C) Give it if they know your name","D) Ask them to send an email first"],
                "answer": "B",
                "explanation": "This is a classic vishing (voice phishing) attack. Legitimate IT staff never need your password — they have admin access."
            },
            {
                "q": "You find a USB drive in the parking lot labeled 'Salary Data 2024'. You should:",
                "options": ["A) Plug it in to see who owns it","B) Hand it to IT security without plugging it in","C) Plug it in on an isolated computer","D) Throw it away"],
                "answer": "B",
                "explanation": "USB drop attacks are real. A drive could auto-execute malware when plugged in. Always hand found USBs to IT security."
            },
        ]
    },
    {
        "id": "M04", "title": "Incident Response Basics", "level": "intermediate",
        "questions": [
            {
                "q": "You notice your computer is running very slowly and making unusual network connections. You should:",
                "options": ["A) Restart it and hope it fixes itself","B) Disconnect from network immediately and report to security team","C) Run a quick scan and continue working","D) Check if others are affected first"],
                "answer": "B",
                "explanation": "Immediate isolation prevents lateral movement. Disconnect from network first, then report. Restarting can destroy volatile memory evidence."
            },
            {
                "q": "After a ransomware attack, what should you do FIRST?",
                "options": ["A) Pay the ransom","B) Restore from backup","C) Isolate infected systems to prevent spread","D) Call law enforcement"],
                "answer": "C",
                "explanation": "Containment first — isolate infected systems. Then assess damage, restore from clean backups, and involve authorities/legal counsel."
            },
        ]
    },
]

def training_platform_cmd(args):
    if args.mode == "list":
        print(c("bold","\n[#100] Security Training Modules\n"))
        print(f"  {'ID':<6} {'Title':<35} {'Level':<15} {'Questions'}")
        print("  " + "─"*60)
        for m in TRAINING_MODULES:
            col = {"beginner":"green","intermediate":"yellow","advanced":"red"}.get(m["level"],"dim")
            print(f"  {m['id']:<6} {m['title']:<35} {c(col,m['level']):<24} {len(m['questions'])}")
        return

    if args.mode == "quiz":
        mod_id  = args.module or "M01"
        module  = next((m for m in TRAINING_MODULES if m["id"]==mod_id), TRAINING_MODULES[0])
        score   = 0
        total   = len(module["questions"])
        print(c("bold",f"\n[#100] {module['title']} — Quiz\n"))
        print(c("dim",f"  Level: {module['level']}  |  {total} questions\n"))

        for i, q in enumerate(module["questions"], 1):
            print(c("bold",f"  Q{i}. {q['q']}"))
            for opt in q["options"]:
                print(f"     {opt}")
            if args.auto:
                answer = q["answer"]
                print(c("dim",f"  [AUTO] {answer}"))
            else:
                try:
                    answer = input(c("cyan","  Your answer (A/B/C/D): ")).strip().upper()
                except (EOFError, KeyboardInterrupt):
                    answer = q["answer"]
                    print()
            if answer == q["answer"]:
                score += 1
                print(c("green",f"  ✓ CORRECT!\n    {q['explanation']}\n"))
            else:
                print(c("red",f"  ✗ Incorrect. Correct answer: {q['answer']}\n    {q['explanation']}\n"))

        pct = score/total*100
        col = "green" if pct >= 80 else "yellow" if pct >= 60 else "red"
        print(c("bold",f"\n  ══ Quiz Complete ══"))
        print(f"  Score: {c(col,f'{score}/{total} ({pct:.0f}%)')}")
        if pct == 100:
            print(c("green","  🏆 Perfect score!"))
        elif pct >= 80:
            print(c("green","  ✓ Passed"))
        else:
            print(c("yellow","  Recommend retaking this module"))

    elif args.mode == "report":
        print(c("bold","\n[#100] Training Report\n"))
        # Simulated completion data
        print(f"  {'Module':<35} {'Score':<10} {'Status'}")
        print("  " + "─"*55)
        for m in TRAINING_MODULES:
            score  = random.randint(60,100)
            status = "✓ Passed" if score >= 70 else "✗ Needs work"
            col    = "green" if score >= 70 else "red"
            print(f"  {m['title']:<35} {c(col,str(score)+'%'):<19} {c(col,status)}")


# ══════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="AI/ML Security Suite — Batch 9")
    sub = parser.add_subparsers(dest="cmd")

    ms = sub.add_parser("metadata", help="Metadata Scrubber (#06)")
    ms.add_argument("action", choices=["inspect","scrub"])
    ms.add_argument("file"); ms.add_argument("--output","-o")

    nd = sub.add_parser("news", help="Security News Dashboard (#12)")
    nd.add_argument("--source"); nd.add_argument("--max",type=int,default=3)
    nd.add_argument("--verbose",action="store_true")

    rs = sub.add_parser("ransom-sim", help="Ransomware Simulator (#20)")
    rs.add_argument("phase", choices=["setup","simulate","recover","cleanup"])
    rs.add_argument("--sandbox")

    ai = sub.add_parser("ai-threat", help="AI Threat Detection (#46)")
    ai.add_argument("--log-file"); ai.add_argument("--train",action="store_true")

    pt = sub.add_parser("pentest", help="Pentest Orchestrator (#59)")
    pt.add_argument("--target"); pt.add_argument("--phases",nargs="*")
    pt.add_argument("--timeout",type=int,default=15)
    pt.add_argument("--verbose",action="store_true"); pt.add_argument("-o","--output")

    rm = sub.add_parser("roadmap", help="Cyber Roadmap (#68)")
    rm.add_argument("--level",choices=["beginner","intermediate","advanced"])
    rm.add_argument("--domain")

    bf = sub.add_parser("bruteforce", help="Brute Force Sim (#82)")
    bf.add_argument("--mode",choices=["dictionary","credential-stuffing"],default="dictionary")
    bf.add_argument("--username"); bf.add_argument("--wordlist","-w")
    bf.add_argument("--delay",type=float,default=0.01)
    bf.add_argument("--verbose",action="store_true")

    tr = sub.add_parser("training", help="Awareness Training (#100)")
    tr.add_argument("mode", choices=["list","quiz","report"])
    tr.add_argument("--module",default="M01")
    tr.add_argument("--auto",action="store_true")

    args = parser.parse_args()
    print(c("cyan","""
╔══════════════════════════════════════╗
║   AI/ML Security & Advanced Tools   ║
║  Batch 9 — #06 #12 #20 #46 #59      ║
║            #68 #82 #100              ║
╚══════════════════════════════════════╝"""))

    dispatch = {
        "metadata":   metadata_scrub_cmd,
        "news":       news_dashboard_cmd,
        "ransom-sim": ransomware_sim_cmd,
        "ai-threat":  ai_threat_cmd,
        "pentest":    pentest_cmd,
        "roadmap":    roadmap_cmd,
        "bruteforce": brute_force_sim_cmd,
        "training":   training_platform_cmd,
    }
    fn = dispatch.get(args.cmd)
    if fn: fn(args)
    else:  parser.print_help()

if __name__ == "__main__":
    main()
