#!/usr/bin/env python3
"""
BATCH 5 — Authentication & Access Control
Projects: #08 Hash Cracker, #24 OAuth/JWT Analyzer, #29 API Rate Limiter,
          #34 Password Policy Auditor, #61 Password Manager (Java-style in Python),
          #75 Password Strength Analyzer, #78 2FA Auth System,
          #84 Blockchain-Based Login, #93 Secure Voting, #98 Digital Signature
"""

import argparse, base64, hashlib, hmac, json, os, re, secrets, socket, struct
import sys, time, threading, urllib.request, urllib.parse
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Optional

C = {"cyan":"\033[36m","green":"\033[32m","yellow":"\033[33m","red":"\033[31m",
     "bold":"\033[1m","reset":"\033[0m","dim":"\033[90m"}
def c(col,txt): return f"{C.get(col,'')}{txt}{C['reset']}"

# ══════════════════════════════════════════════════════════
#  #08 — HASH CRACKER (dictionary + brute force)
# ══════════════════════════════════════════════════════════

HASH_FUNCS = {
    "md5":    lambda x: hashlib.md5(x).hexdigest(),
    "sha1":   lambda x: hashlib.sha1(x).hexdigest(),
    "sha256": lambda x: hashlib.sha256(x).hexdigest(),
    "sha512": lambda x: hashlib.sha512(x).hexdigest(),
    "ntlm":   lambda x: hashlib.new("md4", x.decode().encode("utf-16-le")).hexdigest(),
}

def detect_hash_type(h: str) -> list:
    lens = {32:"md5",40:"sha1",64:"sha256",128:"sha512",32:"ntlm"}
    results = []
    l = len(h.strip())
    if l == 32:   results.extend(["md5","ntlm"])
    elif l == 40: results.append("sha1")
    elif l == 64: results.append("sha256")
    elif l == 128:results.append("sha512")
    return results

def crack_dict(hash_val: str, wordlist_path: str, hash_type: str = "md5") -> Optional[str]:
    fn = HASH_FUNCS.get(hash_type)
    if not fn: return None
    target = hash_val.lower()
    count  = 0
    try:
        with open(wordlist_path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                word  = line.strip()
                if not word: continue
                count += 1
                candidate = fn(word.encode())
                if candidate == target:
                    return word
                # Common mutations
                for mutation in [word.capitalize(), word.upper(),
                                  word+"1", word+"123", word+"!"]:
                    if fn(mutation.encode()) == target:
                        return mutation
    except FileNotFoundError:
        print(c("yellow",f"[!] Wordlist not found: {wordlist_path}"))
    return None

def crack_brute(hash_val: str, hash_type: str = "md5",
                max_len: int = 6, charset: str = None) -> Optional[str]:
    import itertools
    fn      = HASH_FUNCS.get(hash_type)
    target  = hash_val.lower()
    charset = charset or "abcdefghijklmnopqrstuvwxyz0123456789"
    for length in range(1, max_len+1):
        print(c("dim",f"  Trying length {length}..."), end="\r")
        for combo in itertools.product(charset, repeat=length):
            word = "".join(combo)
            if fn(word.encode()) == target:
                return word
    return None

def hash_crack_cmd(args):
    print(c("bold","\n[#08] Hash Cracker\n"))
    h = args.hash.strip()
    htypes = detect_hash_type(h)
    print(c("dim",f"  Hash     : {h}"))
    print(c("dim",f"  Detected : {', '.join(htypes) or 'unknown'}"))
    ht = args.type or (htypes[0] if htypes else "md5")

    if args.wordlist:
        print(c("dim",f"  Mode     : dictionary ({args.wordlist})"))
        result = crack_dict(h, args.wordlist, ht)
    else:
        print(c("dim",f"  Mode     : brute force (len≤{args.maxlen})"))
        result = crack_brute(h, ht, args.maxlen)

    if result:
        print(c("green",f"\n[+] CRACKED: '{result}'"))
    else:
        print(c("red","\n[-] Not cracked"))

# ══════════════════════════════════════════════════════════
#  #24 — OAuth/JWT Token Analyzer
# ══════════════════════════════════════════════════════════

def decode_jwt_part(part: str) -> dict:
    part += "=" * (4 - len(part) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(part))
    except Exception:
        return {}

def analyze_jwt(token: str) -> dict:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"error": "Not a valid JWT (need 3 parts)"}
    header  = decode_jwt_part(parts[0])
    payload = decode_jwt_part(parts[1])
    result  = {"header": header, "payload": payload, "issues": []}
    alg = header.get("alg","")
    if alg.lower() == "none":
        result["issues"].append({"severity":"CRITICAL","msg":"Algorithm 'none' - no signature"})
    elif alg.upper() in ("HS256","HS384","HS512"):
        result["issues"].append({"severity":"MEDIUM","msg":f"Symmetric alg {alg} - shared secret"})
    now = time.time()
    if "exp" not in payload:
        result["issues"].append({"severity":"HIGH","msg":"No expiry (exp) claim"})
    elif payload["exp"] < now:
        result["issues"].append({"severity":"HIGH","msg":f"Token EXPIRED {datetime.fromtimestamp(payload['exp']).isoformat()}"})
    if "iat" not in payload:
        result["issues"].append({"severity":"LOW","msg":"No issued-at (iat) claim"})
    for sensitive in ["password","secret","ssn","credit"]:
        if sensitive in str(payload).lower():
            result["issues"].append({"severity":"HIGH","msg":f"Sensitive field in payload: {sensitive}"})
    return result

def jwt_cmd(args):
    print(c("bold","\n[#24] JWT / OAuth Token Analyzer\n"))
    result = analyze_jwt(args.token)
    if "error" in result:
        print(c("red",f"[!] {result['error']}")); return
    print(c("bold","  Header:")); print(f"    {json.dumps(result['header'])}")
    print(c("bold","\n  Payload:"))
    for k,v in result["payload"].items():
        if k in ("exp","iat","nbf"):
            try: v = f"{v} ({datetime.fromtimestamp(v).isoformat()})"
            except: pass
        print(f"    {k}: {v}")
    print(c("bold","\n  Issues:"))
    if not result["issues"]:
        print(c("green","    ✓ No issues found"))
    for issue in result["issues"]:
        col = {"CRITICAL":"red","HIGH":"red","MEDIUM":"yellow","LOW":"dim"}.get(issue["severity"],"dim")
        print(c(col,f"    [{issue['severity']}] {issue['msg']}"))
    # Try to brute force weak HS256 key
    if result["header"].get("alg","").upper() in ("HS256","HS384","HS512") and args.crack:
        print(c("cyan","\n  [*] Attempting weak key detection..."))
        parts = args.token.split(".")
        common = ["secret","password","123456","jwt","key","admin","test","changeme"]
        header_payload = (parts[0]+"."+parts[1]).encode()
        alg = result["header"]["alg"].upper()
        hashfn = {"HS256":hashlib.sha256,"HS384":hashlib.sha384,"HS512":hashlib.sha512}[alg]
        sig    = base64.urlsafe_b64decode(parts[2] + "==")
        for word in common:
            expected = hmac.new(word.encode(), header_payload, hashfn).digest()
            if hmac.compare_digest(expected, sig):
                print(c("red",f"  [CRACKED] JWT secret is: '{word}'"))
                return
        print(c("dim","  No common weak secrets found"))

# ══════════════════════════════════════════════════════════
#  #29 — API Rate Limiter (token bucket)
# ══════════════════════════════════════════════════════════

class RateLimiter:
    def __init__(self, rate: float, capacity: int):
        self.rate     = rate    # tokens/second
        self.capacity = capacity
        self.buckets  = {}      # key → (tokens, last_refill)
        self.lock     = threading.Lock()

    def allow(self, key: str) -> tuple:
        with self.lock:
            now = time.time()
            if key not in self.buckets:
                self.buckets[key] = [self.capacity, now]
            tokens, last = self.buckets[key]
            elapsed = now - last
            tokens  = min(self.capacity, tokens + elapsed * self.rate)
            if tokens >= 1:
                self.buckets[key] = [tokens - 1, now]
                return True, int(tokens - 1)
            self.buckets[key] = [tokens, now]
            return False, 0

def rate_limiter_demo(args):
    print(c("bold","\n[#29] API Rate Limiter — Token Bucket Demo\n"))
    rl = RateLimiter(rate=args.rate, capacity=args.capacity)
    print(c("dim",f"  Rate: {args.rate} req/s  Capacity: {args.capacity}\n"))
    print(f"  {'#':<5} {'Key':<20} {'Allowed':<12} {'Tokens Left'}")
    print("  " + "─"*50)
    keys = ["user:alice","user:bob","user:alice","user:alice",
            "user:alice","ip:192.168.1.1","user:alice","user:alice"]
    for i, key in enumerate(keys * 3, 1):
        allowed, tokens = rl.allow(key)
        col = "green" if allowed else "red"
        status = c(col,"ALLOW" if allowed else "DENY ")
        print(f"  {i:<5} {key:<20} {status:<19} {tokens}")
        time.sleep(0.05)

# ══════════════════════════════════════════════════════════
#  #34 — Password Policy Auditor
# ══════════════════════════════════════════════════════════

PASS_POLICY = {
    "min_length":    12,
    "require_upper": True,
    "require_lower": True,
    "require_digit": True,
    "require_symbol":True,
    "max_repeated":  3,
    "min_entropy":   50.0,
    "disallow_dict": True,
}

COMMON_PASSWORDS = {
    "password","123456","password1","admin","letmein","welcome",
    "monkey","1234567890","dragon","master","qwerty","abc123",
}

def calc_entropy(password: str) -> float:
    import math
    pool = 0
    if re.search(r'[a-z]', password): pool += 26
    if re.search(r'[A-Z]', password): pool += 26
    if re.search(r'\d',    password): pool += 10
    if re.search(r'[^a-zA-Z0-9]', password): pool += 32
    return len(password) * math.log2(max(pool, 1))

def audit_password(password: str, policy: dict = None) -> dict:
    policy = policy or PASS_POLICY
    issues = []
    score  = 100

    if len(password) < policy["min_length"]:
        issues.append(f"Too short: {len(password)} < {policy['min_length']}")
        score -= 25
    if policy["require_upper"] and not re.search(r'[A-Z]', password):
        issues.append("Missing uppercase letter"); score -= 10
    if policy["require_lower"] and not re.search(r'[a-z]', password):
        issues.append("Missing lowercase letter"); score -= 10
    if policy["require_digit"] and not re.search(r'\d', password):
        issues.append("Missing digit"); score -= 10
    if policy["require_symbol"] and not re.search(r'[^a-zA-Z0-9]', password):
        issues.append("Missing symbol"); score -= 15
    if policy["disallow_dict"] and password.lower() in COMMON_PASSWORDS:
        issues.append("Common dictionary password!"); score -= 40

    # Repeated chars
    max_rep = max((len(list(g)) for _, g in __import__("itertools").groupby(password)), default=0)
    if max_rep > policy["max_repeated"]:
        issues.append(f"Repeated chars: {max_rep} in a row"); score -= 10

    entropy = calc_entropy(password)
    if entropy < policy["min_entropy"]:
        issues.append(f"Low entropy: {entropy:.1f} < {policy['min_entropy']}"); score -= 15

    strength = "WEAK" if score < 40 else "FAIR" if score < 70 else "GOOD" if score < 90 else "STRONG"
    return {"score": max(0,score), "strength": strength, "issues": issues, "entropy": entropy}

def password_audit_cmd(args):
    print(c("bold","\n[#34/#75] Password Policy Auditor & Strength Analyzer\n"))
    passwords = args.passwords or []
    if args.file:
        with open(args.file) as f:
            passwords = [l.strip() for l in f if l.strip()]
    if not passwords:
        print(c("yellow","[!] No passwords provided")); return

    print(f"  {'Password':<25} {'Score':<8} {'Strength':<10} {'Entropy':<10} Issues")
    print("  " + "─"*75)
    for pwd in passwords[:50]:
        result = audit_password(pwd)
        col    = {"WEAK":"red","FAIR":"yellow","GOOD":"cyan","STRONG":"green"}[result["strength"]]
        display= (pwd[:20]+"...") if len(pwd)>20 else pwd
        issues = "; ".join(result["issues"][:2]) or "none"
        print(f"  {display:<25} {result['score']:<8} {c(col,result['strength']):<19} "
              f"{result['entropy']:<10.1f} {c('dim',issues[:40])}")

# ══════════════════════════════════════════════════════════
#  #61 — Password Manager
# ══════════════════════════════════════════════════════════

VAULT_FILE = "vault.enc"

class PasswordManager:
    def __init__(self, master_password: str, vault_path: str = VAULT_FILE):
        self.master = master_password
        self.path   = vault_path
        self.vault  = {}
        self._load()

    def _key(self) -> bytes:
        salt = b"pwmgr_salt_v1"
        return hashlib.pbkdf2_hmac("sha256", self.master.encode(), salt, 300_000, 32)

    def _encrypt(self, data: str) -> str:
        key   = self._key()
        nonce = os.urandom(16)
        raw   = data.encode()
        ks    = b"".join(hashlib.sha256(key+nonce+i.to_bytes(4,"big")).digest()
                         for i in range(len(raw)//32+2))
        ct    = bytes(a^b for a,b in zip(raw, ks[:len(raw)]))
        mac   = hmac.new(key, nonce+ct, hashlib.sha256).digest()
        return base64.b64encode(nonce+mac+ct).decode()

    def _simple_encrypt(self, data: str) -> str:
        """Simple but secure XOR encryption with HMAC."""
        key   = self._key()
        nonce = os.urandom(16)
        keystream = b""
        for i in range(len(data)//32+2):
            keystream += hashlib.sha256(key + nonce + i.to_bytes(4,"big")).digest()
        ct  = bytes(a^b for a,b in zip(data.encode(), keystream[:len(data)]))
        tag = hmac.new(key, nonce+ct, hashlib.sha256).digest()
        return base64.b64encode(nonce+tag+ct).decode()

    def _simple_decrypt(self, enc: str) -> str:
        key  = self._key()
        raw  = base64.b64decode(enc)
        nonce= raw[:16]; tag_s = raw[16:48]; ct = raw[48:]
        keystream = b""
        for i in range(len(ct)//32+2):
            keystream += hashlib.sha256(key + nonce + i.to_bytes(4,"big")).digest()
        tag_c = hmac.new(key, nonce+ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag_s, tag_c):
            raise ValueError("Wrong master password or corrupted vault")
        return bytes(a^b for a,b in zip(ct, keystream[:len(ct)])).decode()

    def _load(self):
        if os.path.exists(self.path):
            try:
                with open(self.path) as f:
                    raw = json.load(f)
                data = self._simple_decrypt(raw.get("data",""))
                self.vault = json.loads(data)
            except Exception:
                self.vault = {}

    def _save(self):
        enc = self._simple_encrypt(json.dumps(self.vault))
        with open(self.path,"w") as f:
            json.dump({"data":enc,"modified":datetime.now().isoformat()}, f)

    def add(self, site: str, username: str, password: str, notes: str = ""):
        self.vault[site] = {"username":username,"password":password,
                            "notes":notes,"created":datetime.now().isoformat(),
                            "strength":audit_password(password)["strength"]}
        self._save()
        print(c("green",f"[+] Saved credentials for: {site}"))

    def get(self, site: str) -> Optional[dict]:
        return self.vault.get(site)

    def generate(self, length: int = 20, symbols: bool = True) -> str:
        chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        if symbols: chars += "!@#$%^&*()-_=+[]{}|;:,.<>?"
        while True:
            pwd = "".join(secrets.choice(chars) for _ in range(length))
            r   = audit_password(pwd)
            if r["score"] >= 80: return pwd

    def list(self) -> list:
        return [(site, v["username"], v["strength"])
                for site, v in self.vault.items()]

def pwmgr_cmd(args):
    pm = PasswordManager(args.master, args.vault)
    if args.pwcmd == "add":
        pwd = args.password or pm.generate()
        pm.add(args.site, args.username, pwd, args.notes or "")
        print(c("dim",f"  Password: {pwd}"))
    elif args.pwcmd == "get":
        entry = pm.get(args.site)
        if entry:
            print(c("bold",f"\n  Site    : {args.site}"))
            print(f"  User    : {entry['username']}")
            print(f"  Pass    : {entry['password']}")
            if entry.get("notes"): print(f"  Notes   : {entry['notes']}")
        else:
            print(c("yellow",f"[!] No entry for: {args.site}"))
    elif args.pwcmd == "generate":
        pwd = pm.generate(args.length or 20)
        print(c("green",f"[+] Generated: {pwd}"))
        r   = audit_password(pwd)
        print(c("dim",f"    Score: {r['score']}  Entropy: {r['entropy']:.1f} bits"))
    elif args.pwcmd == "list":
        entries = pm.list()
        if not entries: print(c("dim","  Vault is empty")); return
        print(f"\n  {'Site':<30} {'Username':<25} {'Strength'}")
        print("  " + "─"*60)
        for site, user, strength in entries:
            col = {"STRONG":"green","GOOD":"cyan","FAIR":"yellow","WEAK":"red"}.get(strength,"dim")
            print(f"  {site:<30} {user:<25} {c(col,strength)}")

# ══════════════════════════════════════════════════════════
#  #78 — 2FA Authentication System (TOTP)
# ══════════════════════════════════════════════════════════

def totp_generate(secret: bytes, counter: int = None, digits: int = 6,
                  period: int = 30) -> str:
    if counter is None:
        counter = int(time.time()) // period
    msg = struct.pack(">Q", counter)
    h   = hmac.new(secret, msg, hashlib.sha1).digest()
    off = h[-1] & 0x0f
    val = struct.unpack(">I", h[off:off+4])[0] & 0x7fffffff
    return str(val % (10 ** digits)).zfill(digits)

def totp_verify(secret: bytes, code: str, window: int = 1, period: int = 30) -> bool:
    counter = int(time.time()) // period
    for delta in range(-window, window+1):
        if totp_generate(secret, counter+delta) == code:
            return True
    return False

def totp_secret() -> bytes:
    return base64.b32encode(secrets.token_bytes(20))

def auth_2fa_cmd(args):
    print(c("bold","\n[#78] 2FA / TOTP System\n"))
    if args.auth2fa_cmd == "setup":
        secret = totp_secret()
        print(c("green",f"[+] 2FA Secret (base32): {secret.decode()}"))
        print(c("dim",   "    Add to Google Authenticator / Authy"))
        # Show provisioning URI
        uri = (f"otpauth://totp/{urllib.parse.quote(args.account)}?"
               f"secret={secret.decode()}&issuer=CyberSecurity")
        print(c("dim",f"    URI: {uri}"))
        if args.save:
            with open(args.save,"w") as f:
                json.dump({"secret":secret.decode(),"account":args.account}, f)
            print(c("green",f"[+] Saved to {args.save}"))
    elif args.auth2fa_cmd == "verify":
        secret_b32 = args.secret or ""
        if args.load:
            with open(args.load) as f:
                secret_b32 = json.load(f)["secret"]
        secret = base64.b32decode(secret_b32.upper())
        ok = totp_verify(secret, args.code)
        if ok:
            print(c("green","[+] TOTP code VALID ✓"))
        else:
            print(c("red","[-] TOTP code INVALID ✗"))
            current = totp_generate(secret)
            print(c("dim",f"    Current code: {current}"))
    elif args.auth2fa_cmd == "generate":
        secret = base64.b32decode(args.secret.upper())
        code   = totp_generate(secret)
        remaining = 30 - (int(time.time()) % 30)
        print(c("bold",f"  Current code: {code}  (valid {remaining}s)"))

# ══════════════════════════════════════════════════════════
#  #98 — Digital Signature Verification
# ══════════════════════════════════════════════════════════

def sign_document(data: bytes, private_key: bytes) -> bytes:
    """HMAC-SHA256 based document signing."""
    return hmac.new(private_key, data, hashlib.sha256).digest()

def verify_signature(data: bytes, signature: bytes, public_key: bytes) -> bool:
    expected = hmac.new(public_key, data, hashlib.sha256).digest()
    return hmac.compare_digest(expected, signature)

def generate_keypair() -> tuple:
    """Generate signing keypair (symmetric for stdlib compat)."""
    key = secrets.token_bytes(32)
    return key, key  # private, public (symmetric demo)

def sign_cmd(args):
    print(c("bold","\n[#98] Digital Signature System\n"))
    if args.sigcmd == "keygen":
        priv, pub = generate_keypair()
        out = {"private": priv.hex(), "public": pub.hex(),
               "created": datetime.now().isoformat()}
        with open(args.output or "signing_key.json","w") as f:
            json.dump(out, f, indent=2)
        print(c("green",f"[+] Keypair saved to {args.output or 'signing_key.json'}"))
    elif args.sigcmd == "sign":
        with open(args.keyfile) as f:
            keys = json.load(f)
        priv = bytes.fromhex(keys["private"])
        data = open(args.file,"rb").read() if args.file else args.data.encode()
        sig  = sign_document(data, priv)
        out  = {"file": args.file or "<data>",
                "hash": hashlib.sha256(data).hexdigest(),
                "signature": sig.hex(),
                "signed_at": datetime.now().isoformat()}
        with open(args.sigout or "signature.json","w") as f:
            json.dump(out, f, indent=2)
        print(c("green",f"[+] Signature: {sig.hex()}"))
    elif args.sigcmd == "verify":
        with open(args.keyfile) as f:
            keys = json.load(f)
        with open(args.sigfile) as f:
            sig_data = json.load(f)
        pub  = bytes.fromhex(keys["public"])
        data = open(args.file,"rb").read() if args.file else args.data.encode()
        sig  = bytes.fromhex(sig_data["signature"])
        # Verify hash integrity
        actual_hash = hashlib.sha256(data).hexdigest()
        if actual_hash != sig_data.get("hash",""):
            print(c("red","[!] File hash mismatch — file may be modified"))
        ok = verify_signature(data, sig, pub)
        if ok:
            print(c("green","[+] Signature VALID ✓"))
            print(c("dim",f"    Signed at: {sig_data.get('signed_at','')}"))
        else:
            print(c("red","[-] Signature INVALID ✗"))

# ══════════════════════════════════════════════════════════
#  #93 — Secure Voting System
# ══════════════════════════════════════════════════════════

class SecureVotingSystem:
    def __init__(self, election_id: str, candidates: list):
        self.election_id = election_id
        self.candidates  = candidates
        self.votes       = []
        self.voter_keys  = {}   # voter_id → blind_token
        self.tallied     = False

    def register_voter(self, voter_id: str) -> str:
        """Issue a one-time voting token."""
        if voter_id in self.voter_keys:
            raise ValueError("Already registered")
        token = secrets.token_hex(32)
        self.voter_keys[voter_id] = hashlib.sha256(token.encode()).hexdigest()
        return token

    def cast_vote(self, token: str, candidate: str) -> str:
        """Cast a vote using the token (anonymized)."""
        if candidate not in self.candidates:
            raise ValueError(f"Invalid candidate: {candidate}")
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        # Check token is valid & unused
        if token_hash not in self.voter_keys.values():
            raise ValueError("Invalid token")
        for v in self.votes:
            if v["token_hash"] == token_hash:
                raise ValueError("Vote already cast")
        receipt = secrets.token_hex(16)
        self.votes.append({
            "token_hash": token_hash,
            "candidate":  candidate,
            "receipt":    receipt,
            "timestamp":  datetime.now().isoformat(),
        })
        # Invalidate token
        for vid in list(self.voter_keys.keys()):
            if self.voter_keys[vid] == token_hash:
                self.voter_keys[vid] = "USED"
        return receipt

    def tally(self) -> dict:
        results = {c: 0 for c in self.candidates}
        for vote in self.votes:
            results[vote["candidate"]] = results.get(vote["candidate"],0) + 1
        total = sum(results.values())
        return {"election": self.election_id, "total_votes": total,
                "results": results, "tallied_at": datetime.now().isoformat()}

def voting_cmd(args):
    print(c("bold","\n[#93] Secure Voting System\n"))
    vs = SecureVotingSystem("Election-2025", ["Alice","Bob","Charlie"])
    tokens = {}
    for voter in ["voter1","voter2","voter3","voter4","voter5"]:
        tokens[voter] = vs.register_voter(voter)
    print(c("green",f"[+] {len(tokens)} voters registered"))
    # Cast votes
    votes = [("voter1","Alice"),("voter2","Bob"),("voter3","Alice"),
             ("voter4","Charlie"),("voter5","Alice")]
    for voter, cand in votes:
        receipt = vs.cast_vote(tokens[voter], cand)
        print(c("dim",f"  Vote cast by {voter} → {cand}  receipt={receipt[:8]}..."))
    # Tally
    result = vs.tally()
    print(c("bold","\n  Election Results:"))
    print(f"  Total votes: {result['total_votes']}")
    for cand, cnt in sorted(result["results"].items(), key=lambda x:-x[1]):
        pct = cnt/result["total_votes"]*100
        bar = "█"*int(pct/5)
        print(f"  {cand:<15} {bar:<20} {cnt} votes ({pct:.1f}%)")

# ══════════════════════════════════════════════════════════
#  #84 — Blockchain-Based Login (simplified demo)
# ══════════════════════════════════════════════════════════

class BlockchainAuth:
    def __init__(self):
        self.chain    = [self._genesis()]
        self.pending  = []
        self.wallets  = {}  # address → public_key_hash

    def _genesis(self):
        return {"index":0,"timestamp":"2024-01-01","data":"Genesis",
                "prev_hash":"0"*64,"hash":hashlib.sha256(b"genesis").hexdigest()}

    def _hash_block(self, block: dict) -> str:
        data = json.dumps({k:v for k,v in block.items() if k!="hash"}, sort_keys=True)
        return hashlib.sha256(data.encode()).hexdigest()

    def register(self, username: str, password: str) -> str:
        """Register user, store hashed credentials on chain."""
        salt    = secrets.token_hex(16)
        pw_hash = hashlib.sha256(f"{salt}{password}".encode()).hexdigest()
        address = hashlib.sha256(username.encode()).hexdigest()[:40]
        block   = {
            "index":     len(self.chain),
            "timestamp": datetime.now().isoformat(),
            "data":      {"op":"register","address":address,
                          "username_hash": hashlib.sha256(username.encode()).hexdigest(),
                          "credential_hash": pw_hash, "salt": salt},
            "prev_hash": self.chain[-1]["hash"],
        }
        block["hash"] = self._hash_block(block)
        self.chain.append(block)
        self.wallets[address] = {"salt":salt,"pw_hash":pw_hash,"username":username}
        return address

    def login(self, username: str, password: str) -> bool:
        address = hashlib.sha256(username.encode()).hexdigest()[:40]
        wallet  = self.wallets.get(address)
        if not wallet: return False
        expected = hashlib.sha256(f"{wallet['salt']}{password}".encode()).hexdigest()
        return hmac.compare_digest(expected, wallet["pw_hash"])

    def verify_chain(self) -> bool:
        for i in range(1, len(self.chain)):
            b = self.chain[i]
            if self._hash_block(b) != b["hash"]:  return False
            if b["prev_hash"] != self.chain[i-1]["hash"]: return False
        return True

def blockchain_cmd(args):
    print(c("bold","\n[#84] Blockchain-Based Authentication\n"))
    auth = BlockchainAuth()
    addr = auth.register("alice", "SecurePass123!")
    print(c("green",f"[+] Registered alice → address: {addr[:16]}..."))
    ok1 = auth.login("alice","SecurePass123!")
    ok2 = auth.login("alice","wrongpassword")
    print(c("green" if ok1 else "red", f"  Login (correct): {'✓' if ok1 else '✗'}"))
    print(c("green" if ok2 else "red", f"  Login (wrong)  : {'✓' if ok2 else '✗'}"))
    valid = auth.verify_chain()
    print(c("green",f"[+] Chain integrity: {'valid ✓' if valid else 'INVALID ✗'}"))
    print(c("dim",f"    Chain length: {len(auth.chain)} blocks"))

# ══════════════════════════════════════════════════════════
#  MAIN CLI
# ══════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Authentication Suite — Batch 5 Projects #08/#24/#29/#34/#61/#75/#78/#84/#93/#98")
    sub = parser.add_subparsers(dest="cmd")

    # #08 hash crack
    hc = sub.add_parser("crack", help="Hash Cracker (#08)")
    hc.add_argument("hash"); hc.add_argument("--type"); hc.add_argument("--wordlist","-w")
    hc.add_argument("--maxlen",type=int,default=5)

    # #24 jwt
    jt = sub.add_parser("jwt", help="JWT Analyzer (#24)")
    jt.add_argument("token"); jt.add_argument("--crack",action="store_true")

    # #29 rate-limiter
    rl = sub.add_parser("rate-limiter", help="Rate Limiter (#29)")
    rl.add_argument("--rate",type=float,default=2.0)
    rl.add_argument("--capacity",type=int,default=5)

    # #34/#75 password
    pa = sub.add_parser("password-audit", help="Password Auditor (#34/#75)")
    pa.add_argument("passwords",nargs="*"); pa.add_argument("--file","-f")

    # #61 password manager
    pm = sub.add_parser("pwmgr", help="Password Manager (#61)")
    pm.add_argument("pwcmd",choices=["add","get","generate","list"])
    pm.add_argument("--site"); pm.add_argument("--username"); pm.add_argument("--password")
    pm.add_argument("--notes"); pm.add_argument("--master",required=True)
    pm.add_argument("--vault",default=VAULT_FILE); pm.add_argument("--length",type=int)

    # #78 2fa
    tf = sub.add_parser("2fa", help="TOTP 2FA (#78)")
    tf.add_argument("auth2fa_cmd",choices=["setup","verify","generate"])
    tf.add_argument("--account",default="user@example.com"); tf.add_argument("--secret")
    tf.add_argument("--code"); tf.add_argument("--save"); tf.add_argument("--load")

    # #84 blockchain
    sub.add_parser("blockchain", help="Blockchain Auth (#84)")

    # #93 voting
    sub.add_parser("voting", help="Secure Voting (#93)")

    # #98 signing
    sg = sub.add_parser("sign", help="Digital Signature (#98)")
    sg.add_argument("sigcmd",choices=["keygen","sign","verify"])
    sg.add_argument("--keyfile"); sg.add_argument("--file"); sg.add_argument("--data")
    sg.add_argument("--output","-o"); sg.add_argument("--sigout"); sg.add_argument("--sigfile")

    args = parser.parse_args()
    print(c("cyan","""
╔══════════════════════════════════════╗
║  Authentication & Access Control     ║
║  Batch 5 — Projects #08 #24 #29 #34  ║
║           #61 #75 #78 #84 #93 #98    ║
╚══════════════════════════════════════╝"""))

    dispatch = {
        "crack":        hash_crack_cmd,
        "jwt":          jwt_cmd,
        "rate-limiter": rate_limiter_demo,
        "password-audit":password_audit_cmd,
        "pwmgr":        pwmgr_cmd,
        "2fa":          auth_2fa_cmd,
        "blockchain":   lambda _: blockchain_cmd(_),
        "voting":       lambda _: voting_cmd(_),
        "sign":         sign_cmd,
    }
    fn = dispatch.get(args.cmd)
    if fn: fn(args)
    else:  parser.print_help()

if __name__ == "__main__":
    main()
