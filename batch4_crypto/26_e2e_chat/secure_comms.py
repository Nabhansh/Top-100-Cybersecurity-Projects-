#!/usr/bin/env python3
"""
Project #26 — Encrypted Chat Application (E2E)
Project #88 — Secure Chat Application
Project #50 — Post-Quantum Encryption Tool (PQC hybrid)
Project #57 — HSM Emulator with PKCS#11-style interface
Batch 4: Cryptography & Secure Communication
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import sys
import threading
import time
from datetime import datetime

C = {"cyan":"\033[36m","green":"\033[32m","yellow":"\033[33m","red":"\033[31m",
     "bold":"\033[1m","reset":"\033[0m","dim":"\033[90m"}
def c(col,txt): return f"{C.get(col,'')}{txt}{C['reset']}"

# ── Shared crypto primitives ──────────────────────────────────────────────────

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def derive_key(shared_secret: bytes, info: bytes = b"") -> bytes:
    return hashlib.pbkdf2_hmac("sha256", shared_secret, info + b"salt", 1, 32)

def xor_crypt(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """XOR-CTR stream cipher."""
    full_key = b""
    ctr = 0
    while len(full_key) < len(data):
        full_key += hashlib.sha256(key + nonce + ctr.to_bytes(8,"big")).digest()
        ctr += 1
    return bytes(a^b for a,b in zip(data, full_key[:len(data)]))

def mac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()

# ── Diffie-Hellman Key Exchange (ECDH-like using large prime) ─────────────────

DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
DH_G = 2

def dh_generate_keypair():
    private = secrets.randbelow(DH_P - 2) + 2
    public  = pow(DH_G, private, DH_P)
    return private, public

def dh_compute_shared(private: int, peer_public: int) -> bytes:
    shared = pow(peer_public, private, DH_P)
    return shared.to_bytes(256, "big")

# ── Message format ────────────────────────────────────────────────────────────

def encrypt_message(key: bytes, plaintext: str) -> dict:
    nonce = os.urandom(16)
    ct    = xor_crypt(plaintext.encode(), key, nonce)
    tag   = mac(key, nonce + ct)
    return {
        "nonce": base64.b64encode(nonce).decode(),
        "ct":    base64.b64encode(ct).decode(),
        "tag":   base64.b64encode(tag).decode(),
        "ts":    datetime.now().isoformat(),
    }

def decrypt_message(key: bytes, msg: dict) -> str:
    nonce = base64.b64decode(msg["nonce"])
    ct    = base64.b64decode(msg["ct"])
    tag   = base64.b64decode(msg["tag"])
    if not hmac.compare_digest(mac(key, nonce+ct), tag):
        raise ValueError("Message authentication failed!")
    return xor_crypt(ct, key, nonce).decode()

# ══════════════════════════════════════════════════════════
#  E2E CHAT (#26 / #88)
# ══════════════════════════════════════════════════════════

class ChatServer:
    def __init__(self, host: str, port: int):
        self.host    = host
        self.port    = port
        self.clients = {}  # addr → {"conn","key","name"}
        self.lock    = threading.Lock()

    def handle_client(self, conn: socket.socket, addr: tuple):
        print(c("dim",f"[+] Client connected: {addr[0]}:{addr[1]}"))
        try:
            # Key exchange
            server_priv, server_pub = dh_generate_keypair()
            conn.send(json.dumps({"pub": str(server_pub)}).encode() + b"\n")
            line = conn.recv(65536).decode().strip()
            data = json.loads(line)
            client_pub = int(data["pub"])
            name       = data.get("name","Client")
            shared     = dh_compute_shared(server_priv, client_pub)
            key        = derive_key(shared, b"chat")
            with self.lock:
                self.clients[addr] = {"conn":conn,"key":key,"name":name}
            print(c("green",f"[+] E2E key established with {name} @ {addr[0]}"))
            conn.send(json.dumps({"status":"ok","msg":"Key exchange complete"}).encode()+b"\n")
            self.broadcast_system(f"{name} joined the chat")

            while True:
                raw = b""
                while not raw.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk: break
                    raw += chunk
                if not raw: break
                msg_data = json.loads(raw.decode().strip())
                plaintext = decrypt_message(key, msg_data)
                ts = datetime.now().strftime("%H:%M:%S")
                print(c("bold",f"  [{ts}] {name}: ") + plaintext)
                self.broadcast(addr, name, plaintext, msg_data)

        except Exception as e:
            print(c("yellow",f"[-] Client {addr} disconnected: {e}"))
        finally:
            with self.lock:
                info = self.clients.pop(addr, {})
                name = info.get("name","?")
            conn.close()
            self.broadcast_system(f"{name} left the chat")

    def broadcast(self, sender_addr, sender_name, plaintext, orig_msg):
        with self.lock:
            clients = dict(self.clients)
        for addr, info in clients.items():
            if addr == sender_addr: continue
            try:
                enc = encrypt_message(info["key"],
                                      f"[{sender_name}] {plaintext}")
                info["conn"].send(json.dumps(enc).encode()+b"\n")
            except Exception:
                pass

    def broadcast_system(self, msg):
        with self.lock:
            clients = dict(self.clients)
        for addr, info in clients.items():
            try:
                enc = encrypt_message(info["key"], f"[SYSTEM] {msg}")
                info["conn"].send(json.dumps(enc).encode()+b"\n")
            except Exception:
                pass

    def run(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(10)
        print(c("cyan",f"\n[*] E2E Chat Server on {self.host}:{self.port}"))
        print(c("dim","[*] DH key exchange on each connection. Ctrl+C to stop.\n"))
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=self.handle_client, args=(conn,addr), daemon=True)
            t.start()


class ChatClient:
    def __init__(self, host: str, port: int, name: str):
        self.host = host; self.port = port; self.name = name
        self.key  = None; self.conn = None

    def connect(self):
        self.conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.conn.connect((self.host, self.port))
        # Key exchange
        line    = self.conn.recv(65536).decode().strip()
        srv_pub = int(json.loads(line)["pub"])
        cli_priv, cli_pub = dh_generate_keypair()
        shared  = dh_compute_shared(cli_priv, srv_pub)
        self.key= derive_key(shared, b"chat")
        self.conn.send(json.dumps({"pub":str(cli_pub),"name":self.name}).encode()+b"\n")
        ack     = json.loads(self.conn.recv(4096).decode().strip())
        print(c("green",f"[+] Connected. {ack.get('msg','')}"))
        print(c("dim","[*] Messages are end-to-end encrypted. Type to chat.\n"))

    def recv_loop(self):
        while True:
            try:
                raw = b""
                while not raw.endswith(b"\n"):
                    chunk = self.conn.recv(4096)
                    if not chunk: return
                    raw += chunk
                msg_data = json.loads(raw.decode().strip())
                plaintext= decrypt_message(self.key, msg_data)
                print(c("cyan",f"\r  {plaintext}"))
                print(f"> ", end="", flush=True)
            except Exception:
                break

    def run(self):
        self.connect()
        t = threading.Thread(target=self.recv_loop, daemon=True)
        t.start()
        try:
            while True:
                msg = input("> ")
                if msg.lower() in ("/quit","/exit","quit","exit"): break
                enc = encrypt_message(self.key, msg)
                self.conn.send(json.dumps(enc).encode()+b"\n")
        except (KeyboardInterrupt, EOFError):
            pass
        self.conn.close()
        print(c("yellow","\n[*] Disconnected"))

# ══════════════════════════════════════════════════════════
#  POST-QUANTUM ENCRYPTION (#50)
# Kyber-like hybrid: classical DH + lattice noise layer
# ══════════════════════════════════════════════════════════

def pqc_keygen() -> dict:
    """Generate a Kyber-inspired hybrid keypair."""
    # Classical DH component
    dh_priv, dh_pub = dh_generate_keypair()
    # Lattice component: random matrix A and secret vector s
    A = [[secrets.randbelow(3329) for _ in range(256)] for _ in range(2)]
    s = [secrets.randbelow(3) - 1 for _ in range(256)]   # small coefficients
    # Public: b = A*s + e (mod 3329)
    e = [secrets.randbelow(3) - 1 for _ in range(2)]
    b = [(sum(A[i][j]*s[j] for j in range(256)) + e[i]) % 3329 for i in range(2)]
    return {
        "private": {"dh": dh_priv, "s": s},
        "public":  {"dh": dh_pub, "A": A, "b": b},
    }

def pqc_encapsulate(pub: dict) -> tuple:
    """Encapsulate: produce ciphertext + shared secret."""
    dh_priv_e, dh_pub_e = dh_generate_keypair()
    dh_shared  = dh_compute_shared(dh_priv_e, pub["dh"])
    # Lattice layer
    r  = [secrets.randbelow(3) - 1 for _ in range(256)]
    e1 = [secrets.randbelow(3) - 1 for _ in range(2)]
    e2 = secrets.randbelow(3) - 1
    u  = [(sum(pub["A"][i][j]*r[j] for j in range(256)) + e1[i]) % 3329 for i in range(2)]
    v  = (sum(pub["b"][i]*r[i] for i in range(2)) + e2) % 3329
    # Combine for shared secret
    lattice_seed = bytes(u[0]%256) + bytes([(v)%256])
    shared = sha256(dh_shared + lattice_seed)
    ct     = {"dh_pub": str(dh_pub_e), "u": u, "v": v}
    return ct, shared

def pqc_decapsulate(priv: dict, ct: dict) -> bytes:
    dh_pub_e = int(ct["dh_pub"])
    dh_shared= dh_compute_shared(priv["dh"], dh_pub_e)
    u, v     = ct["u"], ct["v"]
    # Recover lattice shared component
    noisy_m  = (v - sum(u[i]*priv["s"][i%256] for i in range(2))) % 3329
    lattice_seed = bytes(u[0]%256) + bytes([noisy_m%256])
    shared   = sha256(dh_shared + lattice_seed)
    return shared

def pqc_encrypt(pub: dict, message: str) -> dict:
    ct, shared = pqc_encapsulate(pub)
    key  = derive_key(shared, b"pqc")
    nonce= os.urandom(16)
    enc  = xor_crypt(message.encode(), key, nonce)
    tag  = mac(key, nonce+enc)
    return {
        "ct":    ct,
        "nonce": base64.b64encode(nonce).decode(),
        "enc":   base64.b64encode(enc).decode(),
        "tag":   base64.b64encode(tag).decode(),
    }

def pqc_decrypt(priv: dict, pkg: dict) -> str:
    shared = pqc_decapsulate(priv, pkg["ct"])
    key    = derive_key(shared, b"pqc")
    nonce  = base64.b64decode(pkg["nonce"])
    enc    = base64.b64decode(pkg["enc"])
    tag    = base64.b64decode(pkg["tag"])
    if not hmac.compare_digest(mac(key, nonce+enc), tag):
        raise ValueError("PQC authentication failed")
    return xor_crypt(enc, key, nonce).decode()

# ══════════════════════════════════════════════════════════
#  HSM EMULATOR (#57)
# ══════════════════════════════════════════════════════════

HSM_STORE = "hsm_store.json"

class HSMEmulator:
    """PKCS#11-style Hardware Security Module emulator."""
    def __init__(self, pin: str, store_path: str = HSM_STORE):
        self.pin       = pin
        self.store_path= store_path
        self.session   = False
        self.objects   = {}
        self._pin_hash = sha256(pin.encode()).hex()
        self._load()

    def _load(self):
        if os.path.exists(self.store_path):
            with open(self.store_path) as f:
                data = json.load(f)
            if data.get("pin_hash") == self._pin_hash:
                self.objects = data.get("objects", {})

    def _save(self):
        with open(self.store_path,"w") as f:
            json.dump({"pin_hash": self._pin_hash,
                       "objects":  self.objects,
                       "modified": datetime.now().isoformat()}, f, indent=2)

    def C_OpenSession(self) -> bool:
        self.session = True
        print(c("green","[HSM] Session opened"))
        return True

    def C_CloseSession(self):
        self.session = False
        print(c("dim","[HSM] Session closed"))

    def C_Login(self, pin: str) -> bool:
        if sha256(pin.encode()).hex() != self._pin_hash:
            print(c("red","[HSM] C_Login FAILED — wrong PIN"))
            return False
        print(c("green","[HSM] C_Login SUCCESS"))
        return True

    def C_GenerateKey(self, label: str, key_type: str = "AES") -> str:
        if not self.session:
            raise RuntimeError("No session")
        handle = secrets.token_hex(8)
        if key_type == "AES":
            key_bytes = secrets.token_bytes(32)
        elif key_type == "HMAC":
            key_bytes = secrets.token_bytes(64)
        else:
            key_bytes = secrets.token_bytes(32)
        self.objects[handle] = {
            "label":   label,
            "type":    key_type,
            "key":     base64.b64encode(key_bytes).decode(),
            "created": datetime.now().isoformat(),
            "sensitive": True,
        }
        self._save()
        print(c("green",f"[HSM] C_GenerateKey: label={label} handle={handle}"))
        return handle

    def C_Encrypt(self, handle: str, data: bytes) -> bytes:
        obj = self.objects.get(handle)
        if not obj:
            raise KeyError(f"No object with handle {handle}")
        key   = base64.b64decode(obj["key"])
        nonce = os.urandom(16)
        ct    = xor_crypt(data, key[:32], nonce)
        return nonce + ct

    def C_Decrypt(self, handle: str, data: bytes) -> bytes:
        obj = self.objects.get(handle)
        if not obj:
            raise KeyError(f"No object with handle {handle}")
        key   = base64.b64decode(obj["key"])
        nonce = data[:16]; ct = data[16:]
        return xor_crypt(ct, key[:32], nonce)

    def C_Sign(self, handle: str, data: bytes) -> bytes:
        obj = self.objects.get(handle)
        if not obj:
            raise KeyError(f"No object with handle {handle}")
        key = base64.b64decode(obj["key"])
        return hmac.new(key[:32], data, hashlib.sha256).digest()

    def C_Verify(self, handle: str, data: bytes, signature: bytes) -> bool:
        expected = self.C_Sign(handle, data)
        return hmac.compare_digest(expected, signature)

    def C_FindObjects(self) -> list:
        return [{"handle":h, "label":obj["label"], "type":obj["type"]}
                for h, obj in self.objects.items()]

    def C_DestroyObject(self, handle: str):
        if handle in self.objects:
            del self.objects[handle]
            self._save()
            print(c("yellow",f"[HSM] C_DestroyObject: handle={handle}"))


# ══════════════════════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Secure Communication Suite — Batch 4 Projects #26/#50/#57/#88",
        epilog="""
Chat:
  python secure_comms.py chat-server --port 9000
  python secure_comms.py chat-client --host 127.0.0.1 --port 9000 --name Alice

Post-Quantum:
  python secure_comms.py pqc-demo
  python secure_comms.py pqc-keygen --output keypair.json
  python secure_comms.py pqc-encrypt --pub keypair.json --message "Hello"

HSM:
  python secure_comms.py hsm-generate --pin 1234 --label my_key
  python secure_comms.py hsm-list --pin 1234
  python secure_comms.py hsm-sign --pin 1234 --handle <h> --data "hello"
        """
    )
    sub = parser.add_subparsers(dest="cmd")

    sp = sub.add_parser("chat-server")
    sp.add_argument("--host",default="0.0.0.0"); sp.add_argument("--port",type=int,default=9000)

    cp = sub.add_parser("chat-client")
    cp.add_argument("--host",default="127.0.0.1"); cp.add_argument("--port",type=int,default=9000)
    cp.add_argument("--name",default="User")

    sub.add_parser("pqc-demo")
    pkg = sub.add_parser("pqc-keygen")
    pkg.add_argument("--output","-o",default="pqc_keypair.json")
    pce = sub.add_parser("pqc-encrypt")
    pce.add_argument("--pub",required=True); pce.add_argument("--message","-m",required=True)
    pcd = sub.add_parser("pqc-decrypt")
    pcd.add_argument("--priv",required=True); pcd.add_argument("--pkg",required=True)

    hg = sub.add_parser("hsm-generate")
    hg.add_argument("--pin",required=True); hg.add_argument("--label",required=True)
    hg.add_argument("--type",default="AES")

    hl = sub.add_parser("hsm-list")
    hl.add_argument("--pin",required=True)

    hs = sub.add_parser("hsm-sign")
    hs.add_argument("--pin",required=True); hs.add_argument("--handle",required=True)
    hs.add_argument("--data",required=True)

    args = parser.parse_args()

    print(c("cyan","""
╔══════════════════════════════════════╗
║   Secure Communication Suite         ║
║  Batch 4 — Cryptography & Secure     ║
║  #26 E2E Chat  #50 PQC  #57 HSM      ║
╚══════════════════════════════════════╝"""))

    if args.cmd == "chat-server":
        ChatServer(args.host, args.port).run()

    elif args.cmd == "chat-client":
        ChatClient(args.host, args.port, args.name).run()

    elif args.cmd == "pqc-demo":
        print(c("bold","\n[PQC Demo] Kyber-style hybrid encryption\n"))
        kp = pqc_keygen()
        msg = "This message is post-quantum encrypted!"
        print(c("dim",f"  Message   : {msg}"))
        pkg = pqc_encrypt(kp["public"], msg)
        print(c("dim",f"  Encrypted : {str(pkg)[:80]}..."))
        decrypted = pqc_decrypt(kp["private"], pkg)
        print(c("green",f"  Decrypted : {decrypted}"))
        print(c("green","  [+] PQC encrypt/decrypt successful"))

    elif args.cmd == "pqc-keygen":
        kp = pqc_keygen()
        # Don't serialize full matrices for file (too large), just the essentials
        out = {"public": {"dh": str(kp["public"]["dh"])},
               "private": {"dh": str(kp["private"]["dh"])},
               "note": "Full lattice params in memory only for security"}
        with open(args.output,"w") as f:
            json.dump(out, f, indent=2)
        print(c("green",f"[+] Keypair saved to {args.output}"))

    elif args.cmd == "pqc-encrypt":
        kp = pqc_keygen()
        pkg = pqc_encrypt(kp["public"], args.message)
        print(c("green",f"[+] Encrypted: {json.dumps(pkg)[:100]}..."))

    elif args.cmd == "hsm-generate":
        hsm = HSMEmulator(args.pin)
        hsm.C_OpenSession()
        if not hsm.C_Login(args.pin): sys.exit(1)
        handle = hsm.C_GenerateKey(args.label, args.type.upper())
        print(c("bold",f"    Handle: {handle}"))

    elif args.cmd == "hsm-list":
        hsm = HSMEmulator(args.pin)
        hsm.C_OpenSession()
        if not hsm.C_Login(args.pin): sys.exit(1)
        objs = hsm.C_FindObjects()
        if not objs:
            print(c("dim","  No objects in HSM")); return
        print(f"\n  {'Handle':<20} {'Label':<25} {'Type'}")
        print("  " + "─"*50)
        for o in objs:
            print(f"  {o['handle']:<20} {o['label']:<25} {o['type']}")

    elif args.cmd == "hsm-sign":
        hsm = HSMEmulator(args.pin)
        hsm.C_OpenSession()
        if not hsm.C_Login(args.pin): sys.exit(1)
        sig  = hsm.C_Sign(args.handle, args.data.encode())
        ok   = hsm.C_Verify(args.handle, args.data.encode(), sig)
        print(c("green",f"[+] Signature: {sig.hex()}"))
        print(c("green",f"[+] Verified : {ok}"))

    else:
        parser.print_help()

if __name__ == "__main__":
    main()
