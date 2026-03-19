#!/usr/bin/env python3
"""
Project #16 — Base64/Hex Encoder-Decoder
Project #63 — Secure File Sharing (AES-256)
Project #80 — File Encryption Software
Project #95 — Key Management System
Batch 4: Cryptography & Secure Communication
All-in-one cryptography utility suite using stdlib only.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

C = {"cyan":"\033[36m","green":"\033[32m","yellow":"\033[33m","red":"\033[31m",
     "bold":"\033[1m","reset":"\033[0m","dim":"\033[90m"}
def c(col,txt): return f"{C.get(col,'')}{txt}{C['reset']}"

# ══════════════════════════════════════════════════════════
#  ENCODING / DECODING (#16)
# ══════════════════════════════════════════════════════════

def encode_b64(data: bytes, urlsafe: bool = False) -> str:
    fn = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    return fn(data).decode()

def decode_b64(s: str) -> bytes:
    s = s.strip()
    try:
        return base64.urlsafe_b64decode(s + "==")
    except Exception:
        return base64.b64decode(s + "==")

def encode_hex(data: bytes) -> str:
    return data.hex()

def decode_hex(s: str) -> bytes:
    return bytes.fromhex(s.strip().replace(" ","").replace(":",""))

def encode_binary(data: bytes) -> str:
    return " ".join(f"{b:08b}" for b in data)

def decode_binary(s: str) -> bytes:
    bits = s.replace(" ","")
    return bytes(int(bits[i:i+8],2) for i in range(0,len(bits),8))

def auto_detect(s: str) -> dict:
    results = {}
    # Try base64
    try:
        d = decode_b64(s)
        results["base64"] = d.decode("utf-8","replace")
    except Exception:
        pass
    # Try hex
    try:
        d = decode_hex(s)
        results["hex"] = d.decode("utf-8","replace")
    except Exception:
        pass
    # Try binary
    if set(s.replace(" ","")) <= {"0","1"} and len(s.replace(" ","")) % 8 == 0:
        try:
            d = decode_binary(s)
            results["binary"] = d.decode("utf-8","replace")
        except Exception:
            pass
    return results

# ══════════════════════════════════════════════════════════
#  AES-256 FILE ENCRYPTION (#63 / #80)
# Pure-Python AES-256-CTR using only stdlib
# ══════════════════════════════════════════════════════════

# AES S-Box
_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

def _xtime(a):
    return (((a << 1) ^ 0x1b) & 0xff) if (a & 0x80) else (a << 1)

def _aes_key_expansion(key: bytes) -> list:
    assert len(key) == 32
    Nk, Nr = 8, 14
    w = list(key)
    RCON = [0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]
    for i in range(Nk, 4*(Nr+1)):
        temp = w[(i-1)*4:i*4]
        if i % Nk == 0:
            temp = [_SBOX[temp[1]],_SBOX[temp[2]],_SBOX[temp[3]],_SBOX[temp[0]]]
            temp[0] ^= RCON[i//Nk]
        elif i % Nk == 4:
            temp = [_SBOX[b] for b in temp]
        prev = w[(i-Nk)*4:i*4-Nk*4+4]
        w += [t^p for t,p in zip(temp,prev)]
    return [w[i*16:(i+1)*16] for i in range(Nr+1)]

def _aes_encrypt_block(block: bytes, round_keys: list) -> bytes:
    Nr = len(round_keys) - 1
    state = list(block)
    def add_round_key(s, rk):
        return [s[i]^rk[i] for i in range(16)]
    def sub_bytes(s):
        return [_SBOX[b] for b in s]
    def shift_rows(s):
        return [s[0],s[5],s[10],s[15],s[4],s[9],s[14],s[3],
                s[8],s[13],s[2],s[7],s[12],s[1],s[6],s[11]]
    def mix_col(col):
        a,b,c,d = col
        return [_xtime(a)^_xtime(b)^b^c^d, a^_xtime(b)^_xtime(c)^c^d,
                a^b^_xtime(c)^_xtime(d)^d, _xtime(a)^a^b^c^_xtime(d)]
    def mix_columns(s):
        r=[]
        for i in range(4):
            col=[s[i],s[i+4],s[i+8],s[i+12]]
            mc=mix_col(col)
            r+=[mc[0],mc[1],mc[2],mc[3]]
        out=[0]*16
        for i in range(4):
            out[i],out[i+4],out[i+8],out[i+12]=r[i*4],r[i*4+1],r[i*4+2],r[i*4+3]
        return out

    state = add_round_key(state, round_keys[0])
    for rnd in range(1, Nr):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[rnd])
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[Nr])
    return bytes(state)

def aes256_ctr_keystream(key: bytes, nonce: bytes, counter: int, length: int) -> bytes:
    rk  = _aes_key_expansion(key)
    ks  = b""
    blk = counter
    while len(ks) < length:
        ctr_block = nonce + struct.pack(">Q", blk)
        ks += _aes_encrypt_block(ctr_block, rk)
        blk += 1
    return ks[:length]

def aes256_ctr(data: bytes, key: bytes, nonce: bytes, counter: int = 0) -> bytes:
    ks = aes256_ctr_keystream(key, nonce, counter, len(data))
    return bytes(a^b for a,b in zip(data,ks))

def derive_key_iv(password: str, salt: bytes) -> tuple:
    key  = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000, 32)
    nonce= hashlib.pbkdf2_hmac("sha256", password.encode(), salt+b"nonce", 1, 8)
    return key, nonce

FILE_MAGIC = b"AES256CTR\x01"

def encrypt_file(src: str, dst: str, password: str):
    salt   = os.urandom(32)
    key, nonce = derive_key_iv(password, salt)
    with open(src,"rb") as f:
        plaintext = f.read()
    ciphertext = aes256_ctr(plaintext, key, nonce)
    mac        = hmac.new(key, salt+ciphertext, hashlib.sha256).digest()
    with open(dst,"wb") as f:
        f.write(FILE_MAGIC + salt + mac + ciphertext)
    print(c("green",f"[+] Encrypted: {src} → {dst}  ({len(plaintext):,} bytes)"))

def decrypt_file(src: str, dst: str, password: str):
    with open(src,"rb") as f:
        data = f.read()
    if not data.startswith(FILE_MAGIC):
        print(c("red","[!] Not a valid encrypted file")); sys.exit(1)
    off    = len(FILE_MAGIC)
    salt   = data[off:off+32]
    mac_stored = data[off+32:off+64]
    ciphertext = data[off+64:]
    key, nonce = derive_key_iv(password, salt)
    mac_calc   = hmac.new(key, salt+ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac_stored, mac_calc):
        print(c("red","[!] Authentication failed — wrong password or corrupted file"))
        sys.exit(1)
    plaintext  = aes256_ctr(ciphertext, key, nonce)
    with open(dst,"wb") as f:
        f.write(plaintext)
    print(c("green",f"[+] Decrypted: {src} → {dst}  ({len(plaintext):,} bytes)"))

def encrypt_text(plaintext: str, password: str) -> str:
    """Encrypt text, return base64 string."""
    salt   = os.urandom(32)
    key, nonce = derive_key_iv(password, salt)
    ct     = aes256_ctr(plaintext.encode(), key, nonce)
    mac    = hmac.new(key, salt+ct, hashlib.sha256).digest()
    return base64.b64encode(salt+mac+ct).decode()

def decrypt_text(b64: str, password: str) -> str:
    data   = base64.b64decode(b64)
    salt   = data[:32]; mac_s = data[32:64]; ct = data[64:]
    key, nonce = derive_key_iv(password, salt)
    mac_c  = hmac.new(key, salt+ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac_s, mac_c):
        raise ValueError("Authentication failed")
    return aes256_ctr(ct, key, nonce).decode()

# ══════════════════════════════════════════════════════════
#  KEY MANAGEMENT SYSTEM (#95)
# ══════════════════════════════════════════════════════════

KMS_FILE = "keystore.json"

class KeyStore:
    def __init__(self, path: str = KMS_FILE, master_password: str = None):
        self.path     = path
        self.master   = master_password
        self.keys: dict = {}
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            try:
                with open(self.path) as f:
                    data = json.load(f)
                if self.master and "encrypted" in data:
                    raw = decrypt_text(data["encrypted"], self.master)
                    self.keys = json.loads(raw)
                elif "keys" in data:
                    self.keys = data["keys"]
            except Exception as e:
                print(c("yellow",f"[!] Could not load keystore: {e}"))

    def _save(self):
        if self.master:
            payload = json.dumps(self.keys)
            data    = {"encrypted": encrypt_text(payload, self.master),
                       "modified":  datetime.now().isoformat()}
        else:
            data = {"keys": self.keys, "modified": datetime.now().isoformat()}
        with open(self.path,"w") as f:
            json.dump(data, f, indent=2)

    def generate_key(self, name: str, key_type: str = "aes256",
                     expires_days: int = 365) -> str:
        if key_type == "aes256":
            key_bytes = secrets.token_bytes(32)
        elif key_type == "aes128":
            key_bytes = secrets.token_bytes(16)
        elif key_type == "hmac":
            key_bytes = secrets.token_bytes(64)
        elif key_type == "token":
            key_bytes = secrets.token_bytes(32)
        else:
            key_bytes = secrets.token_bytes(32)

        key_id = secrets.token_hex(8)
        entry  = {
            "id":       key_id,
            "name":     name,
            "type":     key_type,
            "value":    base64.b64encode(key_bytes).decode(),
            "created":  datetime.now().isoformat(),
            "expires":  (datetime.now()+timedelta(days=expires_days)).isoformat(),
            "rotated":  False,
            "active":   True,
        }
        self.keys[name] = entry
        self._save()
        return key_id

    def get_key(self, name: str) -> Optional[bytes]:
        entry = self.keys.get(name)
        if not entry or not entry.get("active"):
            return None
        exp = datetime.fromisoformat(entry["expires"])
        if datetime.now() > exp:
            print(c("red",f"[!] Key '{name}' has EXPIRED ({entry['expires']})"))
            return None
        return base64.b64decode(entry["value"])

    def rotate_key(self, name: str, key_type: str = None) -> str:
        old = self.keys.get(name)
        if not old:
            raise KeyError(f"Key '{name}' not found")
        kt     = key_type or old["type"]
        old_id = old["id"]
        # Archive old
        self.keys[f"{name}_archived_{old_id}"] = {**old, "active": False, "rotated": True}
        new_id = self.generate_key(name, kt)
        return new_id

    def list_keys(self) -> list:
        result = []
        for name, entry in self.keys.items():
            if "archived" in name:
                continue
            exp  = datetime.fromisoformat(entry["expires"])
            days = (exp - datetime.now()).days
            result.append({
                "name":    name,
                "type":    entry["type"],
                "id":      entry["id"],
                "active":  entry["active"],
                "expires": entry["expires"],
                "days_left": days,
            })
        return result

    def delete_key(self, name: str):
        if name in self.keys:
            del self.keys[name]
            self._save()


# ══════════════════════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════════════════════

def cmd_encode(args):
    if args.file:
        data = open(args.file,"rb").read()
    else:
        data = args.text.encode() if args.text else sys.stdin.buffer.read()

    if args.format == "base64":
        print(encode_b64(data))
    elif args.format == "hex":
        print(encode_hex(data))
    elif args.format == "binary":
        print(encode_binary(data))
    elif args.format == "auto":
        results = auto_detect(data.decode("utf-8","replace"))
        for fmt, decoded in results.items():
            print(c("bold",f"[{fmt}] {decoded[:80]}"))

def cmd_encrypt(args):
    if args.file:
        dst = args.output or args.file + ".enc"
        encrypt_file(args.file, dst, args.password)
    elif args.text:
        enc = encrypt_text(args.text, args.password)
        print(c("green","[+] Encrypted:"))
        print(enc)
    else:
        print(c("red","[!] Provide --file or --text"))

def cmd_decrypt(args):
    if args.file:
        dst = args.output or args.file.replace(".enc","") + ".dec"
        decrypt_file(args.file, dst, args.password)
    elif args.text:
        try:
            plain = decrypt_text(args.text, args.password)
            print(c("green","[+] Decrypted:"))
            print(plain)
        except Exception as e:
            print(c("red",f"[!] {e}"))
    else:
        print(c("red","[!] Provide --file or --text"))

def cmd_kms(args):
    ks = KeyStore(args.kms_file, args.password)
    if args.kms_cmd == "generate":
        kid = ks.generate_key(args.name, args.key_type, args.expires)
        print(c("green",f"[+] Key '{args.name}' generated (id={kid})"))
    elif args.kms_cmd == "list":
        keys = ks.list_keys()
        if not keys:
            print(c("dim","  No keys in store")); return
        print(f"  {'Name':<25} {'Type':<12} {'Days Left':<12} {'Status'}")
        print("  " + "─"*55)
        for k in keys:
            col  = "green" if k["days_left"] > 30 else "yellow" if k["days_left"] > 0 else "red"
            stat = c(col, "ACTIVE" if k["active"] and k["days_left"] > 0 else "EXPIRED")
            print(f"  {k['name']:<25} {k['type']:<12} {k['days_left']:<12} {stat}")
    elif args.kms_cmd == "get":
        key_bytes = ks.get_key(args.name)
        if key_bytes:
            print(c("green",f"[+] Key '{args.name}':"))
            print(f"  Hex: {key_bytes.hex()}")
            print(f"  B64: {base64.b64encode(key_bytes).decode()}")
    elif args.kms_cmd == "rotate":
        kid = ks.rotate_key(args.name)
        print(c("green",f"[+] Key '{args.name}' rotated (new id={kid})"))
    elif args.kms_cmd == "delete":
        ks.delete_key(args.name)
        print(c("yellow",f"[!] Key '{args.name}' deleted"))

def main():
    parser = argparse.ArgumentParser(
        description="Crypto Utilities — Batch 4 Projects #16/#63/#80/#95",
        epilog="""
Examples:
  python crypto_utils.py encode --format base64 --text "Hello World"
  python crypto_utils.py encode --format hex --file data.bin
  python crypto_utils.py encode --format auto --text "SGVsbG8gV29ybGQ="
  python crypto_utils.py encrypt --file secret.pdf --password mypass
  python crypto_utils.py decrypt --file secret.pdf.enc --password mypass
  python crypto_utils.py encrypt --text "Top secret" --password mypass
  python crypto_utils.py kms generate --name db_key --key-type aes256
  python crypto_utils.py kms list
  python crypto_utils.py kms rotate --name db_key
        """
    )
    sub = parser.add_subparsers(dest="cmd")

    # encode
    ep = sub.add_parser("encode", help="Encode/decode data (#16)")
    ep.add_argument("--format","-f", choices=["base64","hex","binary","auto"],default="base64")
    ep.add_argument("--text","-t")
    ep.add_argument("--file")

    # encrypt
    encp = sub.add_parser("encrypt", help="Encrypt file or text (#63/#80)")
    encp.add_argument("--file"); encp.add_argument("--text")
    encp.add_argument("--password","-p",required=True)
    encp.add_argument("--output","-o")

    # decrypt
    decp = sub.add_parser("decrypt", help="Decrypt file or text")
    decp.add_argument("--file"); decp.add_argument("--text")
    decp.add_argument("--password","-p",required=True)
    decp.add_argument("--output","-o")

    # kms
    kp = sub.add_parser("kms", help="Key Management System (#95)")
    kp.add_argument("kms_cmd", choices=["generate","list","get","rotate","delete"])
    kp.add_argument("--name","-n")
    kp.add_argument("--key-type", default="aes256",
                    choices=["aes256","aes128","hmac","token"])
    kp.add_argument("--expires", type=int, default=365)
    kp.add_argument("--password","-p")
    kp.add_argument("--kms-file", default=KMS_FILE)

    args = parser.parse_args()

    print(c("cyan","""
╔══════════════════════════════════════╗
║   Cryptography Utility Suite         ║
║  Batch 4 — Cryptography & Secure     ║
║  #16 Encoding  #63/#80 AES  #95 KMS  ║
╚══════════════════════════════════════╝"""))

    if   args.cmd == "encode":   cmd_encode(args)
    elif args.cmd == "encrypt":  cmd_encrypt(args)
    elif args.cmd == "decrypt":  cmd_decrypt(args)
    elif args.cmd == "kms":      cmd_kms(args)
    else: parser.print_help()

if __name__ == "__main__":
    main()
