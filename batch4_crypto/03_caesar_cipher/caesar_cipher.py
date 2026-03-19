#!/usr/bin/env python3
"""
Project #03 — Caesar Cipher Tool
Batch 4: Cryptography & Secure Communication
Full encryption/decryption CLI: Caesar, ROT13, Vigenere,
brute-force crack, frequency analysis, and file support.
"""

import argparse
import string
import sys
import json
from collections import Counter
from datetime import datetime

C = {"cyan":"\033[36m","green":"\033[32m","yellow":"\033[33m","red":"\033[31m",
     "bold":"\033[1m","reset":"\033[0m","dim":"\033[90m"}
def c(col,txt): return f"{C.get(col,'')}{txt}{C['reset']}"

ENGLISH_FREQ = {
    'e':12.7,'t':9.1,'a':8.2,'o':7.5,'i':7.0,'n':6.7,'s':6.3,'h':6.1,
    'r':6.0,'d':4.3,'l':4.0,'c':2.8,'u':2.8,'m':2.4,'w':2.4,'f':2.2,
    'g':2.0,'y':2.0,'p':1.9,'b':1.5,'v':1.0,'k':0.8,'j':0.15,
    'x':0.15,'q':0.10,'z':0.07
}

def caesar_encrypt(text: str, shift: int) -> str:
    result = []
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            result.append(ch)
    return ''.join(result)

def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)

def rot13(text: str) -> str:
    return caesar_encrypt(text, 13)

def vigenere_encrypt(text: str, key: str) -> str:
    key    = key.upper()
    result = []
    ki     = 0
    for ch in text:
        if ch.isalpha():
            shift = ord(key[ki % len(key)]) - ord('A')
            base  = ord('A') if ch.isupper() else ord('a')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
            ki += 1
        else:
            result.append(ch)
    return ''.join(result)

def vigenere_decrypt(text: str, key: str) -> str:
    key    = key.upper()
    result = []
    ki     = 0
    for ch in text:
        if ch.isalpha():
            shift = ord(key[ki % len(key)]) - ord('A')
            base  = ord('A') if ch.isupper() else ord('a')
            result.append(chr((ord(ch) - base - shift) % 26 + base))
            ki += 1
        else:
            result.append(ch)
    return ''.join(result)

def frequency_score(text: str) -> float:
    text  = text.lower()
    total = sum(1 for c in text if c.isalpha())
    if total == 0:
        return 0.0
    freq  = Counter(c for c in text if c.isalpha())
    score = 0.0
    for ch, cnt in freq.items():
        expected = ENGLISH_FREQ.get(ch, 0.05) / 100
        observed = cnt / total
        score   -= abs(expected - observed)
    return score

def brute_force_caesar(ciphertext: str, top_n: int = 5) -> list:
    results = []
    for shift in range(26):
        plaintext = caesar_decrypt(ciphertext, shift)
        score     = frequency_score(plaintext)
        results.append((shift, plaintext, score))
    results.sort(key=lambda x: -x[2])
    return results[:top_n]

def frequency_analysis(text: str) -> dict:
    text  = text.lower()
    total = sum(1 for c in text if c.isalpha())
    freq  = Counter(c for c in text if c.isalpha())
    return {ch: round(cnt/max(total,1)*100, 2) for ch, cnt in sorted(freq.items(), key=lambda x: -x[1])}

def index_of_coincidence(text: str) -> float:
    text  = ''.join(c for c in text.upper() if c.isalpha())
    n     = len(text)
    if n < 2:
        return 0.0
    freq  = Counter(text)
    ioc   = sum(f*(f-1) for f in freq.values()) / (n*(n-1))
    return round(ioc, 4)

def guess_vigenere_key_length(text: str, max_len: int = 12) -> int:
    text = ''.join(c for c in text.upper() if c.isalpha())
    best_len, best_ioc = 1, 0.0
    for klen in range(1, max_len+1):
        iocs = []
        for start in range(klen):
            sub  = text[start::klen]
            iocs.append(index_of_coincidence(sub))
        avg = sum(iocs) / len(iocs) if iocs else 0
        if avg > best_ioc:
            best_ioc = avg
            best_len = klen
    return best_len

def print_freq_chart(freq: dict):
    max_val = max(freq.values()) if freq else 1
    for ch, pct in list(freq.items())[:15]:
        bar = '█' * int(pct / max_val * 20)
        eng = ENGLISH_FREQ.get(ch, 0)
        print(f"  {ch.upper()}  {bar:<20}  {pct:5.2f}%  (EN: {eng:.1f}%)")

def main():
    parser = argparse.ArgumentParser(
        description="Caesar Cipher Tool — Batch 4 Project #03",
        epilog="""
Examples:
  python caesar_cipher.py encrypt "Hello World" --shift 13
  python caesar_cipher.py decrypt "Uryyb Jbeyq" --shift 13
  python caesar_cipher.py rot13 "Hello"
  python caesar_cipher.py crack "Khoor Zruog"
  python caesar_cipher.py vigenere-encrypt "Attack at dawn" --key SECRET
  python caesar_cipher.py freq-analysis "Khoor Zruog Khoor"
  python caesar_cipher.py encrypt --file input.txt --output encrypted.txt --shift 7
        """
    )
    parser.add_argument("mode", choices=["encrypt","decrypt","rot13","crack",
                                          "vigenere-encrypt","vigenere-decrypt",
                                          "freq-analysis","ioc"])
    parser.add_argument("text", nargs="?", default="", help="Input text")
    parser.add_argument("--shift",  "-s", type=int, default=3, help="Shift value [default: 3]")
    parser.add_argument("--key",    "-k", default="KEY",       help="Vigenere key")
    parser.add_argument("--top",         type=int, default=5,  help="Top N crack results")
    parser.add_argument("--file",   "-f", help="Input file")
    parser.add_argument("--output", "-o", help="Output file")
    args = parser.parse_args()

    print(c("cyan","""
╔══════════════════════════════════════╗
║       Caesar Cipher Tool             ║
║  Batch 4 — Cryptography & Secure     ║
╚══════════════════════════════════════╝"""))

    text = args.text
    if args.file:
        with open(args.file) as f:
            text = f.read()

    if not text and args.mode not in ("ioc",):
        print(c("yellow","[!] No input text provided. Use positional arg or --file"))
        sys.exit(1)

    result = ""
    if args.mode == "encrypt":
        result = caesar_encrypt(text, args.shift)
        print(c("bold",f"[+] Shift    : {args.shift}"))
        print(c("bold",f"[+] Plaintext: {text[:80]}"))
        print(c("green",f"[+] Cipher   : {result[:80]}"))

    elif args.mode == "decrypt":
        result = caesar_decrypt(text, args.shift)
        print(c("bold",f"[+] Shift      : {args.shift}"))
        print(c("bold",f"[+] Ciphertext : {text[:80]}"))
        print(c("green",f"[+] Plaintext  : {result[:80]}"))

    elif args.mode == "rot13":
        result = rot13(text)
        print(c("green",f"[+] ROT13: {result[:100]}"))

    elif args.mode == "crack":
        print(c("cyan",f"\n[*] Brute-forcing {len(text)} chars...\n"))
        print(f"  {'Shift':<8} {'Score':<12} {'Plaintext'}")
        print("  " + "─"*60)
        candidates = brute_force_caesar(text, args.top)
        for shift, plain, score in candidates:
            print(f"  {shift:<8} {score:<12.4f} {plain[:50]}")
        best_shift, best_plain, _ = candidates[0]
        result = best_plain
        print(c("green",f"\n[+] Best guess (shift={best_shift}): {best_plain[:80]}"))

    elif args.mode == "vigenere-encrypt":
        result = vigenere_encrypt(text, args.key)
        print(c("bold",f"[+] Key       : {args.key}"))
        print(c("bold",f"[+] Plaintext : {text[:80]}"))
        print(c("green",f"[+] Cipher    : {result[:80]}"))

    elif args.mode == "vigenere-decrypt":
        result = vigenere_decrypt(text, args.key)
        print(c("bold",f"[+] Key        : {args.key}"))
        print(c("bold",f"[+] Ciphertext : {text[:80]}"))
        print(c("green",f"[+] Plaintext  : {result[:80]}"))

    elif args.mode == "freq-analysis":
        freq = frequency_analysis(text)
        ioc  = index_of_coincidence(text)
        klen = guess_vigenere_key_length(text)
        print(c("bold",f"\n  Frequency Analysis ({len(text)} chars):"))
        print(c("dim", f"  IoC: {ioc}  (English≈0.065, Random≈0.038)"))
        print(c("dim", f"  Estimated Vigenere key length: {klen}"))
        print()
        print_freq_chart(freq)

    elif args.mode == "ioc":
        ioc = index_of_coincidence(text)
        print(c("bold",f"[+] Index of Coincidence: {ioc}"))
        if ioc > 0.060:
            print(c("green","    → Likely monoalphabetic cipher (or plaintext)"))
        elif ioc > 0.045:
            print(c("yellow","    → Possibly Vigenere with short key"))
        else:
            print(c("red","    → Likely polyalphabetic or random"))

    if args.output and result:
        with open(args.output, "w") as f:
            f.write(result)
        print(c("cyan",f"\n[*] Output saved to {args.output}"))

if __name__ == "__main__":
    main()
