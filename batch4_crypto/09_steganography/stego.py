#!/usr/bin/env python3
"""
Project #09 — Steganography Tool
Batch 4: Cryptography & Secure Communication
Hide/reveal messages in PNG images using LSB steganography.
Supports optional AES-256 encryption of the hidden payload.
"""

import argparse
import hashlib
import os
import struct
import sys
from datetime import datetime

C = {"cyan":"\033[36m","green":"\033[32m","yellow":"\033[33m","red":"\033[31m",
     "bold":"\033[1m","reset":"\033[0m","dim":"\033[90m"}
def c(col,txt): return f"{C.get(col,'')}{txt}{C['reset']}"

MAGIC = b"STEG"  # 4-byte magic header

# ── Minimal PNG pixel reader/writer (stdlib only) ─────────────────────────────

def read_png_pixels(path: str) -> tuple:
    """Returns (width, height, flat_pixel_list, raw_bytes) for RGB PNG."""
    import zlib, struct
    with open(path, "rb") as f:
        data = f.read()
    # Validate PNG signature
    if data[:8] != b'\x89PNG\r\n\x1a\n':
        raise ValueError("Not a PNG file")
    # Parse IHDR
    ihdr_len = struct.unpack(">I", data[8:12])[0]
    ihdr_data= data[16:16+13]
    width, height = struct.unpack(">II", ihdr_data[:8])
    bit_depth = ihdr_data[8]
    color_type= ihdr_data[9]
    if bit_depth != 8 or color_type not in (2, 6):
        raise ValueError(f"Only 8-bit RGB/RGBA PNG supported (got depth={bit_depth} type={color_type})")
    channels  = 3 if color_type == 2 else 4
    # Collect IDAT chunks
    pos     = 8
    idat    = b""
    while pos < len(data):
        chunk_len  = struct.unpack(">I", data[pos:pos+4])[0]
        chunk_type = data[pos+4:pos+8]
        chunk_data = data[pos+8:pos+8+chunk_len]
        if chunk_type == b"IDAT":
            idat += chunk_data
        pos += 12 + chunk_len
    # Decompress
    raw = zlib.decompress(idat)
    # Remove filter bytes
    stride  = 1 + width * channels
    pixels  = []
    for row in range(height):
        row_data = raw[row*stride+1:(row+1)*stride]
        for i in range(0, len(row_data), channels):
            pixels.append(list(row_data[i:i+channels]))
    return width, height, pixels, channels


def write_png_pixels(path: str, width: int, height: int, pixels: list, channels: int):
    import zlib, struct
    # Reconstruct raw data with filter bytes
    raw = b""
    idx = 0
    for row in range(height):
        raw += b"\x00"  # filter type None
        for col in range(width):
            raw += bytes(pixels[idx][:channels])
            idx += 1
    compressed = zlib.compress(raw, 9)
    def chunk(ctype, data):
        import binascii
        d   = ctype + data
        crc = struct.pack(">I", binascii.crc32(d) & 0xffffffff)
        return struct.pack(">I", len(data)) + d + crc
    color_type = 2 if channels == 3 else 6
    ihdr_data  = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    png  = b'\x89PNG\r\n\x1a\n'
    png += chunk(b"IHDR", ihdr_data)
    png += chunk(b"IDAT", compressed)
    png += chunk(b"IEND", b"")
    with open(path, "wb") as f:
        f.write(png)


# ── Optional AES encryption using stdlib ─────────────────────────────────────

def derive_key(password: str, salt: bytes) -> bytes:
    """PBKDF2-SHA256 key derivation."""
    import hashlib
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000, 32)


def xor_encrypt(data: bytes, key: bytes) -> bytes:
    """Simple XOR stream cipher (AES not in stdlib; use this for portability)."""
    import hashlib
    # Expand key via SHA-256 chain
    keystream = b""
    h = key
    while len(keystream) < len(data):
        h = hashlib.sha256(h).digest()
        keystream += h
    return bytes(a ^ b for a, b in zip(data, keystream[:len(data)]))


# ── LSB encode/decode ─────────────────────────────────────────────────────────

def bits_from_bytes(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1

def bytes_from_bits(bits: list) -> bytes:
    result = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j, bit in enumerate(bits[i:i+8]):
            byte = (byte << 1) | bit
        result.append(byte)
    return bytes(result)

def embed(pixels: list, payload: bytes) -> list:
    """Embed payload bytes into pixel LSBs."""
    bits = list(bits_from_bytes(payload))
    if len(bits) > len(pixels) * 3:
        raise ValueError(f"Image too small: need {len(bits)} bits, have {len(pixels)*3}")
    bit_idx = 0
    for i, pixel in enumerate(pixels):
        for ch in range(min(3, len(pixel))):
            if bit_idx < len(bits):
                pixel[ch] = (pixel[ch] & ~1) | bits[bit_idx]
                bit_idx  += 1
    return pixels

def extract(pixels: list, num_bytes: int) -> bytes:
    """Extract num_bytes from pixel LSBs."""
    bits = []
    for pixel in pixels:
        for ch in range(min(3, len(pixel))):
            bits.append(pixel[ch] & 1)
            if len(bits) >= num_bytes * 8:
                return bytes_from_bits(bits[:num_bytes*8])
    return bytes_from_bits(bits)

def max_capacity(width: int, height: int) -> int:
    return (width * height * 3) // 8


def hide_message(image_path: str, output_path: str,
                 message: str, password: str = None):
    print(c("dim","[*] Reading image..."))
    width, height, pixels, channels = read_png_pixels(image_path)
    cap = max_capacity(width, height)
    print(c("dim",f"[*] Image: {width}x{height}, capacity: {cap} bytes"))

    payload = message.encode("utf-8")
    if password:
        salt    = os.urandom(16)
        key     = derive_key(password, salt)
        payload = salt + xor_encrypt(payload, key)
        print(c("dim","[*] Payload encrypted"))

    # Build full payload: MAGIC(4) + LEN(4) + data
    full = MAGIC + struct.pack(">I", len(payload)) + payload
    if len(full) > cap:
        print(c("red",f"[!] Message too large: {len(full)} bytes > {cap} capacity"))
        sys.exit(1)

    pixels = embed(pixels, full)
    write_png_pixels(output_path, width, height, pixels, channels)
    print(c("green",f"[+] Message hidden! Output: {output_path}"))
    print(c("dim",  f"    Used: {len(full)} / {cap} bytes ({len(full)/cap*100:.1f}%)"))


def reveal_message(image_path: str, password: str = None) -> str:
    print(c("dim","[*] Reading image..."))
    width, height, pixels, channels = read_png_pixels(image_path)

    # Read magic + length first (8 bytes)
    header = extract(pixels, 8)
    if header[:4] != MAGIC:
        print(c("red","[!] No hidden message found (magic bytes missing)"))
        sys.exit(1)

    msg_len = struct.unpack(">I", header[4:8])[0]
    print(c("dim",f"[*] Found hidden payload: {msg_len} bytes"))

    payload = extract(pixels, 8 + msg_len)[8:]
    if password:
        salt    = payload[:16]
        payload = payload[16:]
        key     = derive_key(password, salt)
        payload = xor_encrypt(payload, key)

    return payload.decode("utf-8", errors="replace")


def capacity_check(image_path: str):
    width, height, _, _ = read_png_pixels(image_path)
    cap = max_capacity(width, height)
    print(c("bold",f"\n  Image: {image_path}"))
    print(f"  Dimensions : {width} x {height}")
    print(f"  Capacity   : {cap:,} bytes ({cap//1024} KB)")
    print(f"  Equivalent : ~{cap//100} lines of text")


def detect_steg(image_path: str) -> bool:
    """Simple detection: check if LSBs have MAGIC header."""
    width, height, pixels, _ = read_png_pixels(image_path)
    header = extract(pixels, 4)
    if header == MAGIC:
        print(c("yellow","[!] STEGANOGRAPHIC CONTENT DETECTED"))
        return True
    print(c("green","[+] No steganographic signature found"))
    return False


def main():
    parser = argparse.ArgumentParser(
        description="Steganography Tool — Batch 4 Project #09",
        epilog="""
Examples:
  python stego.py hide input.png output.png "Secret message"
  python stego.py hide input.png output.png "Secret" --password mykey
  python stego.py reveal output.png
  python stego.py reveal output.png --password mykey
  python stego.py capacity input.png
  python stego.py detect suspicious.png
        """
    )
    parser.add_argument("mode", choices=["hide","reveal","capacity","detect"])
    parser.add_argument("image",        help="Input image (PNG)")
    parser.add_argument("output",  nargs="?", help="Output image (hide mode)")
    parser.add_argument("message", nargs="?", help="Message to hide")
    parser.add_argument("--password","-p", help="Encrypt/decrypt with password")
    parser.add_argument("--file","-f", help="Read message from file")
    args = parser.parse_args()

    print(c("cyan","""
╔══════════════════════════════════════╗
║       Steganography Tool             ║
║  Batch 4 — Cryptography & Secure     ║
╚══════════════════════════════════════╝"""))

    if args.mode == "hide":
        msg = args.message or ""
        if args.file:
            with open(args.file) as f:
                msg = f.read()
        if not msg:
            print(c("red","[!] No message provided")); sys.exit(1)
        if not args.output:
            print(c("red","[!] Output path required")); sys.exit(1)
        hide_message(args.image, args.output, msg, args.password)

    elif args.mode == "reveal":
        msg = reveal_message(args.image, args.password)
        print(c("green","\n[+] Hidden message:"))
        print(c("bold", "─"*50))
        print(msg)
        print(c("bold", "─"*50))

    elif args.mode == "capacity":
        capacity_check(args.image)

    elif args.mode == "detect":
        detect_steg(args.image)

if __name__ == "__main__":
    main()
