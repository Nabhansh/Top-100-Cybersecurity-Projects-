#!/usr/bin/env python3
"""
Project #71 — Honeypot for Attack Detection
Batch 2: Intrusion Detection & Monitoring
Runs fake services (SSH, HTTP, FTP, Telnet) that log all connection
attempts, credentials, commands, and payloads. Real-time dashboard.
"""

import argparse
import asyncio
import json
import os
import socket
import sys
import time
import signal
import threading
import base64
from collections import defaultdict, Counter
from datetime import datetime
from typing import Optional

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"


# ── Event Logger ──────────────────────────────────────────────────────────────

class HoneypotLogger:
    def __init__(self, log_file: Optional[str] = None):
        self.events:     list = []
        self.log_file    = log_file
        self.ip_stats    = Counter()
        self.cred_stats  = Counter()
        self.svc_stats   = Counter()
        self.lock        = threading.Lock()

    def log(self, service: str, ip: str, port: int, event_type: str,
            data: dict = None):
        entry = {
            "time":    datetime.now().isoformat(),
            "service": service,
            "ip":      ip,
            "port":    port,
            "event":   event_type,
            **(data or {}),
        }
        with self.lock:
            self.events.append(entry)
            self.ip_stats[ip]      += 1
            self.svc_stats[service]+= 1
            if "username" in (data or {}):
                pair = f"{data.get('username')}:{data.get('password','')}"
                self.cred_stats[pair] += 1

            if self.log_file:
                with open(self.log_file, "a") as f:
                    f.write(json.dumps(entry) + "\n")

        ts  = entry["time"][11:19]
        svc = c("cyan", f"[{service}]")
        evt = event_type

        col = "red" if event_type in ("auth_attempt","command","payload") else "dim"
        extra = ""
        if data:
            if "username" in data:
                extra = f"  user={data['username']} pass={data.get('password','')[:20]}"
            elif "command" in data:
                extra = f"  cmd={data['command'][:40]}"
            elif "payload" in data:
                extra = f"  payload={data['payload'][:40]}"
        print(c(col, f"  [{ts}] {svc:<14} {ip:<18} {evt:<18}{extra}"))

    def stats(self) -> dict:
        return {
            "total_events": len(self.events),
            "unique_ips":   len(self.ip_stats),
            "top_ips":      self.ip_stats.most_common(10),
            "by_service":   dict(self.svc_stats),
            "top_creds":    self.cred_stats.most_common(10),
        }


# ── Fake SSH ──────────────────────────────────────────────────────────────────

def handle_fake_ssh(conn: socket.socket, addr: tuple, logger: HoneypotLogger):
    ip, port = addr
    logger.log("SSH", ip, port, "connect")
    try:
        conn.settimeout(15)
        conn.send(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n")
        data = conn.recv(1024)

        # Simulate key exchange
        conn.send(b"\x00" * 4 + b"\x05" + b"\x00" * 20)
        time.sleep(0.5)

        # Expect password attempt (simplified)
        for attempt in range(3):
            conn.send(b"Password: ")
            cred = conn.recv(256).decode("utf-8", errors="ignore").strip()
            parts = cred.split("\x00")
            username = parts[0] if parts else "unknown"
            password = parts[-1] if len(parts) > 1 else cred

            logger.log("SSH", ip, port, "auth_attempt", {
                "username": username[:64], "password": password[:64],
                "attempt": attempt + 1
            })
            time.sleep(0.3)
            conn.send(b"Permission denied, please try again.\r\n")

        conn.send(b"Permission denied (publickey,password).\r\n")
        logger.log("SSH", ip, port, "disconnect")
    except Exception:
        pass
    finally:
        conn.close()


# ── Fake HTTP ─────────────────────────────────────────────────────────────────

HTTP_BANNER = b"""HTTP/1.1 200 OK\r
Server: Apache/2.4.41 (Ubuntu)\r
Content-Type: text/html\r
\r
<html><head><title>Login</title></head>
<body><h1>Admin Panel</h1>
<form method=POST>
<input name=username placeholder=Username><br>
<input name=password type=password placeholder=Password><br>
<input type=submit value=Login>
</form></body></html>
"""

def handle_fake_http(conn: socket.socket, addr: tuple, logger: HoneypotLogger):
    ip, port = addr
    logger.log("HTTP", ip, port, "connect")
    try:
        conn.settimeout(10)
        raw = conn.recv(8192).decode("utf-8", errors="ignore")
        if not raw:
            return

        # Parse request line
        lines   = raw.split("\r\n")
        req     = lines[0] if lines else ""
        method  = req.split(" ")[0] if req else ""
        path    = req.split(" ")[1] if len(req.split(" ")) > 1 else "/"

        # Extract headers
        headers = {}
        for line in lines[1:]:
            if ": " in line:
                k, v = line.split(": ", 1)
                headers[k.lower()] = v

        data = {
            "method": method, "path": path,
            "user_agent": headers.get("user-agent", "")[:100],
        }

        # Extract POST body credentials
        if method == "POST" and "\r\n\r\n" in raw:
            body = raw.split("\r\n\r\n", 1)[1]
            for kv in body.split("&"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    if k.lower() in ("username","user","login","email"):
                        data["username"] = v[:64]
                    elif k.lower() in ("password","pass","pwd"):
                        data["password"] = v[:64]

        # Check for attack patterns
        for pattern in ["../", "<script", "union select", "' or 1=1", ";ls", "wget http"]:
            if pattern.lower() in raw.lower():
                data["payload"] = raw[:200]
                logger.log("HTTP", ip, port, "attack_payload", data)
                conn.send(b"HTTP/1.1 403 Forbidden\r\n\r\nForbidden")
                return

        logger.log("HTTP", ip, port, "request", data)
        conn.send(HTTP_BANNER)

        if "username" in data:
            conn.send(b"HTTP/1.1 401 Unauthorized\r\n\r\nInvalid credentials")
            logger.log("HTTP", ip, port, "auth_attempt", data)

    except Exception:
        pass
    finally:
        conn.close()


# ── Fake FTP ──────────────────────────────────────────────────────────────────

def handle_fake_ftp(conn: socket.socket, addr: tuple, logger: HoneypotLogger):
    ip, port = addr
    logger.log("FTP", ip, port, "connect")
    try:
        conn.settimeout(20)
        conn.send(b"220 FTP server ready.\r\n")

        username = ""
        for _ in range(20):
            line = b""
            while not line.endswith(b"\n"):
                ch = conn.recv(1)
                if not ch: break
                line += ch
            cmd = line.decode("utf-8", errors="ignore").strip()
            if not cmd: break

            parts = cmd.split(" ", 1)
            verb  = parts[0].upper()
            arg   = parts[1] if len(parts) > 1 else ""

            if verb == "USER":
                username = arg[:64]
                logger.log("FTP", ip, port, "auth_attempt", {"username": username})
                conn.send(b"331 Password required.\r\n")
            elif verb == "PASS":
                logger.log("FTP", ip, port, "auth_attempt",
                           {"username": username, "password": arg[:64]})
                conn.send(b"530 Login incorrect.\r\n")
            elif verb == "QUIT":
                conn.send(b"221 Goodbye.\r\n")
                break
            elif verb in ("LIST", "NLST", "RETR", "STOR"):
                logger.log("FTP", ip, port, "command", {"command": cmd[:80]})
                conn.send(b"530 Please login first.\r\n")
            else:
                conn.send(b"500 Unknown command.\r\n")

        logger.log("FTP", ip, port, "disconnect")
    except Exception:
        pass
    finally:
        conn.close()


# ── Fake Telnet ───────────────────────────────────────────────────────────────

TELNET_OPTS = bytes([0xFF, 0xFB, 0x01,   # WILL ECHO
                     0xFF, 0xFB, 0x03,   # WILL SGA
                     0xFF, 0xFD, 0x18,   # DO TERMINAL-TYPE
                     0xFF, 0xFD, 0x1F])  # DO NAWS

def handle_fake_telnet(conn: socket.socket, addr: tuple, logger: HoneypotLogger):
    ip, port = addr
    logger.log("Telnet", ip, port, "connect")
    try:
        conn.settimeout(20)
        conn.send(TELNET_OPTS)
        time.sleep(0.3)
        conn.send(b"\r\nUbuntu 20.04 LTS\r\nlocalhost login: ")

        username = conn.recv(256).decode("utf-8", errors="ignore").strip()
        if username:
            username = username.replace("\r","").replace("\n","")[:64]
            logger.log("Telnet", ip, port, "auth_attempt", {"username": username})
            conn.send(b"Password: ")
            password = conn.recv(256).decode("utf-8", errors="ignore").strip()[:64]
            logger.log("Telnet", ip, port, "auth_attempt",
                       {"username": username, "password": password})
            conn.send(b"\r\nLogin incorrect\r\n")

        logger.log("Telnet", ip, port, "disconnect")
    except Exception:
        pass
    finally:
        conn.close()


# ── Fake MySQL ────────────────────────────────────────────────────────────────

MYSQL_GREETING = (
    b"\x4a\x00\x00\x00"
    b"\x0a"
    b"5.7.38-log\x00"
    b"\x01\x00\x00\x00"
    + b"\x00" * 8 + b"\x00"
    + b"\xff\xf7"
    + b"\x08"
    + b"\x02\x00"
    + b"\xff\x81"
    + b"\x15"
    + b"\x00" * 10
    + b"\x00" * 13 + b"\x00"
    + b"mysql_native_password\x00"
)

def handle_fake_mysql(conn: socket.socket, addr: tuple, logger: HoneypotLogger):
    ip, port = addr
    logger.log("MySQL", ip, port, "connect")
    try:
        conn.settimeout(10)
        conn.send(MYSQL_GREETING[:75])  # truncated but enough to get auth
        data = conn.recv(4096)
        if data:
            # Try to extract username from MySQL client handshake
            try:
                # Username starts after capability flags (4B) + max_packet (4B) + charset (1B) + filler (23B)
                offset = 4 + 4 + 4 + 1 + 23
                username_bytes = data[offset:].split(b"\x00")[0]
                username = username_bytes.decode("utf-8", errors="ignore")[:64]
                logger.log("MySQL", ip, port, "auth_attempt",
                           {"username": username, "payload": data[4:80].hex()[:60]})
            except Exception:
                logger.log("MySQL", ip, port, "auth_attempt",
                           {"payload": data[:40].hex()[:60]})

        # Send auth error
        conn.send(b"\x36\x00\x00\x02\xff\x15\x04Access denied for user 'root'@'"
                  + ip.encode() + b"' (using password: YES)\x00")
    except Exception:
        pass
    finally:
        conn.close()


# ── Service Listener ──────────────────────────────────────────────────────────

SERVICES = {
    "ssh":    (2222,  handle_fake_ssh),
    "http":   (8080,  handle_fake_http),
    "ftp":    (2121,  handle_fake_ftp),
    "telnet": (2323,  handle_fake_telnet),
    "mysql":  (3306,  handle_fake_mysql),
}


def start_listener(name: str, port: int, handler, logger: HoneypotLogger,
                   bind_ip: str = "0.0.0.0"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((bind_ip, port))
        sock.listen(50)
        print(c("green", f"  [+] {name.upper():<8} listening on {bind_ip}:{port}"))
    except OSError as e:
        print(c("yellow", f"  [!] {name.upper():<8} port {port} unavailable: {e}"))
        return

    def serve():
        while True:
            try:
                conn, addr = sock.accept()
                t = threading.Thread(target=handler, args=(conn, addr, logger), daemon=True)
                t.start()
            except Exception:
                break

    t = threading.Thread(target=serve, daemon=True, name=f"hp-{name}")
    t.start()
    return sock


def print_dashboard(logger: HoneypotLogger, interval: int = 5):
    while True:
        time.sleep(interval)
        stats = logger.stats()
        os.system("clear")
        print(c("cyan", "╔════════════════════════════════════════════════╗"))
        print(c("cyan", "║        Honeypot Dashboard                      ║"))
        print(c("cyan", f"║  {datetime.now().strftime('%Y-%m-%d %H:%M:%S'):<43}║"))
        print(c("cyan", "╚════════════════════════════════════════════════╝"))
        print(f"\n  Total events  : {c('bold', str(stats['total_events']))}")
        print(f"  Unique IPs    : {c('bold', str(stats['unique_ips']))}\n")

        print(c("bold", "  Events by Service:"))
        for svc, cnt in stats["by_service"].items():
            print(f"    {svc:<12} {cnt:>6}")

        print(c("bold", "\n  Top Attacking IPs:"))
        for ip, cnt in stats["top_ips"][:8]:
            print(f"    {ip:<20} {cnt:>5} events")

        if stats["top_creds"]:
            print(c("bold", "\n  Top Credential Attempts:"))
            for cred, cnt in stats["top_creds"][:8]:
                print(f"    {cred[:35]:<35} {cnt:>4}")


def main():
    parser = argparse.ArgumentParser(
        description="Honeypot — Batch 2 Project #71",
        epilog="""
Examples:
  python honeypot.py
  python honeypot.py --services ssh http ftp
  python honeypot.py --bind 0.0.0.0 -o honeypot.jsonl
  python honeypot.py --no-dashboard -o events.jsonl
        """
    )
    parser.add_argument("--services", nargs="+",
                        choices=list(SERVICES.keys()),
                        default=list(SERVICES.keys()),
                        help="Services to run [default: all]")
    parser.add_argument("--bind",      default="0.0.0.0")
    parser.add_argument("--no-dashboard", action="store_true")
    parser.add_argument("-o","--output", help="Event log file (JSONL)")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║        Honeypot System               ║
║  Batch 2 — Intrusion Detection       ║
╚══════════════════════════════════════╝\n"""))

    logger  = HoneypotLogger(args.output)
    sockets = []

    for svc in args.services:
        port, handler = SERVICES[svc]
        sock = start_listener(svc, port, handler, logger, args.bind)
        if sock:
            sockets.append(sock)

    print(c("bold", f"\n[*] Honeypot active on {args.bind}. Ctrl+C to stop.\n"))
    print(f"  {'Time':<10} {'Service':<14} {'IP':<18} {'Event':<18} {'Details'}")
    print("  " + "─" * 80)

    stop = [False]
    def on_exit(sig, frame):
        stop[0] = True
    signal.signal(signal.SIGINT, on_exit)

    if not args.no_dashboard:
        dash = threading.Thread(target=print_dashboard, args=(logger,), daemon=True)
        # Only start dashboard if not printing event stream
        # dash.start()  # uncomment to use dashboard instead of stream

    try:
        while not stop[0]:
            time.sleep(1)
    except KeyboardInterrupt:
        pass

    stats = logger.stats()
    print(c("yellow", f"\n[*] Honeypot stopped."))
    print(f"  Total events  : {stats['total_events']}")
    print(f"  Unique IPs    : {stats['unique_ips']}")

    if args.output:
        print(c("cyan", f"[*] Events logged to {args.output}"))

    for s in sockets:
        try: s.close()
        except Exception: pass


if __name__ == "__main__":
    main()
