#!/usr/bin/env python3
"""
Project #81 — Packet Sniffer
Batch 1: Network & Recon Tools
Captures and analyzes live network packets using raw sockets (Linux/macOS).
Supports BPF-style filters, protocol breakdown, and PCAP-lite export.
Requires root / admin privileges.
"""

import argparse
import socket
import struct
import json
import sys
import os
import signal
from datetime import datetime
from collections import defaultdict, Counter
from typing import Optional
import binascii

COLORS = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m", "purple": "\033[35m",
}
def c(color, text): return f"{COLORS.get(color,'')}{text}{COLORS['reset']}"


# ── Protocol Numbers ──────────────────────────────────────────────────────────

PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP", 41: "IPv6", 89: "OSPF"}
PORT_SERVICE = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


# ── Packet Parsers ────────────────────────────────────────────────────────────

def parse_ethernet(data: bytes) -> Optional[dict]:
    if len(data) < 14:
        return None
    dst = ":".join(f"{b:02x}" for b in data[:6])
    src = ":".join(f"{b:02x}" for b in data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]
    return {"dst_mac": dst, "src_mac": src, "ethertype": ethertype, "payload": data[14:]}


def parse_ip(data: bytes) -> Optional[dict]:
    if len(data) < 20:
        return None
    ihl = (data[0] & 0x0F) * 4
    ttl, proto = data[8], data[9]
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    return {
        "src": src, "dst": dst,
        "proto": proto, "proto_name": PROTO_MAP.get(proto, f"Unknown({proto})"),
        "ttl": ttl, "ihl": ihl, "payload": data[ihl:]
    }


def parse_tcp(data: bytes) -> Optional[dict]:
    if len(data) < 20:
        return None
    sport, dport = struct.unpack("!HH", data[:4])
    seq, ack     = struct.unpack("!II", data[4:12])
    offset       = ((data[12] >> 4) & 0xF) * 4
    flags        = data[13]
    flag_str = "".join([
        "S" if flags & 0x02 else ".",
        "A" if flags & 0x10 else ".",
        "F" if flags & 0x01 else ".",
        "R" if flags & 0x04 else ".",
        "P" if flags & 0x08 else ".",
    ])
    return {
        "sport": sport, "dport": dport, "seq": seq, "ack": ack,
        "flags": flag_str, "payload": data[offset:]
    }


def parse_udp(data: bytes) -> Optional[dict]:
    if len(data) < 8:
        return None
    sport, dport, length = struct.unpack("!HHH", data[:6])
    return {"sport": sport, "dport": dport, "length": length, "payload": data[8:]}


def parse_icmp(data: bytes) -> Optional[dict]:
    if len(data) < 4:
        return None
    icmp_types = {0: "Echo Reply", 3: "Dest Unreachable",
                  8: "Echo Request", 11: "TTL Exceeded"}
    itype, code = data[0], data[1]
    return {"type": itype, "type_name": icmp_types.get(itype, f"Type {itype}"), "code": code}


def sniff_payload_ascii(payload: bytes, max_bytes: int = 64) -> Optional[str]:
    try:
        decoded = payload[:max_bytes].decode("utf-8", errors="ignore")
        printable = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in decoded)
        return printable if len(printable.strip(".")) > 3 else None
    except Exception:
        return None


# ── Statistics ────────────────────────────────────────────────────────────────

class SnifferStats:
    def __init__(self):
        self.total      = 0
        self.protocols  = Counter()
        self.src_ips    = Counter()
        self.dst_ips    = Counter()
        self.dst_ports  = Counter()
        self.start_time = datetime.now()
        self.bytes_total = 0

    def update(self, pkt: dict, size: int):
        self.total      += 1
        self.bytes_total += size
        self.protocols[pkt.get("proto_name", "?")] += 1
        self.src_ips[pkt.get("src", "")] += 1
        self.dst_ips[pkt.get("dst", "")] += 1
        for key in ["sport", "dport"]:
            if pkt.get(key):
                self.dst_ports[pkt[key]] += 1

    def summary(self) -> str:
        elapsed = (datetime.now() - self.start_time).total_seconds()
        lines = [
            c("bold", "\n═══ Capture Summary ═══"),
            f"  Duration   : {elapsed:.1f}s",
            f"  Packets    : {self.total}",
            f"  Bytes      : {self.bytes_total:,}",
            f"  Rate       : {self.total/max(elapsed,1):.1f} pkt/s",
            "",
            c("bold", "  Protocol Breakdown:"),
        ]
        for proto, count in self.protocols.most_common(10):
            pct = count / max(self.total, 1) * 100
            bar = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
            lines.append(f"    {proto:<12} {bar} {count:>5} ({pct:.1f}%)")
        lines.append("")
        lines.append(c("bold", "  Top 5 Source IPs:"))
        for ip, cnt in self.src_ips.most_common(5):
            lines.append(f"    {ip:<20} {cnt:>5} packets")
        lines.append("")
        lines.append(c("bold", "  Top 5 Destination Ports:"))
        for port, cnt in self.dst_ports.most_common(5):
            svc = PORT_SERVICE.get(port, "")
            lines.append(f"    {port:<6} ({svc:<12}) {cnt:>5} packets")
        return "\n".join(lines)


# ── Filter Engine ─────────────────────────────────────────────────────────────

class PacketFilter:
    def __init__(self, proto: Optional[str] = None,
                 src_ip: Optional[str] = None,
                 dst_ip: Optional[str] = None,
                 port:   Optional[int] = None):
        self.proto  = proto.upper() if proto else None
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.port   = port

    def match(self, ip_pkt: dict, transport: dict) -> bool:
        if self.proto and ip_pkt.get("proto_name", "").upper() != self.proto:
            return False
        if self.src_ip and ip_pkt.get("src") != self.src_ip:
            return False
        if self.dst_ip and ip_pkt.get("dst") != self.dst_ip:
            return False
        if self.port:
            if transport.get("sport") != self.port and transport.get("dport") != self.port:
                return False
        return True


# ── Sniffer Core ─────────────────────────────────────────────────────────────

def run_sniffer(interface: Optional[str], count: int, verbose: bool,
                show_payload: bool, pkt_filter: PacketFilter,
                output_file: Optional[str]):

    if os.geteuid() != 0:
        print(c("red", "[!] Packet sniffing requires root privileges."))
        print(c("yellow", "    Try: sudo python packet_sniffer.py"))
        sys.exit(1)

    try:
        raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        if interface:
            raw_sock.bind((interface, 0))
    except AttributeError:
        # macOS: AF_PACKET not available
        try:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            raw_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            if interface:
                raw_sock.bind((interface, 0))
        except Exception as e:
            print(c("red", f"[!] Could not open raw socket: {e}"))
            sys.exit(1)
    except Exception as e:
        print(c("red", f"[!] Socket error: {e}"))
        sys.exit(1)

    stats      = SnifferStats()
    captured   = []
    stop_flag  = [False]
    captured_n = [0]

    def handle_exit(sig, frame):
        stop_flag[0] = True
        print(stats.summary())
        if output_file:
            with open(output_file, "w") as f:
                json.dump(captured, f, indent=2)
            print(c("cyan", f"\n[*] Captured packets saved to {output_file}"))
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_exit)

    print(c("cyan", "\n[*] Sniffing started. Press Ctrl+C to stop.\n"))
    if interface:
        print(c("dim", f"    Interface : {interface}"))
    print(c("dim", f"    Capture   : {count if count > 0 else '∞'} packets\n"))
    print(f"  {'#':<5} {'Time':<12} {'Src':<18} {'Dst':<18} {'Proto':<8} {'Info'}")
    print("  " + "─" * 75)

    while not stop_flag[0]:
        try:
            raw_data, addr = raw_sock.recvfrom(65536)
        except Exception:
            break

        ts = datetime.now().strftime("%H:%M:%S.%f")[:12]

        # Try Ethernet parse first
        eth = parse_ethernet(raw_data)
        if eth and eth["ethertype"] == 0x0800:
            ip_pkt = parse_ip(eth["payload"])
        else:
            ip_pkt = parse_ip(raw_data)

        if not ip_pkt:
            continue

        transport = {}
        info      = ""

        if ip_pkt["proto"] == 6:    # TCP
            t = parse_tcp(ip_pkt["payload"])
            if t:
                transport = t
                sport_svc = PORT_SERVICE.get(t["sport"], str(t["sport"]))
                dport_svc = PORT_SERVICE.get(t["dport"], str(t["dport"]))
                info = f"{sport_svc} → {dport_svc} [{t['flags']}]"
                if show_payload:
                    ascii_p = sniff_payload_ascii(t["payload"])
                    if ascii_p:
                        info += f" | {ascii_p[:40]}"

        elif ip_pkt["proto"] == 17:  # UDP
            t = parse_udp(ip_pkt["payload"])
            if t:
                transport = t
                dport_svc = PORT_SERVICE.get(t["dport"], str(t["dport"]))
                info = f"UDP {t['sport']} → {dport_svc} ({t['length']}b)"

        elif ip_pkt["proto"] == 1:   # ICMP
            t = parse_icmp(ip_pkt["payload"])
            if t:
                transport = t
                info = f"ICMP {t['type_name']}"

        if not pkt_filter.match(ip_pkt, transport):
            continue

        stats.update(ip_pkt, len(raw_data))
        captured_n[0] += 1
        n = captured_n[0]

        proto_str = ip_pkt["proto_name"]
        proto_colored = {
            "TCP": c("green", proto_str),
            "UDP": c("cyan",  proto_str),
            "ICMP": c("yellow", proto_str),
        }.get(proto_str, c("dim", proto_str))

        print(f"  {n:<5} {ts:<12} {ip_pkt['src']:<18} {ip_pkt['dst']:<18} "
              f"{proto_colored:<17} {c('dim', info)}")

        if verbose:
            print(c("dim", f"         TTL={ip_pkt['ttl']}  len={len(raw_data)}"))

        if output_file:
            captured.append({
                "n": n, "time": ts,
                "src": ip_pkt["src"], "dst": ip_pkt["dst"],
                "proto": ip_pkt["proto_name"],
                "info": info, "size": len(raw_data)
            })

        if 0 < count <= n:
            break

    print(stats.summary())
    if output_file:
        with open(output_file, "w") as f:
            json.dump(captured, f, indent=2)
        print(c("cyan", f"\n[*] Capture saved to {output_file}"))


def main():
    parser = argparse.ArgumentParser(
        description="Packet Sniffer — Batch 1 Project #81",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python packet_sniffer.py
  sudo python packet_sniffer.py -i eth0 -n 100
  sudo python packet_sniffer.py --proto tcp --port 80
  sudo python packet_sniffer.py --src-ip 192.168.1.5 --verbose --payload
  sudo python packet_sniffer.py -n 500 -o capture.json
        """
    )
    parser.add_argument("-i", "--interface", default=None,
                        help="Network interface to bind to")
    parser.add_argument("-n", "--count", type=int, default=0,
                        help="Number of packets to capture (0 = unlimited)")
    parser.add_argument("--proto", choices=["tcp", "udp", "icmp"],
                        help="Filter by protocol")
    parser.add_argument("--src-ip",  help="Filter by source IP")
    parser.add_argument("--dst-ip",  help="Filter by destination IP")
    parser.add_argument("--port",    type=int, help="Filter by port (src or dst)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show extra packet metadata (TTL, length)")
    parser.add_argument("--payload", action="store_true",
                        help="Show ASCII payload preview")
    parser.add_argument("-o", "--output", help="Save capture to JSON file")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║          Packet Sniffer              ║
║     Batch 1 — Network & Recon        ║
╚══════════════════════════════════════╝"""))

    pkt_filter = PacketFilter(
        proto=args.proto, src_ip=args.src_ip,
        dst_ip=args.dst_ip, port=args.port
    )

    run_sniffer(args.interface, args.count, args.verbose,
                args.payload, pkt_filter, args.output)


if __name__ == "__main__":
    main()
