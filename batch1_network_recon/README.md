# Batch 1 — Network & Recon Tools
## 100 Cybersecurity Projects | Real-World Deployment Suite

---

## Quick Setup

```bash
pip install -r requirements.txt
```

---

## Projects in This Batch

| # | Project | File | Root Required |
|---|---------|------|:---:|
| 01 | Simple Port Scanner | `01_port_scanner/port_scanner.py` | No |
| 04 | DNS Lookup Tool | `04_dns_lookup/dns_lookup.py` | No |
| 15 | WiFi Network Scanner | `15_wifi_scanner/wifi_scanner.py` | Yes (Linux) |
| 42 | Network Baseline Monitor | `42_network_baseline/network_baseline.py` | No |
| 65 | Basic Info Gathering Tool | `65_info_gathering/info_gather.py` | No |
| 69 | Recon Scripts Toolkit | `69_recon_scripts/recon_scripts.py` | No |
| 70 | Nmap-based Scanner | `70_nmap_scanner/nmap_scanner.py` | Needs nmap |
| 81 | Packet Sniffer | `81_packet_sniffer/packet_sniffer.py` | Yes |
| 86 | DNS Spoofing Detector | `86_dns_spoof_detector/dns_spoof_detector.py` | No |
| 96 | DDoS Detection System | `96_ddos_detector/ddos_detector.py` | No |

---

## Usage Examples

### #01 — Port Scanner
```bash
python 01_port_scanner/port_scanner.py 192.168.1.1
python 01_port_scanner/port_scanner.py scanme.nmap.org -p 1-1000
python 01_port_scanner/port_scanner.py 10.0.0.1 -p 22,80,443 --banners -o results.json
python 01_port_scanner/port_scanner.py 192.168.1.1 -p 1-65535 -T 300 -t 0.3
```

### #04 — DNS Lookup
```bash
python 04_dns_lookup/dns_lookup.py example.com
python 04_dns_lookup/dns_lookup.py example.com --all --reverse
python 04_dns_lookup/dns_lookup.py example.com -r 8.8.8.8 -t A MX TXT -o dns.json
```

### #15 — WiFi Scanner
```bash
sudo python 15_wifi_scanner/wifi_scanner.py
sudo python 15_wifi_scanner/wifi_scanner.py -i wlan0 --sort ssid
python 15_wifi_scanner/wifi_scanner.py -o wifi.json      # Windows: no sudo
```

### #42 — Network Baseline Monitor
```bash
# Step 1: Build baseline (capture 60 seconds of normal traffic)
python 42_network_baseline/network_baseline.py --build --duration 60

# Step 2: Start monitoring
python 42_network_baseline/network_baseline.py --monitor --sensitivity 2.0

# Combined (build then monitor)
python 42_network_baseline/network_baseline.py --build --monitor --alert-log alerts.jsonl

# List interfaces
python 42_network_baseline/network_baseline.py --list
```

### #65 — Info Gathering
```bash
python 65_info_gathering/info_gather.py example.com
python 65_info_gathering/info_gather.py example.com --all
python 65_info_gathering/info_gather.py example.com --subdomains --http
python 65_info_gathering/info_gather.py example.com -o report.json
```

### #69 — Recon Scripts
```bash
python 69_recon_scripts/recon_scripts.py example.com
python 69_recon_scripts/recon_scripts.py example.com --all
python 69_recon_scripts/recon_scripts.py example.com --modules ssl_cert header_audit
python 69_recon_scripts/recon_scripts.py --list-modules
python 69_recon_scripts/recon_scripts.py example.com -o recon.json
```

### #70 — Nmap Scanner
```bash
python 70_nmap_scanner/nmap_scanner.py 192.168.1.1
python 70_nmap_scanner/nmap_scanner.py example.com --profile web
python 70_nmap_scanner/nmap_scanner.py 10.0.0.0/24 --profile full -o scan.json
python 70_nmap_scanner/nmap_scanner.py --list-profiles
```

### #81 — Packet Sniffer
```bash
sudo python 81_packet_sniffer/packet_sniffer.py
sudo python 81_packet_sniffer/packet_sniffer.py -i eth0 -n 100
sudo python 81_packet_sniffer/packet_sniffer.py --proto tcp --port 443
sudo python 81_packet_sniffer/packet_sniffer.py --payload -v -o capture.json
```

### #86 — DNS Spoofing Detector
```bash
python 86_dns_spoof_detector/dns_spoof_detector.py example.com
python 86_dns_spoof_detector/dns_spoof_detector.py example.com google.com github.com
python 86_dns_spoof_detector/dns_spoof_detector.py example.com --monitor --interval 300
python 86_dns_spoof_detector/dns_spoof_detector.py example.com -o spoof_report.json
```

### #96 — DDoS Detector
```bash
python 96_ddos_detector/ddos_detector.py
python 96_ddos_detector/ddos_detector.py -i eth0 --pps-threshold 20000
python 96_ddos_detector/ddos_detector.py --auto-ban --dry-run --alert-log ddos.jsonl
sudo python 96_ddos_detector/ddos_detector.py --auto-ban --live-ban  # real iptables
```

---

## Dependencies

| Library | Purpose | Install |
|---------|---------|---------|
| `psutil` | Network stats, connections, interfaces | `pip install psutil` |
| `dnspython` | DNS queries with full record support | `pip install dnspython` |
| `nmap` (system) | Required for #70 | `apt install nmap` / `brew install nmap` |

All other tools use Python standard library only.

---

## Platform Notes

| Feature | Linux | macOS | Windows |
|---------|:-----:|:-----:|:-------:|
| Port Scanner | ✓ | ✓ | ✓ |
| DNS Lookup | ✓ | ✓ | ✓ |
| WiFi Scanner | ✓ (iwlist/iw) | ✓ (airport) | ✓ (netsh) |
| Network Baseline | ✓ | ✓ | ✓ |
| Info Gathering | ✓ | ✓ | ✓ |
| Recon Scripts | ✓ | ✓ | ✓ |
| Nmap Scanner | ✓ | ✓ | ✓ |
| Packet Sniffer | ✓ (AF_PACKET) | ✓ (limited) | ✗ (use Wireshark) |
| DNS Spoof Detector | ✓ | ✓ | ✓ |
| DDoS Detector | ✓ | ✓ | ✓ |

---

## Next: Batch 2 — Intrusion Detection & Monitoring
Projects: SSH Brute Force Detector, ARP Spoofing Detector, File Integrity Monitor,
Network Traffic Analyzer, Honeypot, ML-based NIDS, and more.
