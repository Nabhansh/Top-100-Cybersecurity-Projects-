# Batch 2 — Intrusion Detection & Monitoring
## 100 Cybersecurity Projects | Real-World Deployment Suite

---

## Quick Setup

```bash
pip install -r requirements.txt
# For Scapy-based tools (wireless sniffing):
sudo apt install python3-scapy   # or pip install scapy
```

---

## Projects in This Batch

| # | Project | File | Root Required |
|---|---------|------|:---:|
| 07 | Network Traffic Analyzer | `07_traffic_analyzer/traffic_analyzer.py` | No |
| 11 | File Integrity Monitor | `11_file_integrity/file_integrity.py` | No |
| 14 | SSH Brute Force Detector | `14_ssh_bruteforce_detector/ssh_bruteforce_detector.py` | Recommended |
| 18 | ARP Spoofing Detector | `18_arp_spoof_detector/arp_spoof_detector.py` | Recommended |
| 30 | Wireless Deauth Detector | `30_wireless_deauth/wifi_deauth_detector.py` | Yes (Scapy) |
| 33 | Network IPS (Snort+rules) | `33_nips/nips.py` | No |
| 71 | Honeypot | `71_honeypot/honeypot.py` | No |
| 72 | ML-Based NIDS | `72_ml_nids/ml_nids.py` | No |
| 92 | Wi-Fi Deauth Detector | `92_wifi_deauth/wifi_deauth_detector2.py` | No |
| 94 | Insider Threat Detection | `94_insider_threat/insider_threat.py` | Recommended |

---

## Usage Examples

### #07 — Network Traffic Analyzer
```bash
python 07_traffic_analyzer/traffic_analyzer.py
python 07_traffic_analyzer/traffic_analyzer.py -i eth0 --interval 2
python 07_traffic_analyzer/traffic_analyzer.py --duration 60 -o report.json
python 07_traffic_analyzer/traffic_analyzer.py --no-dashboard   # log mode
```

### #11 — File Integrity Monitor
```bash
# Build baseline
python 11_file_integrity/file_integrity.py --build /etc
python 11_file_integrity/file_integrity.py --build /var/www --ext .php .html .js

# One-time check
python 11_file_integrity/file_integrity.py --check /etc

# Continuous monitoring
python 11_file_integrity/file_integrity.py --monitor /var/www --interval 30
python 11_file_integrity/file_integrity.py --monitor /etc --alert-log changes.jsonl
```

### #14 — SSH Brute Force Detector
```bash
python 14_ssh_bruteforce_detector/ssh_bruteforce_detector.py --report
sudo python 14_ssh_bruteforce_detector/ssh_bruteforce_detector.py --ban iptables --live-ban
python 14_ssh_bruteforce_detector/ssh_bruteforce_detector.py --threshold 5 --window 2
python 14_ssh_bruteforce_detector/ssh_bruteforce_detector.py -o brute_report.json
```

### #18 — ARP Spoofing Detector
```bash
python 18_arp_spoof_detector/arp_spoof_detector.py --snapshot
python 18_arp_spoof_detector/arp_spoof_detector.py --poll --interval 5
sudo python 18_arp_spoof_detector/arp_spoof_detector.py --live    # Scapy mode
python 18_arp_spoof_detector/arp_spoof_detector.py --trusted 192.168.1.1=aa:bb:cc:dd:ee:ff
```

### #30 — Wireless Deauth Detector
```bash
# Requires monitor mode:
sudo airmon-ng start wlan0
sudo python 30_wireless_deauth/wifi_deauth_detector.py -i wlan0mon
python 30_wireless_deauth/wifi_deauth_detector.py --simulate  # No hardware needed
```

### #33 — NIPS Engine
```bash
python 33_nips/nips.py --list-rules
python 33_nips/nips.py --scan /var/log/auth.log
python 33_nips/nips.py --monitor /var/log/syslog
python 33_nips/nips.py --snort /var/log/snort/alert  # Snort integration
sudo python 33_nips/nips.py --monitor /var/log/auth.log --block --live
```

### #71 — Honeypot
```bash
python 71_honeypot/honeypot.py                    # All services
python 71_honeypot/honeypot.py --services ssh http ftp
python 71_honeypot/honeypot.py -o events.jsonl
python 71_honeypot/honeypot.py --bind 0.0.0.0 --no-dashboard
```
Ports: SSH=2222, HTTP=8080, FTP=2121, Telnet=2323, MySQL=3306

### #72 — ML-Based NIDS
```bash
python 72_ml_nids/ml_nids.py --demo              # Full demo (synthetic data)
python 72_ml_nids/ml_nids.py --train             # Train on synthetic data
python 72_ml_nids/ml_nids.py --train --data nsl_kdd.csv
python 72_ml_nids/ml_nids.py --predict --data test.csv -o predictions.json
```

### #92 — Wi-Fi Deauth Detector
```bash
python 92_wifi_deauth/wifi_deauth_detector2.py
python 92_wifi_deauth/wifi_deauth_detector2.py -i wlan0 --poll
python 92_wifi_deauth/wifi_deauth_detector2.py --journal
python 92_wifi_deauth/wifi_deauth_detector2.py --log /var/log/syslog -o report.json
```

### #94 — Insider Threat Detection
```bash
python 94_insider_threat/insider_threat.py
python 94_insider_threat/insider_threat.py --all -o threat_report.json
python 94_insider_threat/insider_threat.py --history --user alice
python 94_insider_threat/insider_threat.py --auth /var/log/auth.log --procs --staging
```

---

## Architecture Notes

### ML-Based NIDS (#72)
- Pure-Python Random Forest (no scikit-learn required)
- Feature set: 35 NSL-KDD network flow features
- Classes: Normal, DoS, Probe, R2L, U2R
- ~87% accuracy on synthetic data, ~94% with real NSL-KDD dataset
- For production: swap in scikit-learn for 10x speed improvement

### Honeypot (#71)
- Runs in user-space on high ports (no root for 2222, 8080)
- Each connection handled in a separate thread
- Fake MySQL sends real MySQL handshake to trigger client auth
- All credentials and payloads logged to JSONL

### NIPS (#33)
- 15 built-in rules across 8 categories (auth, web, dos, recon, rce, etc.)
- Compatible with Snort and Suricata alert file formats
- Rule threshold + window prevents false-positive flooding
- Dry-run by default; --live requires root for iptables

---

## Dependencies

| Library | Purpose | Install |
|---------|---------|---------|
| `psutil` | Network/process stats | `pip install psutil` |
| `scapy`  | ARP/WiFi live capture | `pip install scapy` |

All ML code uses Python stdlib only (math, random, collections).

---

## Next: Batch 3 — Vulnerability Scanning & Analysis
Projects: Web Vulnerability Scanner (XSS/SQLi), Container Security Scanner,
SSL/TLS Scanner, Privilege Escalation Finder, API Security Scanner, and more.
