# Batch 6 — SIEM, Logging & Forensics
## 100 Cybersecurity Projects | Real-World Deployment Suite

---

## Projects in This Batch (Single Suite File)

| # | Project | Description |
|---|---------|-------------|
| 17 | Firewall Log Parser | Parses iptables/pf/cisco/generic logs, extracts events |
| 22 | SIEM Dashboard | Correlation engine, alert rules, log aggregation |
| 23 | Threat Intel Aggregator | IOC scoring, feed ingestion, blacklist matching |
| 39 | Backup Integrity Monitor | SHA-256 manifest, tamper detection |
| 47 | Bug Bounty Platform | CVSS v3 scoring, report management |
| 77 | Log Correlation Engine | Pattern matching, multi-source correlation |
| 85 | Digital Forensics Toolkit | Artifact collection, timeline, file hashing |
| 87 | DLP (Data Loss Prevention) | 10 pattern types: CC/SSN/JWT/AWS keys/PII |
| 99 | Secure Backup System | Encrypted + compressed tar archives |

---

## Usage

```bash
# Run full demo
python batch6_siem_suite.py --demo

# Parse firewall logs
python batch6_siem_suite.py --parse-logs /var/log/syslog --format iptables

# Start SIEM (monitor log file)
python batch6_siem_suite.py --siem --watch /var/log/auth.log

# DLP scan a directory
python batch6_siem_suite.py --dlp-scan /path/to/documents

# Digital forensics collection
python batch6_siem_suite.py --forensics --output forensics_report.json

# Backup with encryption
python batch6_siem_suite.py --backup /important/data --dest /backups --password secret
```

---

## Dependencies
All stdlib — no pip installs required.
