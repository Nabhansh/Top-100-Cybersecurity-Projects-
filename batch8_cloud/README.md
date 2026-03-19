# Batch 8 — Cloud, DevSecOps & Infrastructure Security
## 100 Cybersecurity Projects | Real-World Deployment Suite

---

## Projects in This Batch (Single Suite File)

| # | Project | Description |
|---|---------|-------------|
| 31 | AD Enumeration | LDAP anonymous bind, user/group/policy enumeration |
| 35 | Cloud Asset Inventory | AWS CLI resource discovery across services |
| 36 | OSINT Recon Framework | DNS/WHOIS/subdomains/social/Shodan API |
| 38 | Mobile Security Analyzer | APK analysis, risky permissions, hardcoded secrets |
| 40 | WAF Engine | 8 detection rules, IP scoring, auto-block list |
| 43 | Docker CIS Scanner | Full CIS benchmark (reuses Batch 3 logic, extended) |
| 48 | CSPM (Cloud Security Posture) | Multi-cloud posture management framework |
| 54 | Smart Contract Auditor | 10 Solidity vulnerability patterns |
| 60 | Supply Chain Analyzer | Typosquatting detection, malicious code patterns |
| 62 | WAFinity | Advanced WAF with ML-style scoring |

---

## Usage

```bash
# Full demo
python batch8_cloud_suite.py --demo

# OSINT recon
python batch8_cloud_suite.py --osint example.com

# AD enumeration
python batch8_cloud_suite.py --ad-enum 192.168.1.10

# Analyze APK
python batch8_cloud_suite.py --apk-analyze app.apk

# Smart contract audit
python batch8_cloud_suite.py --solidity-audit contract.sol

# Supply chain check
python batch8_cloud_suite.py --supply-chain-check requirements.txt

# WAF test
python batch8_cloud_suite.py --waf-test http://localhost:8080
```

---

## Dependencies
All stdlib — no pip installs required. `boto3` optional for deep AWS scanning.
