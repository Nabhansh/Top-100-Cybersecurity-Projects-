# 100 Cybersecurity Projects — Complete Suite
## Real-World Security Tools in Python (stdlib-first)

---

## Batches Overview

| Batch | Theme                          | Projects | Lines |
|-------|-------------------------------|----------|-------|
| 1     | Network & Recon               | 9        | ~2,957 |
| 2     | Intrusion Detection & Monitoring| 10     | ~3,859 |
| 3     | Vulnerability Scanning        | 10       | ~3,427 |
| 4     | Cryptography & Secure Comms   | 10       | ~1,502 |
| 5     | Authentication & Access       | 10       | ~731   |
| 6     | SIEM, Logging & Forensics     | 10       | ~686   |
| 7     | Malware Analysis & Detection  | 10       | ~710   |
| 8     | Cloud, DevSecOps & Infra      | 10       | ~668   |
| 9     | AI/ML Security & Advanced     | 8        | ~953   |
| 10    | Utilities & Misc Tools        | 7+index  | ~630   |
| **Total** | **10 categories**         | **100**  | **~16,123** |

---

## Quick Start

```bash
# Each batch is self-contained
unzip batch4_crypto.zip
cd batch4_crypto

# Run any tool
python3 03_caesar_cipher/caesar_cipher.py encrypt "Hello" --shift 13
python3 16_base64_hex/crypto_utils.py encrypt --text "secret" --password mypass
python3 26_e2e_chat/secure_comms.py chat-server --port 9000

# Batch suites (5-10) are single-file
python3 batch5_auth_suite.py crack --hash 5f4dcc3b5aa765d61d8327deb882cf99
python3 batch6_siem_suite.py siem
python3 batch9_ai_suite.py ai-threat
python3 batch10_utils_suite.py launcher --list
```

---

## Dependencies
All tools: **Python 3.8+ standard library only**
Optional: `psutil` (Batch 1/2), `scapy` (Batch 2), `boto3` (Batch 3/8)

---

## Ethical Notice
These tools are for authorized security testing, education, and research only.
Never use against systems you do not own or lack explicit written permission to test.
