# Batch 3 — Vulnerability Scanning & Analysis
## 100 Cybersecurity Projects | Real-World Deployment Suite

---

## Quick Setup
```bash
pip install -r requirements.txt
# Optional for cloud scanning:
pip install boto3
aws configure   # for AWS scanning
```

---

## Projects in This Batch

| # | Project | File | Notes |
|---|---------|------|-------|
| 05 | Vulnerability Scanner (CVE) | `05_vuln_scanner/vuln_scanner.py` | dpkg/rpm/pip/npm |
| 25 | Web Vulnerability Scanner | `25_web_vuln_scanner/web_vuln_scanner.py` | XSS, SQLi, traversal |
| 28 | Docker Security Scanner | `28_docker_security/docker_security.py` | CIS Benchmark |
| 37 | SSL/TLS Certificate Scanner | `37_ssl_tls_scanner/ssl_tls_scanner.py` | Graded A-F |
| 41 | Privilege Escalation Finder | `41_priv_esc_finder/priv_esc_finder.py` | SUID, sudo, cron |
| 44/76/83 | API Security Scanner | `44_api_security_scanner/api_security_scanner.py` | OWASP API Top 10 |
| 90 | Cloud Misconfiguration Scanner | `90_cloud_misconfig/cloud_misconfig_scanner.py` | AWS S3/EC2/IAM |
| 91 | CAPTCHA Analysis Tool | `91_captcha_analysis/captcha_analyzer.py` | Weakness detection |

*Projects 76 and 83 are merged into #44 (Full Stack API Scanner) for maximum coverage.*

---

## Usage Examples

### #05 — Vulnerability Scanner
```bash
python 05_vuln_scanner/vuln_scanner.py
python 05_vuln_scanner/vuln_scanner.py --sources dpkg pip
python 05_vuln_scanner/vuln_scanner.py --package openssl:1.0.1f sudo:1.8.31
python 05_vuln_scanner/vuln_scanner.py --nvd --verbose -o vuln_report.json
```

### #25 — Web Vulnerability Scanner
```bash
python 25_web_vuln_scanner/web_vuln_scanner.py http://testphp.vulnweb.com/
python 25_web_vuln_scanner/web_vuln_scanner.py http://target.com --depth 3
python 25_web_vuln_scanner/web_vuln_scanner.py http://target.com --types xss sqli path_traversal
python 25_web_vuln_scanner/web_vuln_scanner.py http://target.com --verbose -o report.json
```

### #28 — Docker Security Scanner
```bash
python 28_docker_security/docker_security.py
python 28_docker_security/docker_security.py --checks daemon images containers
python 28_docker_security/docker_security.py -o docker_audit.json
```

### #37 — SSL/TLS Scanner
```bash
python 37_ssl_tls_scanner/ssl_tls_scanner.py example.com
python 37_ssl_tls_scanner/ssl_tls_scanner.py github.com cloudflare.com
python 37_ssl_tls_scanner/ssl_tls_scanner.py 192.168.1.1 --port 8443
python 37_ssl_tls_scanner/ssl_tls_scanner.py example.com -o tls_report.json
```

### #41 — Privilege Escalation Finder
```bash
python 41_priv_esc_finder/priv_esc_finder.py
python 41_priv_esc_finder/priv_esc_finder.py --checks suid sudo cron
python 41_priv_esc_finder/priv_esc_finder.py --all -o privesc_report.json
```

### #44/#76/#83 — API Security Scanner (Full Stack)
```bash
python 44_api_security_scanner/api_security_scanner.py http://localhost:8080
python 44_api_security_scanner/api_security_scanner.py https://api.target.com --token eyJ...
python 44_api_security_scanner/api_security_scanner.py http://target.com --verbose -o api_report.json
```
Covers: Endpoint discovery, Auth bypass, JWT analysis, IDOR, Rate limiting,
        HTTP methods, Security headers, Mass assignment, GraphQL, Data exposure.

### #90 — Cloud Misconfiguration Scanner
```bash
python 90_cloud_misconfig/cloud_misconfig_scanner.py --aws
python 90_cloud_misconfig/cloud_misconfig_scanner.py --aws --checks s3 iam ec2
python 90_cloud_misconfig/cloud_misconfig_scanner.py --aws --profile myprofile --region eu-west-1
python 90_cloud_misconfig/cloud_misconfig_scanner.py --bucket my-company-backup  # no creds needed
python 90_cloud_misconfig/cloud_misconfig_scanner.py --aws -o cloud_report.json
```

### #91 — CAPTCHA Analysis Tool
```bash
python 91_captcha_analysis/captcha_analyzer.py https://example.com
python 91_captcha_analysis/captcha_analyzer.py http://localhost:8080 --verbose
python 91_captcha_analysis/captcha_analyzer.py https://target.com -o captcha_report.json
```

---

## What Each Tool Finds

### Web Vuln Scanner (#25)
- **XSS** — Reflected XSS via URL params and form inputs
- **SQLi** — Error-based SQL injection, time-based blind hints
- **Path Traversal** — ../../../../etc/passwd style
- **Open Redirect** — Redirect to evil.com via params
- **SSTI** — Server-side template injection ({{7*7}})
- **Missing Headers** — CSP, HSTS, X-Frame-Options

### API Scanner (#44/#76/#83) — OWASP API Top 10
| API# | Risk | What's Tested |
|------|------|---------------|
| API1 | Broken Object Level Auth | IDOR endpoint probing |
| API2 | Broken Auth | Default creds, no-auth data access |
| API3 | Broken Object Prop Level Auth | Mass assignment fields |
| API4 | Unrestricted Resource Consumption | Rate limit testing |
| API5 | Broken Function Level Auth | Dangerous HTTP methods |
| API6 | Unrestricted Access to Sensitive Business Flows | N/A (manual) |
| API7 | Server Side Request Forgery | N/A (manual) |
| API8 | Security Misconfiguration | Headers, method exposure |
| API9 | Improper Inventory Management | Endpoint discovery |
| API10 | Unsafe Consumption of APIs | N/A (manual) |

---

## Dependencies
```
# requirements.txt
boto3>=1.28.0   # optional, for AWS scanning
```
All other tools use Python standard library only.

---

## Next: Batch 4 — Cryptography & Secure Communication
Projects: Caesar Cipher CLI, Steganography Tool, Base64/Hex Encoder,
End-to-End Encrypted Chat (WebSocket), Post-Quantum Encryption,
HSM Emulator (PKCS#11), AES-256 File Transfer, and more.
