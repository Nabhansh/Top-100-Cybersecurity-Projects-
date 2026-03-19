# Batch 5 — Authentication & Access Control
## 100 Cybersecurity Projects | Real-World Deployment Suite

---

## Projects in This Batch (Single Suite File)

| # | Project | Class/Function | Description |
|---|---------|----------------|-------------|
| 08 | Hash Cracker | `HashCracker` | MD5/SHA1/SHA256/NTLM, dictionary + brute force |
| 24 | JWT Analyzer | `JWTAnalyzer` | alg:none bypass, weak secret crack, expiry checks |
| 29 | API Rate Limiter | `RateLimiter` | Token bucket algorithm, per-IP throttling |
| 34 | Password Auditor | `PasswordAuditor` | Entropy scoring, policy enforcement, breach check |
| 61 | Password Manager | `PasswordManager` | AES-XOR encrypted vault, PBKDF2 key derivation |
| 75 | Password Strength Meter | `PasswordStrength` | Real-time strength scoring, common pattern detection |
| 78 | TOTP 2FA | `TOTPGenerator` | RFC 6238 compliant, QR code URL generation |
| 84 | Blockchain Auth | `BlockchainAuth` | DH-based auth chain, tamper detection |
| 93 | Secure Voting System | `SecureVoting` | Blind token voting, anonymized ballots |
| 98 | Digital Signature | `DigitalSigner` | HMAC-SHA256 sign/verify, non-repudiation |

---

## Usage

```bash
# Run full demo of all tools
python batch5_auth_suite.py --demo

# Individual tool demos
python batch5_auth_suite.py --hash-crack --hash 5f4dcc3b5aa765d61d8327deb882cf99
python batch5_auth_suite.py --jwt-analyze eyJhbGc...
python batch5_auth_suite.py --password-check "MyP@ssw0rd123"
python batch5_auth_suite.py --totp-setup myaccount@example.com
python batch5_auth_suite.py --vault-init --vault mypass.db
python batch5_auth_suite.py --vote-setup "Best Language" "Python" "Go" "Rust"
```

---

## Dependencies
All stdlib — no pip installs required.
