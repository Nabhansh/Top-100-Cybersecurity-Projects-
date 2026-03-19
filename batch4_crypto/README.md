# Batch 4 — Cryptography & Secure Communication
## 100 Cybersecurity Projects | Real-World Deployment Suite

---

## Projects in This Batch

| # | Project | File | Description |
|---|---------|------|-------------|
| 03 | Caesar Cipher CLI | `03_caesar_cipher/caesar_cipher.py` | Caesar, ROT13, Vigenère, brute-force, frequency analysis |
| 09 | Steganography Tool | `09_steganography/stego.py` | LSB PNG steganography with XOR encryption |
| 16 | Base64/Hex Encoder + File Encryption | `16_base64_hex/crypto_utils.py` | Base64/Hex/Binary encode, AES-256-CTR file encryption, key mgmt |
| 26 | E2E Encrypted Chat | `26_e2e_chat/secure_comms.py` | DH key exchange, E2E chat, post-quantum hybrid, HSM emulator |

*Projects 50, 57, 63, 80, 95 are merged into 16 and 26 for maximum coverage.*

---

## Usage

### #03 — Caesar Cipher
```bash
python 03_caesar_cipher/caesar_cipher.py encrypt "Hello World" --shift 13
python 03_caesar_cipher/caesar_cipher.py brute "Khoor Zruog"
python 03_caesar_cipher/caesar_cipher.py vigenere "Secret" --key "KEY"
```

### #09 — Steganography
```bash
python 09_steganography/stego.py hide input.png output.png "secret message"
python 09_steganography/stego.py reveal output.png
python 09_steganography/stego.py hide input.png out.png "msg" --key mypassword
```

### #16 — Crypto Utils (Base64, AES-256, Key Management)
```bash
python 16_base64_hex/crypto_utils.py encode "Hello" --format base64
python 16_base64_hex/crypto_utils.py encrypt secret.txt encrypted.bin --password mypassword
python 16_base64_hex/crypto_utils.py decrypt encrypted.bin decrypted.txt --password mypassword
python 16_base64_hex/crypto_utils.py keygen --output my_key.json
```

### #26 — E2E Chat + DH + Post-Quantum + HSM
```bash
# Server
python 26_e2e_chat/secure_comms.py server --port 9999
# Client
python 26_e2e_chat/secure_comms.py client --host 127.0.0.1 --port 9999
# HSM demo
python 26_e2e_chat/secure_comms.py hsm
# Post-quantum demo
python 26_e2e_chat/secure_comms.py pq-demo
```

---

## Dependencies
All stdlib — no pip installs required.
