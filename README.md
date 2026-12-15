# 🛡️ The RSA Heist: Digital Evidence Vault

> **Protect. Verify. Investigate.**  
> A pure-Python cryptographic evidence vault and ethical-hacking exploit lab built from first principles for a **Number Theory & Cryptography** course.

🌐 **Live Interactive App:** [Launch Digital Evidence Vault](https://rsa-heist-vault-nerzgqqteccqvumfgmxub3.streamlit.app/)

---

## 📖 Project Overview

An investigative journalist has collected sensitive digital evidence of a cybercrime and must transmit it securely to an investigator. This project implements a complete **Digital Evidence Vault** guaranteeing:
- **Confidentiality:** Ephemeral 256-bit session keys wrapped using **RFC 8017 RSAES-OAEP (SHA-256)**.
- **Integrity:** **HMAC-SHA256** authentication tags detecting any single-bit modification.
- **Authentication & Non-Repudiation:** **RSASSA-PSS (SHA-256)** digital signatures verifying the sender's identity.
- **Performance Optimization:** **Chinese Remainder Theorem (CRT)** decryption using Garner's formula (~3.5x speedup over standard modular exponentiation).

After building the secure vault, the project shifts perspective to **ethical hacking**, demonstrating three classic RSA vulnerabilities on deliberately weak configurations alongside their mathematical mitigations.

---

## ✨ Key Features

1. **Number Theory Primitives (Implemented from Scratch):**
   - Euclidean `gcd` & Extended Euclidean Algorithm (`extended_gcd`)
   - Modular Multiplicative Inverse (`mod_inverse`)
   - Fast Square-and-Multiply Modular Exponentiation (`mod_pow`)
   - Probabilistic Miller-Rabin Primality Testing (`is_probable_prime`) & Cryptographic Prime Generation
2. **Interactive Web Frontend (`app.py`):**
   - Live Hosted App: https://rsa-heist-vault-nerzgqqteccqvumfgmxub3.streamlit.app/
   - Seal & sign confidential text notes or uploaded files (TXT, PDF, PNG, CSV, ZIP, etc.).
   - Verify signatures, inspect tamper detection alerts, and download decrypted files.
   - Live CRT vs. Standard RSA decryption speed benchmark.
3. **The RSA Heist — Exploit Lab (`attacks.py`):**
   - **Challenge 1 — Common Modulus Attack:** Plaintext recovery via Bézout's identity when $\gcd(e_1, e_2) = 1$ under a shared modulus $n$.
   - **Challenge 2 — Small Public Exponent Attack ($e = 3$):** Exact integer cube-root recovery on unpadded short messages where $m^3 < n$.
   - **Challenge 3 — Wiener's Attack:** Private exponent $d$ and prime factor $(p, q)$ recovery via continued fraction convergents of $e/n$ when $d < \frac{1}{3}n^{1/4}$.

---

## 🗂️ Repository Structure

```text
├── app.py              # Interactive Streamlit web dashboard (Vault, CRT Lab, Attacks Lab)
├── rsa_core.py         # Pure-Python number theory, RSA, CRT, OAEP, PSS, and Vault logic
├── attacks.py          # Demonstrations of Common Modulus, Small e, and Wiener's Attack
├── test_vault.py       # Automated unit tests, tamper-detection checks, and CRT benchmark
├── run_all.py          # One-command runner executing tests, attacks, and the web app
└── requirements.txt    # Python dependencies (Streamlit)
