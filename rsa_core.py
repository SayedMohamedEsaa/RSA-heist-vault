import hashlib
import hmac
import math
import os
import json
import base64
from dataclasses import dataclass
from typing import Tuple, Optional


# ==============================================================================
# 1. NUMBER THEORY PRIMITIVES (IMPLEMENTED FROM SCRATCH)
# ==============================================================================

def gcd(a: int, b: int) -> int:
    """Compute Greatest Common Divisor using Euclidean algorithm."""
    a, b = abs(a), abs(b)
    while b != 0:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Extended Euclidean Algorithm.
    Returns (g, x, y) such that a*x + b*y = g = gcd(a, b).
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t

    return old_r, old_s, old_t


def mod_inverse(a: int, m: int) -> int:
    """Compute modular inverse a^(-1) mod m using Extended GCD."""
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"Modular inverse does not exist for a={a}, m={m} (gcd={g})")
    return x % m


def mod_pow(base: int, exponent: int, modulus: int) -> int:
    """
    Fast modular exponentiation (square-and-multiply).
    Handles negative exponents via modular inverse.
    """
    if modulus == 1:
        return 0
    if exponent < 0:
        base = mod_inverse(base, modulus)
        exponent = -exponent

    result = 1
    base = base % modulus
    while exponent > 0:
        if exponent & 1:
            result = (result * base) % modulus
        exponent >>= 1
        base = (base * base) % modulus
    return result


def is_probable_prime(n: int, k: int = 40) -> bool:
    """Miller-Rabin probabilistic primality test with k rounds."""
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Write n - 1 as 2^r * d with d odd
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    byte_len = (n.bit_length() + 7) // 8
    for _ in range(k):
        # Cryptographically secure random witness a in [2, n - 2]
        while True:
            a = int.from_bytes(os.urandom(byte_len), "big")
            if 2 <= a <= n - 2:
                break

        x = mod_pow(a, d, n)
        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = mod_pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Generate a cryptographically strong prime of exact bit length `bits`."""
    if bits < 16:
        raise ValueError("Bit size too small for secure prime generation.")
    byte_len = (bits + 7) // 8
    while True:
        candidate = int.from_bytes(os.urandom(byte_len), "big")
        # Ensure top two bits are set so p*q has exact bit length, and force odd
        candidate |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        # Mask excess bits if bits is not a multiple of 8
        candidate &= (1 << bits) - 1
        if is_probable_prime(candidate):
            return candidate


# ==============================================================================
# 2. RSA KEY STRUCTURES & GENERATION (WITH CRT PARAMETERS)
# ==============================================================================

@dataclass
class RSAPublicKey:
    n: int
    e: int

    @property
    def byte_length(self) -> int:
        return (self.n.bit_length() + 7) // 8


@dataclass
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int

    @property
    def byte_length(self) -> int:
        return (self.n.bit_length() + 7) // 8


def generate_rsa_keypair(bits: int = 1024, e: int = 65537) -> Tuple[RSAPublicKey, RSAPrivateKey]:
    """
    Generate an RSA keypair of `bits` modulus size, including CRT parameters.
    """
    half_bits = bits // 2
    while True:
        p = generate_prime(half_bits)
        q = generate_prime(bits - half_bits)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            d = mod_inverse(e, phi)
            # Precompute CRT parameters (Garner's algorithm)
            dp = d % (p - 1)
            dq = d % (q - 1)
            qinv = mod_inverse(q, p)
            pub = RSAPublicKey(n=n, e=e)
            priv = RSAPrivateKey(n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv)
            return pub, priv


# ==============================================================================
# 3. TEXTBOOK RSA & CRT DECRYPTION
# ==============================================================================

def rsa_encrypt_int(m: int, pub: RSAPublicKey) -> int:
    if not (0 <= m < pub.n):
        raise ValueError("Message integer must satisfy 0 <= m < n")
    return mod_pow(m, pub.e, pub.n)


def rsa_decrypt_standard_int(c: int, priv: RSAPrivateKey) -> int:
    """Standard RSA decryption: m = c^d mod n."""
    if not (0 <= c < priv.n):
        raise ValueError("Ciphertext integer must satisfy 0 <= c < n")
    return mod_pow(c, priv.d, priv.n)


def rsa_decrypt_crt_int(c: int, priv: RSAPrivateKey) -> int:
    """
    CRT-accelerated RSA decryption using Garner's formula:
      m1 = c^dp mod p
      m2 = c^dq mod q
      h  = (qinv * (m1 - m2)) mod p
      m  = m2 + h * q
    """
    if not (0 <= c < priv.n):
        raise ValueError("Ciphertext integer must satisfy 0 <= c < n")
    m1 = mod_pow(c % priv.p, priv.dp, priv.p)
    m2 = mod_pow(c % priv.q, priv.dq, priv.q)
    h = (priv.qinv * (m1 - m2)) % priv.p
    return m2 + h * priv.q


# ==============================================================================
# 4. PADDING SCHEMES: OAEP (ENCRYPTION) & PSS (SIGNATURES) [RFC 8017]
# ==============================================================================

def mgf1(seed: bytes, mask_len: int, hash_fn=hashlib.sha256) -> bytes:
    """Mask Generation Function MGF1 (RFC 8017 Appendix B.2.1)."""
    h_len = hash_fn().digest_size
    if mask_len > (1 << 32) * h_len:
        raise ValueError("Mask too long")
    output = bytearray()
    counter = 0
    while len(output) < mask_len:
        c_bytes = counter.to_bytes(4, "big")
        output.extend(hash_fn(seed + c_bytes).digest())
        counter += 1
    return bytes(output[:mask_len])


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def oaep_encrypt(message: bytes, pub: RSAPublicKey, label: bytes = b"") -> bytes:
    """RSAES-OAEP-ENCRYPT using SHA-256."""
    k = pub.byte_length
    h_len = hashlib.sha256().digest_size
    m_len = len(message)

    if m_len > k - 2 * h_len - 2:
        raise ValueError(f"Message too long for OAEP ({m_len} > {k - 2 * h_len - 2})")

    l_hash = hashlib.sha256(label).digest()
    ps = b"\x00" * (k - m_len - 2 * h_len - 2)
    db = l_hash + ps + b"\x01" + message

    seed = os.urandom(h_len)
    db_mask = mgf1(seed, k - h_len - 1)
    masked_db = _xor_bytes(db, db_mask)

    seed_mask = mgf1(masked_db, h_len)
    masked_seed = _xor_bytes(seed, seed_mask)

    em = b"\x00" + masked_seed + masked_db
    m_int = int.from_bytes(em, "big")
    c_int = rsa_encrypt_int(m_int, pub)
    return c_int.to_bytes(k, "big")


def oaep_decrypt(ciphertext: bytes, priv: RSAPrivateKey, label: bytes = b"", use_crt: bool = True) -> bytes:
    """RSAES-OAEP-DECRYPT using SHA-256 and optional CRT acceleration."""
    k = priv.byte_length
    h_len = hashlib.sha256().digest_size

    if len(ciphertext) != k or k < 2 * h_len + 2:
        raise ValueError("Decryption error: invalid ciphertext length.")

    c_int = int.from_bytes(ciphertext, "big")
    m_int = rsa_decrypt_crt_int(c_int, priv) if use_crt else rsa_decrypt_standard_int(c_int, priv)
    em = m_int.to_bytes(k, "big")

    l_hash = hashlib.sha256(label).digest()
    y = em[0]
    masked_seed = em[1 : 1 + h_len]
    masked_db = em[1 + h_len :]

    seed_mask = mgf1(masked_db, h_len)
    seed = _xor_bytes(masked_seed, seed_mask)

    db_mask = mgf1(seed, k - h_len - 1)
    db = _xor_bytes(masked_db, db_mask)

    l_hash_prime = db[:h_len]
    # Constant-time checks to prevent padding oracle leaks
    valid_y = (y == 0)
    valid_hash = hmac.compare_digest(l_hash, l_hash_prime)

    # Locate 0x01 separator after zero padding
    rest = db[h_len:]
    sep_idx = -1
    for i, byte_val in enumerate(rest):
        if byte_val == 0x01:
            sep_idx = i
            break
        elif byte_val != 0x00:
            raise ValueError("Decryption error: invalid OAEP padding structure.")

    if not valid_y or not valid_hash or sep_idx == -1:
        raise ValueError("Decryption error: OAEP verification failed.")

    return rest[sep_idx + 1 :]


def pss_sign(message: bytes, priv: RSAPrivateKey, salt_len: int = 32, use_crt: bool = True) -> bytes:
    """RSASSA-PSS-SIGN using SHA-256."""
    k = priv.byte_length
    em_bits = priv.n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    h_len = hashlib.sha256().digest_size

    if em_len < h_len + salt_len + 2:
        raise ValueError("Encoding error: modulus too short for PSS.")

    m_hash = hashlib.sha256(message).digest()
    salt = os.urandom(salt_len)
    m_prime = b"\x00" * 8 + m_hash + salt
    h = hashlib.sha256(m_prime).digest()

    ps = b"\x00" * (em_len - salt_len - h_len - 2)
    db = ps + b"\x01" + salt
    db_mask = mgf1(h, em_len - h_len - 1)
    masked_db = bytearray(_xor_bytes(db, db_mask))

    # Clear leftmost (8*em_len - em_bits) bits
    unused_bits = 8 * em_len - em_bits
    if unused_bits > 0:
        masked_db[0] &= (0xFF >> unused_bits)

    em = bytes(masked_db) + h + b"\xbc"
    m_int = int.from_bytes(em, "big")
    s_int = rsa_decrypt_crt_int(m_int, priv) if use_crt else rsa_decrypt_standard_int(m_int, priv)
    return s_int.to_bytes(k, "big")


def pss_verify(message: bytes, signature: bytes, pub: RSAPublicKey, salt_len: int = 32) -> bool:
    """RSASSA-PSS-VERIFY using SHA-256."""
    k = pub.byte_length
    if len(signature) != k:
        return False

    em_bits = pub.n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    h_len = hashlib.sha256().digest_size

    if em_len < h_len + salt_len + 2:
        return False

    s_int = int.from_bytes(signature, "big")
    if not (0 <= s_int < pub.n):
        return False

    m_int = rsa_encrypt_int(s_int, pub)
    try:
        em = m_int.to_bytes(em_len, "big")
    except OverflowError:
        return False

    if em[-1] != 0xBC:
        return False

    masked_db = em[: em_len - h_len - 1]
    h = em[em_len - h_len - 1 : -1]

    unused_bits = 8 * em_len - em_bits
    if unused_bits > 0 and (masked_db[0] & ~(0xFF >> unused_bits)) != 0:
        return False

    db_mask = mgf1(h, em_len - h_len - 1)
    db = bytearray(_xor_bytes(masked_db, db_mask))
    if unused_bits > 0:
        db[0] &= (0xFF >> unused_bits)

    zero_len = em_len - h_len - salt_len - 2
    if any(b != 0x00 for b in db[:zero_len]) or db[zero_len] != 0x01:
        return False

    salt = bytes(db[zero_len + 1 :])
    m_hash = hashlib.sha256(message).digest()
    m_prime = b"\x00" * 8 + m_hash + salt
    h_prime = hashlib.sha256(m_prime).digest()

    return hmac.compare_digest(h, h_prime)


# ==============================================================================
# 5. DIGITAL EVIDENCE VAULT (HYBRID ENVELOPE: CONFIDENTIALITY + INTEGRITY + AUTH)
# ==============================================================================

def _stream_xor_cipher(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """Counter-mode SHA-256 stream cipher for arbitrary-length evidence files."""
    out = bytearray(len(data))
    block_idx = 0
    pos = 0
    while pos < len(data):
        keystream = hashlib.sha256(enc_key + nonce + block_idx.to_bytes(8, "big")).digest()
        chunk = data[pos : pos + 32]
        for i, b in enumerate(chunk):
            out[pos + i] = b ^ keystream[i]
        pos += 32
        block_idx += 1
    return bytes(out)


class DigitalEvidenceVault:
    """
    Secure Evidence Packaging System:
      - Confidentiality: Random 256-bit session key wrapped with Investigator's RSA-OAEP public key.
      - Integrity: HMAC-SHA256 authentication tag over metadata + ciphertext.
      - Authentication: Journalist's RSA-PSS digital signature over package transcript.
    """

    @staticmethod
    def seal_evidence(
        evidence_bytes: bytes,
        filename: str,
        journalist_priv: RSAPrivateKey,
        investigator_pub: RSAPublicKey,
    ) -> dict:
        # 1. Generate ephemeral session key & nonce
        master_secret = os.urandom(32)
        enc_key = hashlib.sha256(b"ENC" + master_secret).digest()
        mac_key = hashlib.sha256(b"MAC" + master_secret).digest()
        nonce = os.urandom(16)

        # 2. Encrypt arbitrary-length evidence payload
        encrypted_payload = _stream_xor_cipher(evidence_bytes, enc_key, nonce)

        # 3. Wrap session key using Recipient's RSA Public Key with OAEP
        wrapped_key = oaep_encrypt(master_secret, investigator_pub, label=filename.encode("utf-8"))

        # 4. Compute HMAC-SHA256 integrity tag
        transcript = filename.encode("utf-8") + nonce + wrapped_key + encrypted_payload
        mac_tag = hmac.new(mac_key, transcript, hashlib.sha256).digest()

        # 5. Sign full authenticated transcript with Journalist's Private Key (RSA-PSS)
        signature = pss_sign(transcript + mac_tag, journalist_priv)

        return {
            "filename": filename,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
            "ciphertext": base64.b64encode(encrypted_payload).decode("ascii"),
            "mac_tag": base64.b64encode(mac_tag).decode("ascii"),
            "signature": base64.b64encode(signature).decode("ascii"),
        }

    @staticmethod
    def open_evidence(
        package: dict,
        investigator_priv: RSAPrivateKey,
        journalist_pub: RSAPublicKey,
        use_crt: bool = True,
    ) -> bytes:
        filename = package["filename"]
        nonce = base64.b64decode(package["nonce"])
        wrapped_key = base64.b64decode(package["wrapped_key"])
        encrypted_payload = base64.b64decode(package["ciphertext"])
        mac_tag = base64.b64decode(package["mac_tag"])
        signature = base64.b64decode(package["signature"])

        transcript = filename.encode("utf-8") + nonce + wrapped_key + encrypted_payload

        # 1. Verify Journalist's RSA-PSS Digital Signature (Authentication & Non-repudiation)
        if not pss_verify(transcript + mac_tag, signature, journalist_pub):
            raise SecurityError("AUTHENTICATION FAILED: Invalid RSA-PSS signature or tampered package!")

        # 2. Unwrap session key via RSA-OAEP (Confidentiality)
        try:
            master_secret = oaep_decrypt(
                wrapped_key, investigator_priv, label=filename.encode("utf-8"), use_crt=use_crt
            )
        except ValueError as exc:
            raise SecurityError(f"DECRYPTION FAILED: {exc}") from exc

        # 3. Verify HMAC-SHA256 integrity tag
        enc_key = hashlib.sha256(b"ENC" + master_secret).digest()
        mac_key = hashlib.sha256(b"MAC" + master_secret).digest()
        expected_mac = hmac.new(mac_key, transcript, hashlib.sha256).digest()
        if not hmac.compare_digest(mac_tag, expected_mac):
            raise SecurityError("INTEGRITY FAILED: Evidence ciphertext was modified in transit!")

        # 4. Decrypt evidence payload
        return _stream_xor_cipher(encrypted_payload, enc_key, nonce)


class SecurityError(Exception):
    """Raised when signature verification, OAEP padding, or MAC integrity fails."""