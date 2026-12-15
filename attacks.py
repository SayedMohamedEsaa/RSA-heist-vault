import math
from typing import Tuple, List, Optional
from rsa_core import (
    gcd,
    extended_gcd,
    mod_pow,
    mod_inverse,
    generate_prime,
    RSAPublicKey,
    RSAPrivateKey,
    rsa_encrypt_int,
)


# ==============================================================================
# CHALLENGE 1: COMMON MODULUS ATTACK
# ==============================================================================

def common_modulus_attack(c1: int, c2: int, e1: int, e2: int, n: int) -> int:
    """
    Recover plaintext m when the same message m is encrypted under the same
    modulus n using two coprime public exponents e1 and e2 (gcd(e1, e2) = 1).
    """
    g, a, b = extended_gcd(e1, e2)
    if g != 1:
        raise ValueError(f"Attack requires gcd(e1, e2) == 1, got {g}")

    # Compute c1^a * c2^b mod n (mod_pow natively handles negative exponents via mod_inverse)
    part1 = mod_pow(c1, a, n)
    part2 = mod_pow(c2, b, n)
    return (part1 * part2) % n


def demo_common_modulus():
    print("=" * 72)
    print("CHALLENGE 1: COMMON MODULUS ATTACK")
    print("=" * 72)
    p = generate_prime(256)
    q = generate_prime(256)
    n = p * q
    phi = (p - 1) * (q - 1)

    e1 = 17
    e2 = 65537
    assert gcd(e1, phi) == 1 and gcd(e2, phi) == 1 and gcd(e1, e2) == 1

    pub1 = RSAPublicKey(n=n, e=e1)
    pub2 = RSAPublicKey(n=n, e=e2)

    secret_msg = b"EVIDENCE_KEY_9941_ALPHA"
    m = int.from_bytes(secret_msg, "big")

    c1 = rsa_encrypt_int(m, pub1)
    c2 = rsa_encrypt_int(m, pub2)

    recovered_m = common_modulus_attack(c1, c2, e1, e2, n)
    recovered_bytes = recovered_m.to_bytes((recovered_m.bit_length() + 7) // 8, "big")

    print(f"Shared Modulus n (bits): {n.bit_length()}")
    print(f"Public Exponents:        e1={e1}, e2={e2}, gcd(e1, e2)={gcd(e1, e2)}")
    print(f"Original Message:        {secret_msg.decode()}")
    print(f"Recovered Plaintext:     {recovered_bytes.decode()}")
    assert recovered_bytes == secret_msg
    print("[SUCCESS] Plaintext recovered without factoring n!\n")


# ==============================================================================
# CHALLENGE 2: SMALL PUBLIC EXPONENT ATTACK (e = 3, UN-PADDED)
# ==============================================================================

def integer_nth_root(y: int, n: int) -> int:
    """Exact integer n-th root floor(y^(1/n)) using binary search."""
    if y < 0:
        raise ValueError("Cannot take even root of negative integer")
    if y in (0, 1):
        return y
    low, high = 1, 1 << ((y.bit_length() + n - 1) // n)
    while low <= high:
        mid = (low + high) // 2
        p = mid ** n
        if p == y:
            return mid
        elif p < y:
            low = mid + 1
        else:
            high = mid - 1
    return high


def small_exponent_attack(c: int, e: int) -> int:
    """
    When m^e < n and no padding is used, c = m^e mod n = m^e over the integers.
    Taking the exact integer e-th root recovers m directly.
    """
    m_candidate = integer_nth_root(c, e)
    if m_candidate ** e != c:
        raise ValueError("c is not a perfect e-th power (m^e >= n or message was padded).")
    return m_candidate


def demo_small_exponent():
    print("=" * 72)
    print("CHALLENGE 2: SMALL PUBLIC EXPONENT ATTACK (e = 3, NO PADDING)")
    print("=" * 72)
    p = generate_prime(512)
    q = generate_prime(512)
    n = p * q
    e = 3
    while gcd(e, (p - 1) * (q - 1)) != 1:
        p = generate_prime(512)
        q = generate_prime(512)
        n = p * q

    pub = RSAPublicKey(n=n, e=e)
    short_secret = b"PIN: 482910"
    m = int.from_bytes(short_secret, "big")
    assert m ** 3 < n, "m^3 must be less than n for direct cube root attack"

    c = rsa_encrypt_int(m, pub)
    recovered_m = small_exponent_attack(c, e)
    recovered_bytes = recovered_m.to_bytes((recovered_m.bit_length() + 7) // 8, "big")

    print(f"Modulus size:        {n.bit_length()} bits | Message size: {m.bit_length()} bits")
    print(f"Condition m^3 < n:   {m**3 < n}")
    print(f"Original Message:    {short_secret.decode()}")
    print(f"Recovered Plaintext: {recovered_bytes.decode()}")
    assert recovered_bytes == short_secret
    print("[SUCCESS] Unpadded message recovered via exact cube root!\n")


# ==============================================================================
# CHALLENGE 3: WIENER'S ATTACK (SMALL PRIVATE EXPONENT d)
# ==============================================================================

def continued_fraction(numerator: int, denominator: int) -> List[int]:
    """Compute continued fraction expansion [a0; a1, a2, ...] of numerator/denominator."""
    cf = []
    while denominator != 0:
        q = numerator // denominator
        cf.append(q)
        numerator, denominator = denominator, numerator - q * denominator
    return cf


def convergents(cf: List[int]) -> List[Tuple[int, int]]:
    """Generate convergents (k_i, d_i) from continued fraction coefficients."""
    convs = []
    h_prev2, h_prev1 = 0, 1
    k_prev2, k_prev1 = 1, 0
    for a in cf:
        h = a * h_prev1 + h_prev2
        k = a * k_prev1 + k_prev2
        convs.append((h, k))
        h_prev2, h_prev1 = h_prev1, h
        k_prev2, k_prev1 = k_prev1, k
    return convs


def is_perfect_square(n: int) -> Optional[int]:
    if n < 0:
        return None
    root = math.isqrt(n)
    return root if root * root == n else None


def wieners_attack(e: int, n: int) -> Tuple[int, int, int]:
    """
    Recover private key d (and prime factors p, q) from public key (e, n)
    when d < (1/3) * n^(1/4).
    """
    cf = continued_fraction(e, n)
    for k, d in convergents(cf):
        if k == 0 or d % 2 == 0:
            continue
        # Check if (e*d - 1) is divisible by k
        if (e * d - 1) % k != 0:
            continue
        phi_candidate = (e * d - 1) // k
        # Solve x^2 - (n - phi + 1)x + n = 0
        b = n - phi_candidate + 1
        discriminant = b * b - 4 * n
        sqrt_disc = is_perfect_square(discriminant)
        if sqrt_disc is not None:
            if (b + sqrt_disc) % 2 == 0:
                p = (b + sqrt_disc) // 2
                q = (b - sqrt_disc) // 2
                if p * q == n:
                    return d, p, q
    raise ValueError("Wiener's attack failed: d is likely larger than (1/3)*n^(1/4).")


def generate_wiener_vulnerable_key(bits: int = 512) -> Tuple[RSAPublicKey, RSAPrivateKey]:
    """Construct an educational RSA key where d < (1/3)*n^(1/4) and e = d^(-1) mod phi(n)."""
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if q < p < 2 * q:
            n = p * q
            phi = (p - 1) * (q - 1)
            # Pick a small odd d < n^(1/4) / 3
            max_d = math.isqrt(math.isqrt(n)) // 3
            if max_d < 16:
                continue
            d = generate_prime(max_d.bit_length() - 1) | 1
            if d < max_d and gcd(d, phi) == 1:
                e = mod_inverse(d, phi)
                dp = d % (p - 1)
                dq = d % (q - 1)
                qinv = mod_inverse(q, p)
                return RSAPublicKey(n=n, e=e), RSAPrivateKey(
                    n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv
                )


def demo_wieners_attack():
    print("=" * 72)
    print("CHALLENGE 3: WIENER'S ATTACK (SMALL PRIVATE EXPONENT d)")
    print("=" * 72)
    pub, priv = generate_wiener_vulnerable_key(bits=512)
    bound = math.isqrt(math.isqrt(pub.n)) // 3

    recovered_d, recovered_p, recovered_q = wieners_attack(pub.e, pub.n)

    print(f"Modulus n (bits):    {pub.n.bit_length()}")
    print(f"Wiener Bound:        {bound} ({bound.bit_length()} bits)")
    print(f"Actual Private d:    {priv.d} ({priv.d.bit_length()} bits)")
    print(f"Recovered Private d: {recovered_d}")
    print(f"Factored p * q == n: {recovered_p * recovered_q == pub.n}")
    assert recovered_d == priv.d
    print("[SUCCESS] Full private key d and prime factors (p, q) recovered from (e, n)!\n")


if __name__ == "__main__":
    demo_common_modulus()
    demo_small_exponent()
    demo_wieners_attack()