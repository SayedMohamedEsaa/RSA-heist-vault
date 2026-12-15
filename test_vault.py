import time
import unittest
from rsa_core import (
    gcd,
    extended_gcd,
    mod_inverse,
    mod_pow,
    is_probable_prime,
    generate_rsa_keypair,
    rsa_encrypt_int,
    rsa_decrypt_standard_int,
    rsa_decrypt_crt_int,
    oaep_encrypt,
    oaep_decrypt,
    pss_sign,
    pss_verify,
    DigitalEvidenceVault,
    SecurityError,
)


class TestRSAHeistVault(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        print("Generating 1024-bit RSA keypairs for Journalist and Investigator...")
        cls.journalist_pub, cls.journalist_priv = generate_rsa_keypair(bits=1024)
        cls.investigator_pub, cls.investigator_priv = generate_rsa_keypair(bits=1024)

    def test_01_number_theory_primitives(self):
        self.assertEqual(gcd(48, 180), 12)
        g, x, y = extended_gcd(240, 46)
        self.assertEqual(g, 2)
        self.assertEqual(240 * x + 46 * y, g)
        inv = mod_inverse(17, 3120)
        self.assertEqual((17 * inv) % 3120, 1)
        self.assertEqual(mod_pow(4, 13, 497), 445)
        self.assertTrue(is_probable_prime(104729))
        self.assertFalse(is_probable_prime(104730))

    def test_02_crt_matches_standard_and_accelerates(self):
        """Verify CRT decryption matches standard decryption identically and benchmarks speedup."""
        trials = 40
        ciphertexts = [
            rsa_encrypt_int(123456789 + i * 99991, self.investigator_pub) for i in range(trials)
        ]

        t0 = time.perf_counter()
        std_results = [rsa_decrypt_standard_int(c, self.investigator_priv) for c in ciphertexts]
        std_time = time.perf_counter() - t0

        t1 = time.perf_counter()
        crt_results = [rsa_decrypt_crt_int(c, self.investigator_priv) for c in ciphertexts]
        crt_time = time.perf_counter() - t1

        self.assertEqual(std_results, crt_results)
        speedup = std_time / crt_time if crt_time > 0 else 0
        print(
            f"\n[CRT Benchmark - {trials} decryptions @ 1024-bit] "
            f"Standard: {std_time*1000:.2f} ms | CRT: {crt_time*1000:.2f} ms | Speedup: {speedup:.2f}x"
        )

    def test_03_oaep_randomized_padding(self):
        """Ensure identical plaintexts produce distinct ciphertexts (semantic security)."""
        msg = b"Top Secret Coordinates: 30.0444 N, 31.2357 E"
        c1 = oaep_encrypt(msg, self.investigator_pub)
        c2 = oaep_encrypt(msg, self.investigator_pub)
        self.assertNotEqual(c1, c2)
        self.assertEqual(oaep_decrypt(c1, self.investigator_priv), msg)
        self.assertEqual(oaep_decrypt(c2, self.investigator_priv), msg)

    def test_04_pss_signature_and_tamper_detection(self):
        evidence = b"Ledger transfer #8812: $4,200,000 routed to offshore shell account."
        sig = pss_sign(evidence, self.journalist_priv)
        self.assertTrue(pss_verify(evidence, sig, self.journalist_pub))

        # Tamper with message
        tampered_evidence = evidence.replace(b"$4,200,000", b"$4,200")
        self.assertFalse(pss_verify(tampered_evidence, sig, self.journalist_pub))

        # Tamper with signature byte
        bad_sig = bytearray(sig)
        bad_sig[10] ^= 0xFF
        self.assertFalse(pss_verify(evidence, bytes(bad_sig), self.journalist_pub))

        # Wrong sender public key (impersonation check)
        self.assertFalse(pss_verify(evidence, sig, self.investigator_pub))

    def test_05_vault_end_to_end_and_tamper_checks(self):
        secret_file = b"CYBERCRIME_DOSSIER_2026: Full server access logs and whistleblower memo."
        pkg = DigitalEvidenceVault.seal_evidence(
            evidence_bytes=secret_file,
            filename="dossier_2026.txt",
            journalist_priv=self.journalist_priv,
            investigator_pub=self.investigator_pub,
        )

        # Valid opening by investigator
        recovered = DigitalEvidenceVault.open_evidence(
            pkg, self.investigator_priv, self.journalist_pub, use_crt=True
        )
        self.assertEqual(recovered, secret_file)

        # Unauthorized recipient cannot open
        with self.assertRaises(SecurityError):
            DigitalEvidenceVault.open_evidence(pkg, self.journalist_priv, self.journalist_pub)

        # Tampered ciphertext rejected
        tampered_pkg = dict(pkg)
        raw_ct = bytearray(tampered_pkg["ciphertext"].encode("ascii"))
        raw_ct[4] = ord("A") if raw_ct[4] != ord("A") else ord("B")
        tampered_pkg["ciphertext"] = raw_ct.decode("ascii")
        with self.assertRaises(SecurityError):
            DigitalEvidenceVault.open_evidence(tampered_pkg, self.investigator_priv, self.journalist_pub)


if __name__ == "__main__":
    unittest.main(verbosity=2)