"""Tests for FIPS 203/204 PQC readiness, honest probing, HKDF-SHA384 combiner, and dual signing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import pqc_readiness as pqc


class _MockMLDSA87Provider:
    """Deterministic mock ML-DSA-87 provider for testing dual-signing plumbing."""

    name = "mock-mldsa87-test-provider"
    is_fips_validated = False

    def __init__(self, *, available: bool = True) -> None:
        self._available = available

    @staticmethod
    def keypair(seed: bytes = b"test-mldsa87-seed") -> tuple[bytes, bytes]:
        pk_tag = hashlib.sha384(b"pk:" + seed).digest()
        sk_tag = hashlib.sha384(b"sk:" + seed).digest()
        pk = (pk_tag * ((pqc.ML_DSA_87_SPEC.public_key_bytes // len(pk_tag)) + 1))[
            : pqc.ML_DSA_87_SPEC.public_key_bytes
        ]
        # Embed pk_tag in sk prefix so verify can bind pk <-> sk deterministically in tests
        sk_body = pk_tag + sk_tag
        sk = (sk_body * ((pqc.ML_DSA_87_SPEC.secret_key_bytes // len(sk_body)) + 1))[
            : pqc.ML_DSA_87_SPEC.secret_key_bytes
        ]
        return pk, sk

    def is_available(self) -> bool:
        return self._available

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        pqc.validate_ml_dsa_87_artifact("sk", secret_key)
        pk_tag = secret_key[:48]
        mac = hmac.new(pk_tag, message, hashlib.sha384).digest()
        sig = (mac * ((pqc.ML_DSA_87_SPEC.signature_bytes // len(mac)) + 1))[
            : pqc.ML_DSA_87_SPEC.signature_bytes
        ]
        return sig

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        pqc.validate_ml_dsa_87_artifact("pk", public_key)
        pqc.validate_ml_dsa_87_artifact("sig", signature)
        pk_tag = public_key[:48]
        mac = hmac.new(pk_tag, message, hashlib.sha384).digest()
        expected = (mac * ((pqc.ML_DSA_87_SPEC.signature_bytes // len(mac)) + 1))[
            : pqc.ML_DSA_87_SPEC.signature_bytes
        ]
        return hmac.compare_digest(signature, expected)


class PQCBackendProbeTests(unittest.TestCase):
    def test_host_probe_honest_reporting(self):
        probe = pqc.probe_pqc_backends()
        self.assertIn("oqs", probe)
        self.assertIn("pqcrypto", probe)
        self.assertIn("openssl", probe)
        self.assertIn("cryptography", probe)

        crypto = probe["cryptography"]
        self.assertTrue(crypto["available"])
        self.assertTrue(crypto["ed25519"])
        self.assertTrue(crypto["x25519"])
        self.assertTrue(crypto["hkdf_sha384"])
        self.assertTrue(probe["classical_hybrid_primitives_ready"])

        # Never claim FIPS 203/204 runtime unless an actual backend supports them
        expected_kem = bool(
            probe["oqs"]["ml_kem_1024"]
            or probe["pqcrypto"]["ml_kem_1024"]
            or probe["openssl"]["ml_kem_1024"]
        )
        expected_dsa = bool(
            probe["oqs"]["ml_dsa_87"]
            or probe["pqcrypto"]["ml_dsa_87"]
            or probe["openssl"]["ml_dsa_87"]
        )
        self.assertEqual(probe["fips_203_ml_kem_1024_runtime"], expected_kem)
        self.assertEqual(probe["fips_204_ml_dsa_87_runtime"], expected_dsa)
        if not expected_kem and not expected_dsa:
            self.assertEqual(probe["security_status"], pqc.PROBE_STATUS_CLASSICAL_ONLY)

    def test_probe_handles_oqs_system_exit_and_openssl_regex(self):
        def _fake_find_spec(name: str):
            return object() if name in ("oqs", "pqcrypto") else None

        def _fake_import_module(name: str, package=None):
            if name == "oqs":
                raise SystemExit(1)
            raise ImportError(name)

        with (
            patch.object(pqc.shutil, "which", return_value="/usr/bin/openssl"),
            patch.object(pqc.importlib.util, "find_spec", side_effect=_fake_find_spec),
            patch.object(pqc.importlib, "import_module", side_effect=_fake_import_module),
            patch.object(
                pqc,
                "_run_openssl_query",
                side_effect=[
                    (True, "OpenSSL 3.5.0"),
                    (True, "ML-KEM-1024\n"),
                    (True, "ML-DSA-87\n"),
                ],
            ),
        ):
            probe = pqc.probe_pqc_backends()
        self.assertFalse(probe["oqs"]["available"])
        self.assertEqual(probe["oqs"]["reason"], "import_failed:SystemExit")
        self.assertTrue(probe["openssl"]["ml_kem_1024"])
        self.assertTrue(probe["openssl"]["ml_dsa_87"])
        self.assertTrue(probe["fips_203_ml_kem_1024_runtime"])
        self.assertTrue(probe["fips_204_ml_dsa_87_runtime"])
        self.assertEqual(probe["security_status"], pqc.PROBE_STATUS_RUNTIME_AVAILABLE)


class FIPSParameterSpecTests(unittest.TestCase):
    def test_canonical_fips_203_and_204_constants(self):
        self.assertEqual(pqc.ML_KEM_1024_SPEC.encapsulation_key_bytes, 1568)
        self.assertEqual(pqc.ML_KEM_1024_SPEC.decapsulation_key_bytes, 3168)
        self.assertEqual(pqc.ML_KEM_1024_SPEC.ciphertext_bytes, 1568)
        self.assertEqual(pqc.ML_KEM_1024_SPEC.shared_secret_bytes, 32)

        self.assertEqual(pqc.ML_DSA_87_SPEC.public_key_bytes, 2592)
        self.assertEqual(pqc.ML_DSA_87_SPEC.secret_key_bytes, 4896)
        self.assertEqual(pqc.ML_DSA_87_SPEC.signature_bytes, 4627)

    def test_strict_validators_accept_exact_and_reject_invalid(self):
        self.assertEqual(len(pqc.validate_ml_kem_1024_artifact("ek", b"\x01" * 1568)), 1568)
        self.assertEqual(len(pqc.validate_ml_kem_1024_artifact("dk", b"\x02" * 3168)), 3168)
        self.assertEqual(len(pqc.validate_ml_kem_1024_artifact("ct", b"\x03" * 1568)), 1568)
        self.assertEqual(len(pqc.validate_ml_kem_1024_artifact("ss", b"\x04" * 32)), 32)

        self.assertEqual(len(pqc.validate_ml_dsa_87_artifact("pk", b"\x05" * 2592)), 2592)
        self.assertEqual(len(pqc.validate_ml_dsa_87_artifact("sk", b"\x06" * 4896)), 4896)
        self.assertEqual(len(pqc.validate_ml_dsa_87_artifact("sig", b"\x07" * 4627)), 4627)

        # Off-by-one and all-zero rejection
        for kind, valid_len in (("ek", 1568), ("dk", 3168), ("ct", 1568), ("ss", 32)):
            with self.assertRaises(pqc.PQCValidationError):
                pqc.validate_ml_kem_1024_artifact(kind, b"\x01" * (valid_len - 1))
            with self.assertRaises(pqc.PQCValidationError):
                pqc.validate_ml_kem_1024_artifact(kind, b"\x00" * valid_len)

        for kind, valid_len in (("pk", 2592), ("sk", 4896), ("sig", 4627)):
            with self.assertRaises(pqc.PQCValidationError):
                pqc.validate_ml_dsa_87_artifact(kind, b"\x01" * (valid_len + 1))
            with self.assertRaises(pqc.PQCValidationError):
                pqc.validate_ml_dsa_87_artifact(kind, b"\x00" * valid_len)

        # Downgrade algorithm names rejected
        with self.assertRaises(pqc.PQCAlgorithmDowngradeError):
            pqc.validate_ml_kem_1024_artifact("ek", b"\x01" * 1568, algorithm="ML-KEM-768")
        with self.assertRaises(pqc.PQCAlgorithmDowngradeError):
            pqc.validate_ml_dsa_87_artifact("sig", b"\x01" * 4627, algorithm="ML-DSA-44")


class HybridTranscriptAndCombinerTests(unittest.TestCase):
    def setUp(self) -> None:
        alice = X25519PrivateKey.generate()
        bob = X25519PrivateKey.generate()
        self.cl_pk = alice.public_key().public_bytes_raw()
        self.cl_ss = alice.exchange(bob.public_key())
        self.pq_ek = b"\x11" * 1568
        self.pq_ct = b"\x22" * 1568
        self.pq_ss = b"\x33" * 32

    def test_transcript_binding_and_hkdf_sha384_combiner(self):
        tr1 = pqc.build_hybrid_transcript(
            classical_public_key=self.cl_pk,
            pq_encapsulation_key=self.pq_ek,
            pq_ciphertext=self.pq_ct,
            context=b"session-1",
        )
        tr2 = pqc.build_hybrid_transcript(
            classical_public_key=self.cl_pk,
            pq_encapsulation_key=self.pq_ek,
            pq_ciphertext=self.pq_ct,
            context=b"session-2",
        )
        self.assertEqual(len(tr1), 48)
        self.assertNotEqual(tr1, tr2)

        k1 = pqc.combine_hybrid_shared_secret(
            classical_secret=self.cl_ss,
            pq_secret=self.pq_ss,
            transcript_hash=tr1,
        )
        k1_repeat = pqc.combine_hybrid_shared_secret(
            classical_secret=self.cl_ss,
            pq_secret=self.pq_ss,
            transcript_hash=tr1,
        )
        k2 = pqc.combine_hybrid_shared_secret(
            classical_secret=self.cl_ss,
            pq_secret=self.pq_ss,
            transcript_hash=tr2,
        )
        k_diff_domain = pqc.combine_hybrid_shared_secret(
            classical_secret=self.cl_ss,
            pq_secret=self.pq_ss,
            transcript_hash=tr1,
            domain="other-domain-v1",
        )
        self.assertEqual(len(k1), 32)
        self.assertEqual(k1, k1_repeat)
        self.assertNotEqual(k1, k2)
        self.assertNotEqual(k1, k_diff_domain)

    def test_combiner_rejects_empty_all_zero_and_downgrades(self):
        tr = pqc.build_hybrid_transcript(
            classical_public_key=self.cl_pk,
            pq_encapsulation_key=self.pq_ek,
            pq_ciphertext=self.pq_ct,
        )
        with self.assertRaises(pqc.PQCValidationError):
            pqc.combine_hybrid_shared_secret(
                classical_secret=b"", pq_secret=self.pq_ss, transcript_hash=tr
            )
        with self.assertRaises(pqc.PQCValidationError):
            pqc.combine_hybrid_shared_secret(
                classical_secret=b"\x00" * 32, pq_secret=self.pq_ss, transcript_hash=tr
            )
        with self.assertRaises(pqc.PQCValidationError):
            pqc.combine_hybrid_shared_secret(
                classical_secret=self.cl_ss, pq_secret=b"", transcript_hash=tr
            )
        with self.assertRaises(pqc.PQCValidationError):
            pqc.combine_hybrid_shared_secret(
                classical_secret=self.cl_ss, pq_secret=b"\x00" * 32, transcript_hash=tr
            )
        with self.assertRaises(pqc.PQCAlgorithmDowngradeError):
            pqc.combine_hybrid_shared_secret(
                classical_secret=self.cl_ss,
                pq_secret=self.pq_ss,
                transcript_hash=tr,
                hybrid_mode=False,
            )
        with self.assertRaises(pqc.PQCAlgorithmDowngradeError):
            pqc.combine_hybrid_shared_secret(
                classical_secret=self.cl_ss,
                pq_secret=self.pq_ss,
                transcript_hash=tr,
                pq_algorithm="X25519-only",
            )


class DualSigningReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ed_sk = Ed25519PrivateKey.generate()
        self.ed_pk = self.ed_sk.public_key()
        self.provider = _MockMLDSA87Provider()
        self.pq_pk, self.pq_sk = _MockMLDSA87Provider.keypair()
        self.msg = b"citadel-pqc-dual-readiness-payload"

    def test_sign_fails_closed_when_pq_required_and_backend_absent(self):
        with self.assertRaises(pqc.PQCBackendUnavailableError):
            pqc.sign_dual_readiness(self.msg, ed25519_private_key=self.ed_sk, require_pq=True)

    def test_classical_only_fallback_honest_and_fails_when_pq_required_on_verify(self):
        env = pqc.sign_dual_readiness(self.msg, ed25519_private_key=self.ed_sk, require_pq=False)
        self.assertEqual(env.security_status, pqc.STATUS_CLASSICAL_ONLY_PQ_ABSENT)
        self.assertIsNone(env.pq_public_key_b64)
        self.assertIsNone(env.pq_signature_b64)

        strict_res = pqc.verify_dual_readiness(self.msg, env, require_pq=True)
        self.assertFalse(strict_res.verified)
        self.assertFalse(bool(strict_res))

        permissive_res = pqc.verify_dual_readiness(
            self.msg, env, expected_ed25519_public_key=self.ed_pk, require_pq=False
        )
        self.assertTrue(permissive_res.verified)
        self.assertTrue(permissive_res.classical_verified)
        self.assertFalse(permissive_res.pq_verified)
        self.assertEqual(permissive_res.security_status, pqc.STATUS_CLASSICAL_ONLY_PQ_ABSENT)

    def test_dual_signing_roundtrip_and_fail_closed_adversarial_cases(self):
        env = pqc.sign_dual_readiness(
            self.msg,
            ed25519_private_key=self.ed_sk,
            pq_secret_key=self.pq_sk,
            pq_public_key=self.pq_pk,
            pq_provider=self.provider,
            require_pq=True,
        )
        self.assertEqual(env.security_status, pqc.STATUS_DUAL_PROVIDER_NOT_FIPS_VALIDATED)
        res = pqc.verify_dual_readiness(
            self.msg,
            env.to_dict(),
            expected_ed25519_public_key=self.ed_pk,
            expected_pq_public_key=self.pq_pk,
            pq_provider=self.provider,
            require_pq=True,
        )
        self.assertTrue(res.verified)
        self.assertTrue(res.classical_verified)
        self.assertTrue(res.pq_verified)

        # 1. Fail closed when PQ backend is absent at verify time
        no_pq = pqc.verify_dual_readiness(self.msg, env, pq_provider=None, require_pq=True)
        self.assertFalse(no_pq.verified)
        self.assertEqual(no_pq.reason, "pq_backend_unavailable")

        # 2. Fail closed on algorithm downgrades
        for field, bad_alg in (
            ("classical_algorithm", "Ed25519-only"),
            ("pq_algorithm", "ML-DSA-44"),
            ("pq_algorithm", "X25519-only"),
        ):
            d = env.to_dict()
            d[field] = bad_alg
            bad = pqc.verify_dual_readiness(self.msg, d, pq_provider=self.provider, require_pq=True)
            self.assertFalse(bad.verified)
            self.assertIn("algorithm_downgrade", bad.reason)

        # 3. Wrong PQ signature size
        d_bad_size = env.to_dict()
        d_bad_size["pq_signature_b64"] = base64.b64encode(b"\x01" * 100).decode("ascii")
        self.assertFalse(
            pqc.verify_dual_readiness(self.msg, d_bad_size, pq_provider=self.provider).verified
        )

        # 4. Transcript mismatch
        d_bad_tr = env.to_dict()
        d_bad_tr["transcript_sha384"] = "00" * 48
        bad_tr = pqc.verify_dual_readiness(self.msg, d_bad_tr, pq_provider=self.provider)
        self.assertFalse(bad_tr.verified)
        self.assertEqual(bad_tr.reason, "transcript_mismatch")

        # 5. Tampered message
        self.assertFalse(
            pqc.verify_dual_readiness(b"tampered", env, pq_provider=self.provider).verified
        )

        # 6. Tampered Ed25519 signature (1-bit flip)
        cl_sig = bytearray(base64.b64decode(env.classical_signature_b64))
        cl_sig[0] ^= 0x01
        d_bad_cl = env.to_dict()
        d_bad_cl["classical_signature_b64"] = base64.b64encode(bytes(cl_sig)).decode("ascii")
        bad_cl = pqc.verify_dual_readiness(self.msg, d_bad_cl, pq_provider=self.provider)
        self.assertFalse(bad_cl.verified)
        self.assertEqual(bad_cl.reason, "classical_signature_invalid")

        # 7. Tampered ML-DSA-87 signature (1-bit flip)
        pq_sig = bytearray(base64.b64decode(env.pq_signature_b64 or ""))
        pq_sig[-1] ^= 0x01
        d_bad_pq = env.to_dict()
        d_bad_pq["pq_signature_b64"] = base64.b64encode(bytes(pq_sig)).decode("ascii")
        bad_pq = pqc.verify_dual_readiness(self.msg, d_bad_pq, pq_provider=self.provider)
        self.assertFalse(bad_pq.verified)
        self.assertEqual(bad_pq.reason, "pq_signature_invalid")

        # 8. Dishonest security_status rejected
        d_dishonest = env.to_dict()
        d_dishonest["security_status"] = pqc.STATUS_CLASSICAL_ONLY_PQ_ABSENT
        self.assertFalse(
            pqc.verify_dual_readiness(self.msg, d_dishonest, pq_provider=self.provider).verified
        )


if __name__ == "__main__":
    unittest.main()
