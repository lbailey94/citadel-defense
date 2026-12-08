"""Post-quantum cryptography readiness layer (strictly defensive, honest probing).

Implements:
- Honest runtime backend probing (`probe_pqc_backends`) across `oqs`, `pqcrypto`,
  `openssl` CLI (`ml-dsa-87`, `ml-kem-1024`), and `cryptography`
  (`Ed25519`, `X25519`, `HKDF-SHA384`) without fabricating FIPS 203/204 support.
- Canonical FIPS 203 ML-KEM-1024 and FIPS 204 ML-DSA-87 parameter specifications
  and strict artifact validators (size, type, non-all-zero, anti-downgrade).
- Length-prefixed transcript binding (`build_hybrid_transcript`) and
  domain-separated `HKDF-SHA384` hybrid shared-secret combining
  (`combine_hybrid_shared_secret`).
- Dual-signing readiness (`DualSigningEnvelope`, `sign_dual_readiness`,
  `verify_dual_readiness`) pairing real Ed25519 signatures with a mockable
  ML-DSA-87 provider interface that fails closed when PQ support is required
  but absent or on any downgrade, size, transcript, or signature tamper.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import importlib
import importlib.util
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from typing import Any, Protocol, Sequence, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SCHEMA_VERSION_DUAL_SIGNING = "pqc-dual-signing-v1"

CLASSICAL_SIGNING_ALGORITHM = "Ed25519"
PQ_SIGNING_ALGORITHM = "ML-DSA-87"
CLASSICAL_KEM_ALGORITHM = "X25519"
PQ_KEM_ALGORITHM = "ML-KEM-1024"

ED25519_PUBLIC_KEY_BYTES = 32
ED25519_PRIVATE_KEY_BYTES = 32
ED25519_SIGNATURE_BYTES = 64

X25519_PUBLIC_KEY_BYTES = 32
X25519_PRIVATE_KEY_BYTES = 32
X25519_SHARED_SECRET_BYTES = 32

SHA384_DIGEST_BYTES = 48

STATUS_CLASSICAL_ONLY_PQ_ABSENT = "classical_ed25519_only_pq_backend_absent"
STATUS_DUAL_PROVIDER_NOT_FIPS_VALIDATED = "dual_ed25519_mldsa87_provider_not_fips_validated"
STATUS_DUAL_NATIVE_BACKEND = "dual_ed25519_mldsa87_native_backend"
STATUS_VERIFICATION_FAILED = "verification_failed"

PROBE_STATUS_RUNTIME_AVAILABLE = "fips_203_204_runtime_available"
PROBE_STATUS_PARTIAL_RUNTIME = "partial_pq_backend_available"
PROBE_STATUS_CLASSICAL_ONLY = "classical_only_pq_backend_absent"


class PQCReadinessError(Exception):
    """Base error for PQC readiness operations."""


class PQCValidationError(PQCReadinessError, ValueError):
    """Raised when PQC parameters, keys, ciphertexts, or secrets fail validation."""


class PQCAlgorithmDowngradeError(PQCValidationError):
    """Raised when an unexpected or downgraded cryptographic algorithm is supplied."""


class PQCBackendUnavailableError(PQCReadinessError, RuntimeError):
    """Raised when a required post-quantum cryptographic backend is unavailable."""


@dataclass(frozen=True)
class MLKEMParameterSpec:
    """Canonical parameter sizes (in bytes) for a FIPS 203 ML-KEM parameter set."""

    algorithm: str
    fips_standard: str
    encapsulation_key_bytes: int
    decapsulation_key_bytes: int
    ciphertext_bytes: int
    shared_secret_bytes: int


@dataclass(frozen=True)
class MLDSAParameterSpec:
    """Canonical parameter sizes (in bytes) for a FIPS 204 ML-DSA parameter set."""

    algorithm: str
    fips_standard: str
    public_key_bytes: int
    secret_key_bytes: int
    signature_bytes: int


ML_KEM_1024_SPEC = MLKEMParameterSpec(
    algorithm="ML-KEM-1024",
    fips_standard="FIPS 203",
    encapsulation_key_bytes=1568,
    decapsulation_key_bytes=3168,
    ciphertext_bytes=1568,
    shared_secret_bytes=32,
)

ML_DSA_87_SPEC = MLDSAParameterSpec(
    algorithm="ML-DSA-87",
    fips_standard="FIPS 204",
    public_key_bytes=2592,
    secret_key_bytes=4896,
    signature_bytes=4627,
)

_ML_KEM_1024_ARTIFACT_SIZES: dict[str, int] = {
    "ek": ML_KEM_1024_SPEC.encapsulation_key_bytes,
    "encapsulation_key": ML_KEM_1024_SPEC.encapsulation_key_bytes,
    "dk": ML_KEM_1024_SPEC.decapsulation_key_bytes,
    "decapsulation_key": ML_KEM_1024_SPEC.decapsulation_key_bytes,
    "ct": ML_KEM_1024_SPEC.ciphertext_bytes,
    "ciphertext": ML_KEM_1024_SPEC.ciphertext_bytes,
    "ss": ML_KEM_1024_SPEC.shared_secret_bytes,
    "shared_secret": ML_KEM_1024_SPEC.shared_secret_bytes,
}

_ML_DSA_87_ARTIFACT_SIZES: dict[str, int] = {
    "pk": ML_DSA_87_SPEC.public_key_bytes,
    "public_key": ML_DSA_87_SPEC.public_key_bytes,
    "sk": ML_DSA_87_SPEC.secret_key_bytes,
    "secret_key": ML_DSA_87_SPEC.secret_key_bytes,
    "sig": ML_DSA_87_SPEC.signature_bytes,
    "signature": ML_DSA_87_SPEC.signature_bytes,
}


def _is_all_zero(data: bytes) -> bool:
    return not any(data)


def _require_bytes_exact(
    value: Any,
    expected_len: int,
    label: str,
    *,
    forbid_all_zero: bool = True,
) -> bytes:
    """Validate that `value` is bytes-like of exact byte length and optionally non-zero."""
    if not isinstance(value, (bytes, bytearray)):
        raise PQCValidationError(f"{label} must be bytes, got {type(value).__name__}")
    raw = bytes(value)
    if len(raw) != expected_len:
        raise PQCValidationError(f"{label} must be exactly {expected_len} bytes, got {len(raw)}")
    if forbid_all_zero and _is_all_zero(raw):
        raise PQCValidationError(f"{label} must not be all-zero")
    return raw


def _require_algorithm(actual: Any, expected: str, role: str) -> str:
    """Fail closed on algorithm mismatch or downgrade."""
    if not isinstance(actual, str) or actual != expected:
        raise PQCAlgorithmDowngradeError(
            f"{role} algorithm downgrade or mismatch: expected {expected!r}, got {actual!r}"
        )
    return actual


def validate_ml_kem_1024_artifact(
    kind: str,
    data: Any,
    *,
    algorithm: str = PQ_KEM_ALGORITHM,
) -> bytes:
    """Validate a FIPS 203 ML-KEM-1024 artifact (ek, dk, ct, or ss)."""
    _require_algorithm(algorithm, PQ_KEM_ALGORITHM, "KEM")
    expected_len = _ML_KEM_1024_ARTIFACT_SIZES.get(kind)
    if expected_len is None:
        raise PQCValidationError(f"Unknown ML-KEM-1024 artifact kind: {kind!r}")
    return _require_bytes_exact(data, expected_len, f"ML-KEM-1024 {kind}", forbid_all_zero=True)


def validate_ml_dsa_87_artifact(
    kind: str,
    data: Any,
    *,
    algorithm: str = PQ_SIGNING_ALGORITHM,
) -> bytes:
    """Validate a FIPS 204 ML-DSA-87 artifact (pk, sk, or sig)."""
    _require_algorithm(algorithm, PQ_SIGNING_ALGORITHM, "signature")
    expected_len = _ML_DSA_87_ARTIFACT_SIZES.get(kind)
    if expected_len is None:
        raise PQCValidationError(f"Unknown ML-DSA-87 artifact kind: {kind!r}")
    return _require_bytes_exact(data, expected_len, f"ML-DSA-87 {kind}", forbid_all_zero=True)


def _encode_length_prefixed(fields: Sequence[bytes]) -> bytes:
    """Encode byte fields with 4-byte big-endian length prefixes to prevent ambiguity."""
    return b"".join(len(field).to_bytes(4, "big") + field for field in fields)


def _probe_oqs() -> dict[str, Any]:
    spec = importlib.util.find_spec("oqs")
    if spec is None:
        return {"available": False, "ml_kem_1024": False, "ml_dsa_87": False, "reason": "module_not_installed"}
    try:
        oqs_mod = importlib.import_module("oqs")
        kems = set(oqs_mod.get_enabled_kem_mechanisms()) if hasattr(oqs_mod, "get_enabled_kem_mechanisms") else set()
        sigs = set(oqs_mod.get_enabled_sig_mechanisms()) if hasattr(oqs_mod, "get_enabled_sig_mechanisms") else set()
        return {
            "available": True,
            "ml_kem_1024": "ML-KEM-1024" in kems,
            "ml_dsa_87": "ML-DSA-87" in sigs,
            "reason": "probed",
        }
    except (Exception, SystemExit) as exc:
        return {"available": False, "ml_kem_1024": False, "ml_dsa_87": False, "reason": f"import_failed:{type(exc).__name__}"}


def _probe_pqcrypto() -> dict[str, Any]:
    spec = importlib.util.find_spec("pqcrypto")
    if spec is None:
        return {"available": False, "ml_kem_1024": False, "ml_dsa_87": False, "reason": "module_not_installed"}
    has_kem = importlib.util.find_spec("pqcrypto.kem.ml_kem_1024") is not None
    has_sig = importlib.util.find_spec("pqcrypto.sign.ml_dsa_87") is not None
    return {
        "available": has_kem or has_sig,
        "ml_kem_1024": has_kem,
        "ml_dsa_87": has_sig,
        "reason": "probed" if (has_kem or has_sig) else "ml_kem_1024_and_ml_dsa_87_submodules_absent",
    }


def _run_openssl_query(openssl_path: str, args: list[str]) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            [openssl_path, *args],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        return proc.returncode == 0, (proc.stdout or "") + "\n" + (proc.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return False, ""


def _probe_openssl() -> dict[str, Any]:
    openssl_path = shutil.which("openssl")
    if not openssl_path:
        return {
            "available": False,
            "path": None,
            "version": None,
            "ml_kem_1024": False,
            "ml_dsa_87": False,
        }
    ver_ok, ver_out = _run_openssl_query(openssl_path, ["version"])
    kem_ok, kem_out = _run_openssl_query(openssl_path, ["list", "-kem-algorithms"])
    sig_ok, sig_out = _run_openssl_query(openssl_path, ["list", "-signature-algorithms"])

    has_kem = bool(kem_ok and re.search(r"\bml-?kem-?1024\b", kem_out, re.IGNORECASE))
    has_sig = bool(sig_ok and re.search(r"\bml-?dsa-?87\b", sig_out, re.IGNORECASE))
    version_line = ver_out.strip().splitlines()[0] if ver_ok and ver_out.strip() else None
    return {
        "available": True,
        "path": openssl_path,
        "version": version_line,
        "ml_kem_1024": has_kem,
        "ml_dsa_87": has_sig,
    }


def _probe_cryptography() -> dict[str, Any]:
    try:
        import cryptography  # noqa: PLC0415

        ed_ok = callable(getattr(Ed25519PrivateKey, "generate", None)) and callable(
            getattr(Ed25519PublicKey, "from_public_bytes", None)
        )
        x_ok = callable(getattr(X25519PrivateKey, "generate", None)) and callable(
            getattr(X25519PublicKey, "from_public_bytes", None)
        )
        derived = HKDF(
            algorithm=hashes.SHA384(),
            length=32,
            salt=b"pqc-readiness-probe-salt",
            info=b"pqc-readiness-probe-info",
        ).derive(b"\x01" * 32)
        hkdf_ok = len(derived) == 32
        return {
            "available": True,
            "version": getattr(cryptography, "__version__", "unknown"),
            "ed25519": ed_ok,
            "x25519": x_ok,
            "hkdf_sha384": hkdf_ok,
        }
    except Exception as exc:
        return {
            "available": False,
            "version": None,
            "ed25519": False,
            "x25519": False,
            "hkdf_sha384": False,
            "error": type(exc).__name__,
        }


def probe_pqc_backends() -> dict[str, Any]:
    """Probe host PQC and classical cryptographic backends honestly.

    Never fabricates FIPS 203 (ML-KEM-1024) or FIPS 204 (ML-DSA-87) runtime
    availability when no native/Python backend provides them.
    """
    oqs_info = _probe_oqs()
    pqcrypto_info = _probe_pqcrypto()
    openssl_info = _probe_openssl()
    crypto_info = _probe_cryptography()

    kem_runtime = bool(
        oqs_info.get("ml_kem_1024")
        or pqcrypto_info.get("ml_kem_1024")
        or openssl_info.get("ml_kem_1024")
    )
    dsa_runtime = bool(
        oqs_info.get("ml_dsa_87")
        or pqcrypto_info.get("ml_dsa_87")
        or openssl_info.get("ml_dsa_87")
    )
    classical_ready = bool(
        crypto_info.get("available")
        and crypto_info.get("ed25519")
        and crypto_info.get("x25519")
        and crypto_info.get("hkdf_sha384")
    )

    if kem_runtime and dsa_runtime:
        status = PROBE_STATUS_RUNTIME_AVAILABLE
    elif kem_runtime or dsa_runtime:
        status = PROBE_STATUS_PARTIAL_RUNTIME
    else:
        status = PROBE_STATUS_CLASSICAL_ONLY

    return {
        "oqs": oqs_info,
        "pqcrypto": pqcrypto_info,
        "openssl": openssl_info,
        "cryptography": crypto_info,
        "fips_203_ml_kem_1024_runtime": kem_runtime,
        "fips_204_ml_dsa_87_runtime": dsa_runtime,
        "classical_hybrid_primitives_ready": classical_ready,
        "security_status": status,
    }


def build_hybrid_transcript(
    *,
    classical_public_key: bytes,
    pq_encapsulation_key: bytes,
    pq_ciphertext: bytes = b"",
    context: bytes | str = b"",
    domain: str = "pqc-hybrid-kem-transcript-v1",
    classical_algorithm: str = CLASSICAL_KEM_ALGORITHM,
    pq_algorithm: str = PQ_KEM_ALGORITHM,
) -> bytes:
    """Build a canonical SHA-384 transcript hash binding hybrid KEM keys and context."""
    _require_algorithm(classical_algorithm, CLASSICAL_KEM_ALGORITHM, "classical KEM")
    _require_algorithm(pq_algorithm, PQ_KEM_ALGORITHM, "PQ KEM")
    if not isinstance(domain, str) or not domain:
        raise PQCValidationError("domain must be a non-empty string")

    cl_pk = _require_bytes_exact(
        classical_public_key, X25519_PUBLIC_KEY_BYTES, "X25519 public key", forbid_all_zero=True
    )
    pq_ek = validate_ml_kem_1024_artifact("ek", pq_encapsulation_key, algorithm=pq_algorithm)

    if not isinstance(pq_ciphertext, (bytes, bytearray)):
        raise PQCValidationError("pq_ciphertext must be bytes")
    pq_ct = bytes(pq_ciphertext)
    if pq_ct:
        pq_ct = validate_ml_kem_1024_artifact("ct", pq_ct, algorithm=pq_algorithm)

    if isinstance(context, str):
        ctx_bytes = context.encode("utf-8")
    elif isinstance(context, (bytes, bytearray)):
        ctx_bytes = bytes(context)
    else:
        raise PQCValidationError("context must be bytes or str")

    frame = _encode_length_prefixed(
        [
            b"PQC-HYBRID-TRANSCRIPT-V1",
            domain.encode("utf-8"),
            classical_algorithm.encode("ascii"),
            pq_algorithm.encode("ascii"),
            cl_pk,
            pq_ek,
            pq_ct,
            ctx_bytes,
        ]
    )
    return hashlib.sha384(frame).digest()


def combine_hybrid_shared_secret(
    *,
    classical_secret: bytes,
    pq_secret: bytes,
    transcript_hash: bytes,
    domain: str = "pqc-hybrid-kem-combiner-v1",
    classical_algorithm: str = CLASSICAL_KEM_ALGORITHM,
    pq_algorithm: str = PQ_KEM_ALGORITHM,
    length: int = 32,
    hybrid_mode: bool = True,
) -> bytes:
    """Combine classical X25519 and ML-KEM-1024 secrets using HKDF-SHA384.

    Fails closed when `hybrid_mode` is disabled, algorithms are downgraded,
    either shared secret is empty or all-zero, or the transcript hash is invalid.
    """
    if not hybrid_mode:
        raise PQCAlgorithmDowngradeError("hybrid_mode must be True; classical-only secret combination rejected")
    _require_algorithm(classical_algorithm, CLASSICAL_KEM_ALGORITHM, "classical KEM")
    _require_algorithm(pq_algorithm, PQ_KEM_ALGORITHM, "PQ KEM")
    if not isinstance(domain, str) or not domain:
        raise PQCValidationError("domain must be a non-empty string")
    if not isinstance(length, int) or isinstance(length, bool) or not (16 <= length <= 128):
        raise PQCValidationError("length must be an integer between 16 and 128")

    cl_ss = _require_bytes_exact(
        classical_secret, X25519_SHARED_SECRET_BYTES, "X25519 shared secret", forbid_all_zero=True
    )
    pq_ss = validate_ml_kem_1024_artifact("ss", pq_secret, algorithm=pq_algorithm)
    tr_hash = _require_bytes_exact(
        transcript_hash, SHA384_DIGEST_BYTES, "transcript_hash", forbid_all_zero=True
    )

    salt = hashlib.sha384(
        _encode_length_prefixed([b"HKDF-SHA384-HYBRID-SALT-V1", domain.encode("utf-8"), tr_hash])
    ).digest()
    info = _encode_length_prefixed(
        [
            b"HKDF-SHA384-HYBRID-INFO-V1",
            domain.encode("utf-8"),
            classical_algorithm.encode("ascii"),
            pq_algorithm.encode("ascii"),
            tr_hash,
        ]
    )
    ikm = _encode_length_prefixed([cl_ss, pq_ss])

    return HKDF(
        algorithm=hashes.SHA384(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


@runtime_checkable
class MLDSA87Provider(Protocol):
    """Mockable backend provider interface for FIPS 204 ML-DSA-87 signing & verifying."""

    name: str
    is_fips_validated: bool

    def is_available(self) -> bool:
        """Return True iff this provider can execute ML-DSA-87 sign/verify."""

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Return a 4627-byte ML-DSA-87 signature over `message`."""

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify a 4627-byte ML-DSA-87 signature against a 2592-byte public key."""


class UnavailableMLDSA87Provider:
    """Default honest provider when no ML-DSA-87 runtime exists on the host."""

    name: str = "unavailable"
    is_fips_validated: bool = False

    def is_available(self) -> bool:
        return False

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        raise PQCBackendUnavailableError("ML-DSA-87 backend is unavailable on this host")

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        raise PQCBackendUnavailableError("ML-DSA-87 backend is unavailable on this host")


@dataclass(frozen=True)
class DualSigningEnvelope:
    """Serialized envelope for Ed25519 + ML-DSA-87 dual-signing readiness."""

    schema_version: str
    security_status: str
    domain: str
    classical_algorithm: str
    pq_algorithm: str
    require_pq: bool
    transcript_sha384: str
    classical_public_key_b64: str
    classical_signature_b64: str
    pq_public_key_b64: str | None
    pq_signature_b64: str | None
    pq_backend: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> DualSigningEnvelope:
        if not isinstance(data, dict):
            raise PQCValidationError("Envelope must be a dict")
        required_str = (
            "schema_version",
            "security_status",
            "domain",
            "classical_algorithm",
            "pq_algorithm",
            "transcript_sha384",
            "classical_public_key_b64",
            "classical_signature_b64",
            "pq_backend",
        )
        for field_name in required_str:
            val = data.get(field_name)
            if not isinstance(val, str) or not val:
                raise PQCValidationError(f"Envelope field {field_name!r} must be a non-empty string")
        req_pq = data.get("require_pq")
        if not isinstance(req_pq, bool):
            raise PQCValidationError("Envelope field 'require_pq' must be a bool")

        pq_pk = data.get("pq_public_key_b64")
        pq_sig = data.get("pq_signature_b64")
        if pq_pk is not None and (not isinstance(pq_pk, str) or not pq_pk):
            raise PQCValidationError("Envelope field 'pq_public_key_b64' must be str or None")
        if pq_sig is not None and (not isinstance(pq_sig, str) or not pq_sig):
            raise PQCValidationError("Envelope field 'pq_signature_b64' must be str or None")

        return cls(
            schema_version=data["schema_version"],
            security_status=data["security_status"],
            domain=data["domain"],
            classical_algorithm=data["classical_algorithm"],
            pq_algorithm=data["pq_algorithm"],
            require_pq=req_pq,
            transcript_sha384=data["transcript_sha384"],
            classical_public_key_b64=data["classical_public_key_b64"],
            classical_signature_b64=data["classical_signature_b64"],
            pq_public_key_b64=pq_pk,
            pq_signature_b64=pq_sig,
            pq_backend=data["pq_backend"],
        )


@dataclass(frozen=True)
class DualVerificationResult:
    """Structured fail-closed verification outcome."""

    verified: bool
    classical_verified: bool
    pq_verified: bool
    security_status: str
    reason: str
    errors: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.verified


def _b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64_decode_strict(encoded: str, label: str) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise PQCValidationError(f"{label} must be a non-empty base64 string")
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise PQCValidationError(f"{label} is not valid base64: {exc}") from exc


def _normalize_ed25519_private_key(key: Ed25519PrivateKey | bytes) -> Ed25519PrivateKey:
    if isinstance(key, Ed25519PrivateKey):
        return key
    raw = _require_bytes_exact(key, ED25519_PRIVATE_KEY_BYTES, "Ed25519 private key", forbid_all_zero=True)
    return Ed25519PrivateKey.from_private_bytes(raw)


def _normalize_ed25519_public_bytes(key: Ed25519PublicKey | bytes) -> bytes:
    if isinstance(key, Ed25519PublicKey):
        raw = key.public_bytes_raw()
        return _require_bytes_exact(raw, ED25519_PUBLIC_KEY_BYTES, "Ed25519 public key", forbid_all_zero=True)
    return _require_bytes_exact(key, ED25519_PUBLIC_KEY_BYTES, "Ed25519 public key", forbid_all_zero=True)


def build_dual_signing_transcript(
    *,
    message: bytes,
    classical_public_key: bytes,
    pq_public_key: bytes | None,
    domain: str = "pqc-dual-readiness-v1",
    classical_algorithm: str = CLASSICAL_SIGNING_ALGORITHM,
    pq_algorithm: str = PQ_SIGNING_ALGORITHM,
    schema_version: str = SCHEMA_VERSION_DUAL_SIGNING,
) -> bytes:
    """Compute the SHA-384 signing transcript binding message, domain, algorithms, and public keys."""
    if not isinstance(message, (bytes, bytearray)):
        raise PQCValidationError("message must be bytes")
    if not isinstance(domain, str) or not domain:
        raise PQCValidationError("domain must be a non-empty string")
    _require_algorithm(classical_algorithm, CLASSICAL_SIGNING_ALGORITHM, "classical signature")
    _require_algorithm(pq_algorithm, PQ_SIGNING_ALGORITHM, "PQ signature")

    cl_pk = _require_bytes_exact(
        classical_public_key, ED25519_PUBLIC_KEY_BYTES, "Ed25519 public key", forbid_all_zero=True
    )
    pq_pk = (
        validate_ml_dsa_87_artifact("pk", pq_public_key, algorithm=pq_algorithm)
        if pq_public_key is not None
        else b""
    )
    msg_digest = hashlib.sha384(bytes(message)).digest()

    frame = _encode_length_prefixed(
        [
            schema_version.encode("ascii"),
            domain.encode("utf-8"),
            classical_algorithm.encode("ascii"),
            pq_algorithm.encode("ascii"),
            cl_pk,
            pq_pk,
            msg_digest,
        ]
    )
    return hashlib.sha384(frame).digest()


def sign_dual_readiness(
    message: bytes,
    *,
    ed25519_private_key: Ed25519PrivateKey | bytes,
    pq_secret_key: bytes | None = None,
    pq_public_key: bytes | None = None,
    pq_provider: MLDSA87Provider | None = None,
    require_pq: bool = True,
    domain: str = "pqc-dual-readiness-v1",
    classical_algorithm: str = CLASSICAL_SIGNING_ALGORITHM,
    pq_algorithm: str = PQ_SIGNING_ALGORITHM,
) -> DualSigningEnvelope:
    """Sign `message` under the dual-signing readiness transcript.

    Fails closed with `PQCBackendUnavailableError` when `require_pq=True` and
    no ML-DSA-87 provider is available, and fails closed with
    `PQCAlgorithmDowngradeError` on any algorithm downgrade.
    """
    if not isinstance(message, (bytes, bytearray)):
        raise PQCValidationError("message must be bytes")
    _require_algorithm(classical_algorithm, CLASSICAL_SIGNING_ALGORITHM, "classical signature")
    _require_algorithm(pq_algorithm, PQ_SIGNING_ALGORITHM, "PQ signature")

    sk_ed = _normalize_ed25519_private_key(ed25519_private_key)
    pk_ed_bytes = _normalize_ed25519_public_bytes(sk_ed.public_key())

    provider: MLDSA87Provider = pq_provider if pq_provider is not None else UnavailableMLDSA87Provider()
    pq_available = bool(provider.is_available())

    if require_pq and not pq_available:
        raise PQCBackendUnavailableError(
            f"ML-DSA-87 backend {getattr(provider, 'name', 'unknown')!r} is unavailable while require_pq=True"
        )

    if pq_available:
        validated_pq_pk = validate_ml_dsa_87_artifact("pk", pq_public_key, algorithm=pq_algorithm)
        validated_pq_sk = validate_ml_dsa_87_artifact("sk", pq_secret_key, algorithm=pq_algorithm)
    else:
        validated_pq_pk = None
        validated_pq_sk = None

    transcript_bytes = build_dual_signing_transcript(
        message=bytes(message),
        classical_public_key=pk_ed_bytes,
        pq_public_key=validated_pq_pk,
        domain=domain,
        classical_algorithm=classical_algorithm,
        pq_algorithm=pq_algorithm,
    )
    signing_input = b"PQC-DUAL-SIGN-V1:" + transcript_bytes
    cl_sig = sk_ed.sign(signing_input)
    _require_bytes_exact(cl_sig, ED25519_SIGNATURE_BYTES, "Ed25519 signature", forbid_all_zero=True)

    if pq_available and validated_pq_sk is not None and validated_pq_pk is not None:
        raw_pq_sig = provider.sign(validated_pq_sk, signing_input)
        pq_sig = validate_ml_dsa_87_artifact("sig", raw_pq_sig, algorithm=pq_algorithm)
        pq_pk_b64: str | None = _b64_encode(validated_pq_pk)
        pq_sig_b64: str | None = _b64_encode(pq_sig)
        pq_backend = getattr(provider, "name", "custom") or "custom"
        status = (
            STATUS_DUAL_NATIVE_BACKEND
            if bool(getattr(provider, "is_fips_validated", False))
            else STATUS_DUAL_PROVIDER_NOT_FIPS_VALIDATED
        )
    else:
        pq_pk_b64 = None
        pq_sig_b64 = None
        pq_backend = "unavailable"
        status = STATUS_CLASSICAL_ONLY_PQ_ABSENT

    return DualSigningEnvelope(
        schema_version=SCHEMA_VERSION_DUAL_SIGNING,
        security_status=status,
        domain=domain,
        classical_algorithm=classical_algorithm,
        pq_algorithm=pq_algorithm,
        require_pq=bool(require_pq),
        transcript_sha384=transcript_bytes.hex(),
        classical_public_key_b64=_b64_encode(pk_ed_bytes),
        classical_signature_b64=_b64_encode(cl_sig),
        pq_public_key_b64=pq_pk_b64,
        pq_signature_b64=pq_sig_b64,
        pq_backend=pq_backend,
    )


def _fail_verification(
    reason: str,
    *,
    classical_verified: bool = False,
    pq_verified: bool = False,
    security_status: str = STATUS_VERIFICATION_FAILED,
) -> DualVerificationResult:
    return DualVerificationResult(
        verified=False,
        classical_verified=classical_verified,
        pq_verified=pq_verified,
        security_status=security_status,
        reason=reason,
        errors=(reason,),
    )


def verify_dual_readiness(
    message: bytes,
    envelope: DualSigningEnvelope | dict[str, Any],
    *,
    expected_ed25519_public_key: Ed25519PublicKey | bytes | None = None,
    expected_pq_public_key: bytes | None = None,
    pq_provider: MLDSA87Provider | None = None,
    require_pq: bool = True,
) -> DualVerificationResult:
    """Verify a `DualSigningEnvelope` fail-closed.

    Rejects:
    - missing/unavailable PQ backend when `require_pq=True` or `envelope.require_pq=True`
    - algorithm downgrades (e.g. `Ed25519-only`, `ML-DSA-44`, `X25519-only`)
    - invalid or all-zero key/signature sizes
    - transcript mismatches
    - tampered classical or PQ signatures
    - dishonest `security_status` claims
    """
    if not isinstance(message, (bytes, bytearray)):
        return _fail_verification("invalid_message_type")

    try:
        env = envelope if isinstance(envelope, DualSigningEnvelope) else DualSigningEnvelope.from_dict(envelope)
    except PQCValidationError as exc:
        return _fail_verification(f"malformed_envelope:{exc}")

    if env.schema_version != SCHEMA_VERSION_DUAL_SIGNING:
        return _fail_verification(f"unsupported_schema_version:{env.schema_version}")

    try:
        _require_algorithm(env.classical_algorithm, CLASSICAL_SIGNING_ALGORITHM, "classical signature")
        _require_algorithm(env.pq_algorithm, PQ_SIGNING_ALGORITHM, "PQ signature")
    except PQCAlgorithmDowngradeError as exc:
        return _fail_verification(f"algorithm_downgrade:{exc}")

    try:
        cl_pk_bytes = _require_bytes_exact(
            _b64_decode_strict(env.classical_public_key_b64, "classical_public_key_b64"),
            ED25519_PUBLIC_KEY_BYTES,
            "Ed25519 public key",
            forbid_all_zero=True,
        )
        cl_sig_bytes = _require_bytes_exact(
            _b64_decode_strict(env.classical_signature_b64, "classical_signature_b64"),
            ED25519_SIGNATURE_BYTES,
            "Ed25519 signature",
            forbid_all_zero=True,
        )
    except PQCValidationError as exc:
        return _fail_verification(f"invalid_classical_artifact:{exc}")

    if expected_ed25519_public_key is not None:
        try:
            exp_cl_pk = _normalize_ed25519_public_bytes(expected_ed25519_public_key)
        except PQCValidationError as exc:
            return _fail_verification(f"invalid_expected_classical_key:{exc}")
        if not hmac.compare_digest(cl_pk_bytes, exp_cl_pk):
            return _fail_verification("classical_public_key_mismatch")

    effective_require_pq = bool(require_pq or env.require_pq)
    has_pq_fields = env.pq_public_key_b64 is not None and env.pq_signature_b64 is not None
    partial_pq_fields = (env.pq_public_key_b64 is None) != (env.pq_signature_b64 is None)
    if partial_pq_fields:
        return _fail_verification("partial_pq_fields")

    if effective_require_pq and not has_pq_fields:
        return _fail_verification("pq_signature_missing_when_required")

    pq_pk_bytes: bytes | None = None
    pq_sig_bytes: bytes | None = None
    if has_pq_fields:
        try:
            pq_pk_bytes = validate_ml_dsa_87_artifact(
                "pk",
                _b64_decode_strict(env.pq_public_key_b64 or "", "pq_public_key_b64"),
                algorithm=env.pq_algorithm,
            )
            pq_sig_bytes = validate_ml_dsa_87_artifact(
                "sig",
                _b64_decode_strict(env.pq_signature_b64 or "", "pq_signature_b64"),
                algorithm=env.pq_algorithm,
            )
        except PQCValidationError as exc:
            return _fail_verification(f"invalid_pq_artifact:{exc}")

        if expected_pq_public_key is not None:
            try:
                exp_pq_pk = validate_ml_dsa_87_artifact("pk", expected_pq_public_key, algorithm=env.pq_algorithm)
            except PQCValidationError as exc:
                return _fail_verification(f"invalid_expected_pq_key:{exc}")
            if not hmac.compare_digest(pq_pk_bytes, exp_pq_pk):
                return _fail_verification("pq_public_key_mismatch")

    try:
        expected_transcript = build_dual_signing_transcript(
            message=bytes(message),
            classical_public_key=cl_pk_bytes,
            pq_public_key=pq_pk_bytes,
            domain=env.domain,
            classical_algorithm=env.classical_algorithm,
            pq_algorithm=env.pq_algorithm,
            schema_version=env.schema_version,
        )
    except PQCValidationError as exc:
        return _fail_verification(f"transcript_error:{exc}")

    if not hmac.compare_digest(env.transcript_sha384.lower(), expected_transcript.hex()):
        return _fail_verification("transcript_mismatch")

    signing_input = b"PQC-DUAL-SIGN-V1:" + expected_transcript
    try:
        Ed25519PublicKey.from_public_bytes(cl_pk_bytes).verify(cl_sig_bytes, signing_input)
    except (InvalidSignature, ValueError):
        return _fail_verification("classical_signature_invalid")

    if not has_pq_fields:
        if env.security_status != STATUS_CLASSICAL_ONLY_PQ_ABSENT:
            return _fail_verification(
                f"dishonest_security_status:{env.security_status}",
                classical_verified=True,
            )
        return DualVerificationResult(
            verified=True,
            classical_verified=True,
            pq_verified=False,
            security_status=STATUS_CLASSICAL_ONLY_PQ_ABSENT,
            reason="classical_only_verified_pq_absent",
            errors=(),
        )

    if env.security_status not in (
        STATUS_DUAL_PROVIDER_NOT_FIPS_VALIDATED,
        STATUS_DUAL_NATIVE_BACKEND,
    ):
        return _fail_verification(
            f"dishonest_security_status:{env.security_status}",
            classical_verified=True,
        )

    provider: MLDSA87Provider = pq_provider if pq_provider is not None else UnavailableMLDSA87Provider()
    if not provider.is_available():
        return _fail_verification(
            "pq_backend_unavailable",
            classical_verified=True,
            pq_verified=False,
        )

    try:
        pq_ok = bool(provider.verify(pq_pk_bytes or b"", signing_input, pq_sig_bytes or b""))
    except Exception as exc:
        return _fail_verification(
            f"pq_verify_error:{type(exc).__name__}",
            classical_verified=True,
            pq_verified=False,
        )

    if not pq_ok:
        return _fail_verification(
            "pq_signature_invalid",
            classical_verified=True,
            pq_verified=False,
        )

    verified_status = (
        STATUS_DUAL_NATIVE_BACKEND
        if bool(getattr(provider, "is_fips_validated", False))
        else STATUS_DUAL_PROVIDER_NOT_FIPS_VALIDATED
    )
    return DualVerificationResult(
        verified=True,
        classical_verified=True,
        pq_verified=True,
        security_status=verified_status,
        reason="dual_ed25519_mldsa87_verified",
        errors=(),
    )
