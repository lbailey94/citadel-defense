"""citadel_shield.airlock_receipt — Landlock/Bubblewrap Airlock Continuity Receipt (v0.6) emitter & verifier.

Produces and verifies self-contained `continuity-receipt/0.6` bundles with:
  * Ed25519 signatures and `did:key:z6Mk...` multicodec identifiers
  * JCS-subset deterministic canonical JSON (float-free) and SHA-256 hash chaining
  * Receipts:
      0: session.pass.created
      1: task.decision
      2: task.execution (Landlock/bwrap runner_profile + landlock_abi, net_isolated, env_scrubbed, errno_controls)
      3: state.commitment (state_kind="chain-head", merkle_root)
      4: task.termination
  * Top-level `chain_head: {seq, receipt_id, digest}` matching the final receipt
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SPEC_VERSION = "continuity-receipt/0.6"
SUPPORTED_SANDBOX_CLASSES = frozenset({"landlock", "bwrap"})
_MULTICODEC_ED25519 = b"\xed\x01"
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_MERKLE_RE = re.compile(r"^merkle-sha256:[0-9a-f]{64}$")
_URN_UUID_RE = re.compile(r"^urn:uuid:[0-9a-fA-F-]{36}$")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$")


def _b58encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    encoded: list[str] = []
    while number:
        number, remainder = divmod(number, 58)
        encoded.append(_B58_ALPHABET[remainder])
    pad = 0
    for byte in data:
        if byte == 0:
            pad += 1
        else:
            break
    return "1" * pad + "".join(reversed(encoded))


def _b58decode(text: str) -> bytes:
    number = 0
    try:
        for ch in text:
            number = number * 58 + _B58_MAP[ch]
    except KeyError as exc:
        raise ValueError("invalid base58 character") from exc
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    pad = 0
    for ch in text:
        if ch == "1":
            pad += 1
        else:
            break
    return b"\x00" * pad + raw


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _reject_floats(obj: Any) -> None:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, float):
            raise ValueError("floats are not allowed in continuity receipts")
        if isinstance(cur, dict):
            for key, val in cur.items():
                if not isinstance(key, str):
                    raise ValueError("JSON object keys must be strings")
                if isinstance(val, float):
                    raise ValueError("floats are not allowed in continuity receipts")
                if isinstance(val, (dict, list, tuple)):
                    stack.append(val)
        elif isinstance(cur, (list, tuple)):
            for val in cur:
                if isinstance(val, float):
                    raise ValueError("floats are not allowed in continuity receipts")
                if isinstance(val, (dict, list, tuple)):
                    stack.append(val)


def canonical_bytes(obj: Any) -> bytes:
    """Deterministic JCS-subset canonical UTF-8 JSON bytes (sorted keys, no whitespace, no floats)."""
    _reject_floats(obj)
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _merkle_root(digests: list[str]) -> str:
    if not digests:
        return "merkle-sha256:" + hashlib.sha256(b"").hexdigest()
    layer = [d.encode("utf-8") for d in digests]
    while len(layer) > 1:
        nxt: list[bytes] = []
        for idx in range(0, len(layer), 2):
            left = layer[idx]
            right = layer[idx + 1] if idx + 1 < len(layer) else left
            nxt.append(hashlib.sha256(b"\x01" + left + b"|" + right).digest())
        layer = nxt
    root_bytes = layer[0] if len(layer[0]) == 32 else hashlib.sha256(layer[0]).digest()
    return "merkle-sha256:" + root_bytes.hex()


def _uuid7() -> str:
    ms = int(time.time() * 1000)
    rand = os.urandom(10)
    raw = bytearray(16)
    raw[0:6] = ms.to_bytes(6, "big")
    raw[6] = 0x70 | (rand[0] & 0x0F)
    raw[7] = rand[1]
    raw[8] = 0x80 | (rand[2] & 0x3F)
    raw[9:16] = rand[3:10]
    return "urn:uuid:" + str(uuid.UUID(bytes=bytes(raw)))


def _utc_rfc3339(dt: datetime | None = None) -> str:
    cur = dt or datetime.now(timezone.utc)
    return cur.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_ed25519_did_key(seed: bytes | None = None) -> tuple[str, Ed25519PrivateKey]:
    """Generate `(did:key:z6Mk..., Ed25519PrivateKey)`. Deterministic if 32-byte `seed` is given."""
    if seed is not None:
        if len(seed) != 32:
            seed = hashlib.sha256(seed).digest()
        private = Ed25519PrivateKey.from_private_bytes(seed)
    else:
        private = Ed25519PrivateKey.generate()
    raw_pub = private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    did = "did:key:z" + _b58encode(_MULTICODEC_ED25519 + raw_pub)
    return did, private


def did_key_to_public_key(did: str) -> Ed25519PublicKey:
    if not isinstance(did, str) or not did.startswith("did:key:z"):
        raise ValueError("unsupported did:key identifier")
    raw = _b58decode(did[len("did:key:z") :])
    if not raw.startswith(_MULTICODEC_ED25519) or len(raw) != 34:
        raise ValueError("did:key is not an Ed25519 multicodec key")
    return Ed25519PublicKey.from_public_bytes(raw[2:])


def unsigned_receipt_view(receipt: dict[str, Any]) -> dict[str, Any]:
    view = dict(receipt)
    view.pop("sig", None)
    return view


def compute_receipt_digest(receipt: dict[str, Any]) -> str:
    return sha256_prefixed(canonical_bytes(unsigned_receipt_view(receipt)))


def _sign_receipt(
    receipt: dict[str, Any],
    private_key: Ed25519PrivateKey,
    issuer_did: str,
) -> dict[str, Any]:
    signed = dict(receipt)
    payload = canonical_bytes(unsigned_receipt_view(receipt))
    signed["sig"] = {
        "alg": "ed25519",
        "key": issuer_did,
        "value": _b64u_encode(private_key.sign(payload)),
    }
    return signed


def _normalize_sha256_ref(value: str | bytes | None, fallback_seed: str) -> str:
    if isinstance(value, str) and _SHA256_RE.fullmatch(value):
        return value
    if isinstance(value, bytes):
        return sha256_prefixed(value)
    if isinstance(value, str) and value:
        return sha256_prefixed(value.encode("utf-8"))
    return sha256_prefixed(fallback_seed.encode("utf-8"))


def emit_airlock_receipt_bundle(
    *,
    action: str = "airlock.exec",
    sandbox_class: str = "landlock",
    profile_id: str = "urn:citadel:airlock:landlock-v1",
    executable_digest: str | bytes | None = None,
    invocation_digest: str | bytes | None = None,
    landlock_abi: int = 5,
    net_isolated: bool = True,
    env_scrubbed: bool = True,
    errno_controls: dict[str, Any] | None = None,
    tool_calls: list[dict[str, Any]] | None = None,
    egress: list[dict[str, Any]] | None = None,
    resources: dict[str, int] | None = None,
    gate_id: str = "citadel:airlock-v1",
    agent_id: str = "citadel-airlock",
    mandala_class: str = "local",
    policy_version: str = "citadel-airlock/3.1",
    scope: str = "citadel:airlock",
    allowed_sources: list[str] | None = None,
    observed_sources: Any = None,
    decision: str = "allow",
    signing_key: Ed25519PrivateKey | None = None,
    signing_seed: bytes | None = None,
    issuer_kind: str = "agent",
    task_id: str | None = None,
    issued_at: datetime | None = None,
) -> dict[str, Any]:
    """Emit a signed `continuity-receipt/0.6` bundle for a Landlock/bwrap Airlock run."""
    if sandbox_class not in SUPPORTED_SANDBOX_CLASSES:
        raise ValueError(f"sandbox_class must be one of {sorted(SUPPORTED_SANDBOX_CLASSES)}")
    if not isinstance(profile_id, str) or not profile_id.strip():
        raise ValueError("profile_id must be a non-empty string")
    if isinstance(landlock_abi, bool) or not isinstance(landlock_abi, int) or landlock_abi < 0:
        raise ValueError("landlock_abi must be a non-negative integer")
    if decision not in ("allow", "deny", "require_approval"):
        raise ValueError("decision must be allow, deny, or require_approval")
    if mandala_class not in ("gate-lite", "gate-hard", "local"):
        raise ValueError("mandala_class must be gate-lite, gate-hard, or local")
    if issuer_kind not in ("gate", "agent", "counterparty"):
        raise ValueError("issuer_kind must be gate, agent, or counterparty")

    if signing_key is not None:
        raw_pub = signing_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        issuer_did = "did:key:z" + _b58encode(_MULTICODEC_ED25519 + raw_pub)
        private_key = signing_key
    else:
        issuer_did, private_key = generate_ed25519_did_key(signing_seed)

    resolved_task_id = task_id or _uuid7()
    if not _URN_UUID_RE.fullmatch(resolved_task_id):
        raise ValueError("task_id must be a urn:uuid:... identifier")

    base_dt = (issued_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires_dt = base_dt + timedelta(hours=24)

    exec_digest = _normalize_sha256_ref(executable_digest, f"exec:{profile_id}")
    inv_digest = _normalize_sha256_ref(
        invocation_digest,
        f"invoke:{action}:{sandbox_class}:{landlock_abi}:{int(net_isolated)}:{int(env_scrubbed)}",
    )
    mandate_ref = sha256_prefixed(canonical_bytes({
        "gate_id": gate_id,
        "policy_version": policy_version,
        "sandbox_class": sandbox_class,
        "landlock_abi": landlock_abi,
    }))
    action_args_hash = sha256_prefixed(canonical_bytes({
        "action": action,
        "profile_id": profile_id,
        "invocation_digest": inv_digest,
    }))
    observed_hash = (
        observed_sources
        if isinstance(observed_sources, str) and (_SHA256_RE.fullmatch(observed_sources) or _MERKLE_RE.fullmatch(observed_sources))
        else sha256_prefixed(canonical_bytes({"sources": observed_sources if observed_sources is not None else ["local"]}))
    )

    norm_tool_calls = tool_calls if tool_calls is not None else [
        {
            "name": action,
            "args_hash": action_args_hash,
            "result_hash": sha256_prefixed(canonical_bytes({"status": "ok", "sandbox_class": sandbox_class})),
        }
    ]
    norm_egress = egress if egress is not None else []
    norm_resources = resources if resources is not None else {"cpu_ms": 0, "mem_peak_mb": 0, "disk_peak_mb": 0}
    norm_errno = errno_controls if errno_controls is not None else {
        "enosys_blocked": True,
        "eacces_enforced": True,
        "eperm_enforced": True,
    }

    receipts: list[dict[str, Any]] = []
    digests: list[str] = []

    def _append(seq: int, record_type: str, body: dict[str, Any]) -> dict[str, Any]:
        prev = digests[-1] if digests else None
        envelope: dict[str, Any] = {
            "spec": SPEC_VERSION,
            "receipt_id": _uuid7(),
            "task_id": resolved_task_id,
            "issued_at": _utc_rfc3339(base_dt + timedelta(seconds=seq)),
            "issuer": {"kind": issuer_kind, "id": issuer_did},
            "type": record_type,
            "seq": seq,
            "prev": prev,
            "body": body,
        }
        signed = _sign_receipt(envelope, private_key, issuer_did)
        digests.append(compute_receipt_digest(signed))
        receipts.append(signed)
        return signed

    # seq 0: session.pass.created
    _append(0, "session.pass.created", {
        "gate_id": gate_id,
        "mandala_class": mandala_class,
        "quotas": {"cpu_ms": 0, "mem_mb": 0, "disk_mb": 0, "wall_ms": 0},
        "expires_at": _utc_rfc3339(expires_dt),
        "policy_version": policy_version,
        "mandate_ref": mandate_ref,
        "agent_id": agent_id,
    })

    # seq 1: task.decision
    _append(1, "task.decision", {
        "action": action,
        "action_args_hash": action_args_hash,
        "model": {"provider": "local", "id": "citadel-airlock"},
        "input_provenance": {
            "policy_id": policy_version,
            "allowed_sources": list(allowed_sources) if allowed_sources is not None else ["local"],
            "observed_sources_hash": observed_hash,
        },
        "decision": decision,
        "policy_version": policy_version,
    })

    # seq 2: task.execution
    _append(2, "task.execution", {
        "tool_calls": norm_tool_calls,
        "egress": norm_egress,
        "resources": norm_resources,
        "sandbox_class": sandbox_class,
        "runner_profile": {
            "profile_id": profile_id.strip(),
            "executable_digest": exec_digest,
            "invocation_digest": inv_digest,
        },
        "landlock_abi": landlock_abi,
        "net_isolated": bool(net_isolated),
        "env_scrubbed": bool(env_scrubbed),
        "errno_controls": norm_errno,
    })

    # seq 3: state.commitment (chain-head over preceding receipts 0..2)
    _append(3, "state.commitment", {
        "state_kind": "chain-head",
        "scope": scope,
        "count": len(receipts),
        "head_digest": digests[-1],
        "merkle_root": _merkle_root(digests),
    })

    # seq 4: task.termination
    _append(4, "task.termination", {
        "reason": "completed",
        "limits_at_stop": {"cpu_ms": 0, "wall_ms": 0, "spend_minor": 0, "currency": "USD"},
        "remaining": {},
    })

    final_receipt = receipts[-1]
    return {
        "spec": SPEC_VERSION,
        "task_id": resolved_task_id,
        "receipts": receipts,
        "chain_head": {
            "seq": final_receipt["seq"],
            "receipt_id": final_receipt["receipt_id"],
            "digest": digests[-1],
        },
    }


def verify_airlock_receipt_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Verify a `continuity-receipt/0.6` Airlock receipt bundle."""
    errors: list[dict[str, Any]] = []

    def _err(code: str, detail: str, receipt_id: str | None = None) -> None:
        errors.append({"code": code, "detail": detail, "receipt_id": receipt_id})

    if not isinstance(bundle, dict):
        _err("malformed", "bundle must be a JSON object")
        return {"valid": False, "verdict": "UNTRUSTED", "errors": errors}

    if bundle.get("spec") != SPEC_VERSION:
        _err("version_unsupported", f"expected spec {SPEC_VERSION!r}, got {bundle.get('spec')!r}")

    task_id = bundle.get("task_id")
    if not isinstance(task_id, str) or not _URN_UUID_RE.fullmatch(task_id):
        _err("malformed", "bundle task_id must be a urn:uuid identifier")

    receipts = bundle.get("receipts")
    if not isinstance(receipts, list) or not receipts:
        _err("malformed", "bundle receipts must be a non-empty list")
        return {"valid": False, "verdict": "UNTRUSTED", "errors": errors}

    expected_prev: str | None = None
    last_digest: str | None = None
    seen_types: list[str] = []
    issuers: set[str] = set()
    pass_policy: str | None = None
    sandbox_class: str | None = None

    for idx, receipt in enumerate(receipts):
        if not isinstance(receipt, dict):
            _err("malformed", f"receipt {idx} is not an object")
            continue
        rid = receipt.get("receipt_id") if isinstance(receipt.get("receipt_id"), str) else None
        if not rid or not _URN_UUID_RE.fullmatch(rid):
            _err("malformed", "receipt_id must be a urn:uuid identifier", rid)
        if receipt.get("spec") != SPEC_VERSION:
            _err("version_unsupported", f"receipt spec {receipt.get('spec')!r} != {SPEC_VERSION!r}", rid)
        if receipt.get("task_id") != task_id:
            _err("task_mismatch", "receipt task_id does not match bundle task_id", rid)
        issued_at = receipt.get("issued_at")
        if not isinstance(issued_at, str) or not _TIMESTAMP_RE.fullmatch(issued_at):
            _err("malformed", "issued_at must be RFC 3339 UTC timestamp", rid)

        if receipt.get("seq") != idx:
            _err("chain_break", f"seq {receipt.get('seq')!r} != index {idx}", rid)
        if receipt.get("prev") != expected_prev:
            _err("chain_break", "prev digest mismatch", rid)

        try:
            unsigned_raw = canonical_bytes(unsigned_receipt_view(receipt))
            last_digest = sha256_prefixed(unsigned_raw)
            expected_prev = last_digest
        except (TypeError, ValueError) as exc:
            _err("malformed", f"receipt is not canonically encodable: {exc}", rid)
            unsigned_raw = None
            expected_prev = None

        issuer = receipt.get("issuer")
        issuer_id = issuer.get("id") if isinstance(issuer, dict) else None
        sig = receipt.get("sig")
        if (
            not isinstance(issuer_id, str)
            or not isinstance(sig, dict)
            or sig.get("alg") != "ed25519"
            or sig.get("key") != issuer_id
            or not isinstance(sig.get("value"), str)
            or unsigned_raw is None
        ):
            _err("bad_signature", "missing or malformed Ed25519 signature", rid)
        else:
            issuers.add(issuer_id)
            try:
                pub = did_key_to_public_key(issuer_id)
                pub.verify(_b64u_decode(sig["value"]), unsigned_raw)
            except (InvalidSignature, ValueError, TypeError):
                _err("bad_signature", "Ed25519 signature verification failed", rid)

        rtype = receipt.get("type")
        if isinstance(rtype, str):
            seen_types.append(rtype)
        body = receipt.get("body")
        if not isinstance(body, dict):
            _err("malformed", "receipt body must be an object", rid)
            continue

        if rtype == "session.pass.created":
            pass_policy = body.get("policy_version")
        elif rtype == "task.decision":
            if pass_policy is not None and body.get("policy_version") != pass_policy:
                _err("policy_mismatch", "task.decision policy_version != session.pass.created policy_version", rid)
        elif rtype == "task.execution":
            sandbox_class = body.get("sandbox_class")
            if sandbox_class not in SUPPORTED_SANDBOX_CLASSES:
                _err("malformed", f"unsupported airlock sandbox_class: {sandbox_class!r}", rid)
            rp = body.get("runner_profile")
            if (
                not isinstance(rp, dict)
                or set(rp) != {"profile_id", "executable_digest", "invocation_digest"}
                or not isinstance(rp.get("profile_id"), str)
                or not rp["profile_id"]
                or not isinstance(rp.get("executable_digest"), str)
                or not _SHA256_RE.fullmatch(rp["executable_digest"])
                or not isinstance(rp.get("invocation_digest"), str)
                or not _SHA256_RE.fullmatch(rp["invocation_digest"])
            ):
                _err("malformed", "invalid task.execution runner_profile", rid)
        elif rtype == "state.commitment":
            if body.get("state_kind") != "chain-head":
                _err("malformed", "state.commitment state_kind must be 'chain-head'", rid)
            head_digest = body.get("head_digest")
            if not isinstance(head_digest, str) or not _SHA256_RE.fullmatch(head_digest):
                _err("malformed", "state.commitment head_digest must be sha256", rid)

    for required_type in (
        "session.pass.created",
        "task.decision",
        "task.execution",
        "state.commitment",
        "task.termination",
    ):
        if required_type not in seen_types:
            _err("missing_required_receipt", f"bundle missing required {required_type} receipt")

    chain_head = bundle.get("chain_head")
    last_receipt = receipts[-1] if isinstance(receipts[-1], dict) else {}
    if not isinstance(chain_head, dict):
        _err("malformed", "missing top-level chain_head")
    elif (
        chain_head.get("seq") != last_receipt.get("seq")
        or chain_head.get("receipt_id") != last_receipt.get("receipt_id")
        or chain_head.get("digest") != last_digest
    ):
        _err("head_mismatch", "chain_head does not match final receipt")

    valid = len(errors) == 0
    return {
        "valid": valid,
        "verdict": "TRUSTED" if valid else "UNTRUSTED",
        "spec": bundle.get("spec"),
        "task_id": task_id,
        "receipt_count": len(receipts),
        "types": seen_types,
        "issuers": sorted(issuers),
        "sandbox_class": sandbox_class,
        "chain_head": chain_head,
        "errors": errors,
    }


__all__ = [
    "SPEC_VERSION",
    "SUPPORTED_SANDBOX_CLASSES",
    "canonical_bytes",
    "compute_receipt_digest",
    "did_key_to_public_key",
    "emit_airlock_receipt_bundle",
    "generate_ed25519_did_key",
    "sha256_prefixed",
    "unsigned_receipt_view",
    "verify_airlock_receipt_bundle",
]
