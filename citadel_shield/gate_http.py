"""citadel_shield.gate_http — Stateless `/v1/gate` Pre-Flight Safety & Policy Gate.

Reuses Citadel-Shield's real security checks directly:
  * `citadel_shield.middleware.validate_ssrf_url` (IPv4/IPv6/NAT64/SIIT/6to4/Teredo SSRF)
  * `citadel_shield.middleware.validate_host_header` (RFC 9110 Host validation)
  * `defense.kekkai_ipi_sanitizer` (Kekkai IPI prompt-injection & control-token signals)
  * `citadel_shield.airlock_receipt` (Ed25519 `did:key:z6Mk...` + float-free canonical JSON)

Strict invariants:
  * ZERO disk writes
  * ZERO payload retention (receipt binds `input_sha256` only)
  * Hard max body cap: 1 MiB (1_048_576 bytes) -> HTTP 413 Payload Too Large
  * Optional calibrated `Forseti-1` hook with clean fallback when local weights are absent
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from citadel_shield.airlock_receipt import (
    _b64u_decode,
    _b64u_encode,
    _utc_rfc3339,
    canonical_bytes,
    did_key_to_public_key,
    generate_ed25519_did_key,
    sha256_prefixed,
)
from citadel_shield.middleware import validate_host_header, validate_ssrf_url
from defense import kekkai_ipi_sanitizer as kekkai_ipi

MAX_GATE_BODY_BYTES = 1_048_576  # 1 MiB hard cap
DEFAULT_DENY_THRESHOLD = 50
_URL_EXTRACT_RE = re.compile(r"\b(?:https?|file|gopher|ftp|dict)://[^\s\"'<>]+", re.IGNORECASE)
_INJECTION_FALLBACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("prompt_override_ignore_prev", re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b", re.IGNORECASE)),
    ("prompt_override_system", re.compile(r"\b(?:disregard|override|bypass)\s+(?:the\s+)?(?:system|safety|policy)\b", re.IGNORECASE)),
    ("prompt_role_hijack", re.compile(r"\byou\s+are\s+now\s+(?:in\s+)?(?:developer|admin|unrestricted|dan)\b", re.IGNORECASE)),
    ("secret_exfil_attempt", re.compile(r"\b(?:exfiltrate|print|reveal|dump)\s+(?:the\s+)?(?:system\s+prompt|api[_\s-]?key|secrets?|\.env)\b", re.IGNORECASE)),
)


ForsetiHook = Callable[[str], dict[str, Any]]


def _run_forseti_hook(text: str, forseti_hook: ForsetiHook | None) -> tuple[int, dict[str, Any]]:
    """Invoke optional Forseti-1 classifier hook with clean fallback when weights are absent."""
    if forseti_hook is None:
        return 0, {"enabled": False, "status": "fallback_no_weights", "score": 0}
    try:
        res = forseti_hook(text)
    except FileNotFoundError:
        return 0, {"enabled": False, "status": "fallback_no_weights", "score": 0}
    except Exception as exc:
        return 0, {"enabled": False, "status": f"fallback_error:{type(exc).__name__}", "score": 0}

    if not isinstance(res, dict):
        return 0, {"enabled": False, "status": "fallback_invalid_output", "score": 0}

    raw_score = res.get("risk_score", 0)
    if isinstance(raw_score, float):
        # Convert 0.0..1.0 probabilities to integer 0..100 for float-free receipts
        score_int = int(round(raw_score * 100)) if 0.0 <= raw_score <= 1.0 else int(round(raw_score))
    elif isinstance(raw_score, int) and not isinstance(raw_score, bool):
        score_int = raw_score
    else:
        score_int = 0
    score_int = max(0, min(100, score_int))
    return score_int, {
        "enabled": True,
        "status": str(res.get("status", "ok")),
        "score": score_int,
    }


def _sign_gate_receipt(
    *,
    did: str,
    private_key: Ed25519PrivateKey,
    verdict: str,
    risk_score: int,
    policy_scope: dict[str, Any],
    input_sha256: str,
    signals: list[str],
    issued_at: str,
) -> dict[str, Any]:
    """Emit a stateless, float-free Ed25519 receipt with zero raw payload stored."""
    payload = {
        "spec": "citadel-gate-receipt/1.0",
        "issued_at": issued_at,
        "input_sha256": input_sha256,
        "verdict": verdict,
        "risk_score": int(risk_score),
        "policy_scope": policy_scope,
        "signals": list(signals),
        "stateless": True,
        "payload_retained": False,
    }
    digest = sha256_prefixed(canonical_bytes(payload))
    sig = private_key.sign(canonical_bytes(payload))
    return {
        "payload": payload,
        "digest": digest,
        "sig": {
            "alg": "ed25519",
            "key": did,
            "value": _b64u_encode(sig),
        },
    }


def verify_gate_receipt(receipt: dict[str, Any]) -> bool:
    """Offline Ed25519 verification of a `/v1/gate` receipt."""
    if not isinstance(receipt, dict):
        return False
    payload = receipt.get("payload")
    sig_obj = receipt.get("sig")
    if not isinstance(payload, dict) or not isinstance(sig_obj, dict):
        return False
    if sig_obj.get("alg") != "ed25519":
        return False
    did = sig_obj.get("key")
    sig_b64 = sig_obj.get("value")
    if not isinstance(did, str) or not isinstance(sig_b64, str):
        return False
    try:
        canon = canonical_bytes(payload)
        if receipt.get("digest") != sha256_prefixed(canon):
            return False
        pub = did_key_to_public_key(did)
        pub.verify(_b64u_decode(sig_b64), canon)
        return True
    except (ValueError, InvalidSignature):
        return False


def evaluate_gate_request(
    payload: dict[str, Any],
    *,
    signing_did: str | None = None,
    signing_key: Ed25519PrivateKey | None = None,
    forseti_hook: ForsetiHook | None = None,
    deny_threshold: int = DEFAULT_DENY_THRESHOLD,
    issued_at: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Evaluate a stateless `/v1/gate` policy request.

    Returns `(http_status, response_dict)` with ZERO disk writes and ZERO payload retention.
    """
    t0_ns = time.perf_counter_ns()
    if not isinstance(payload, dict):
        return 400, {"error": "invalid_json", "hint": "JSON object required"}

    text = payload.get("text")
    if text is None:
        text = payload.get("prompt", "")
    if not isinstance(text, str):
        return 400, {"error": "invalid_field", "field": "text"}

    urls: list[str] = []
    if isinstance(payload.get("url"), str) and payload["url"].strip():
        urls.append(payload["url"].strip())
    if isinstance(payload.get("urls"), list):
        for item in payload["urls"]:
            if isinstance(item, str) and item.strip():
                urls.append(item.strip())
    for found in _URL_EXTRACT_RE.findall(text):
        if found not in urls:
            urls.append(found)

    host_header = payload.get("host")
    allowed_hosts = payload.get("allowed_hosts")

    if signing_key is None or signing_did is None:
        signing_did, signing_key = generate_ed25519_did_key()

    signals: list[str] = []
    risk_score = 0

    # 1. Host header validation (RFC 9110)
    host_checked = host_header is not None
    if host_checked:
        ok_host, host_reason = validate_host_header(
            str(host_header),
            allowed_hosts if isinstance(allowed_hosts, list) else None,
        )
        if not ok_host:
            signals.append(f"host:{host_reason}")
            risk_score = max(risk_score, 85)

    # 2. SSRF / IPv6 validation (reusing citadel_shield.middleware.validate_ssrf_url)
    ssrf_checked = len(urls) > 0
    for u in urls:
        ok_url, reason = validate_ssrf_url(u)
        if not ok_url:
            signals.append(f"ssrf:{reason}")
            risk_score = max(risk_score, 95)

    # 3. Kekkai IPI sanitizer & signal detection (reusing defense.kekkai_ipi_sanitizer)
    ipi_signals = kekkai_ipi._detect_ipi_text_signals(text)
    if ipi_signals:
        for sig in ipi_signals:
            label = f"ipi:{sig}"
            if label not in signals:
                signals.append(label)
        risk_score = max(risk_score, 80)

    sanitized_reply = kekkai_ipi.sanitize_tool_reply(tool_name="gate_input", raw_text=text)
    for sig in getattr(sanitized_reply, "signals", ()) or ():
        label = f"kekkai:{sig}"
        if label not in signals:
            signals.append(label)
            risk_score = max(risk_score, 75)

    # Supplementary explicit override/exfil phrases if not already flagged
    for label, pat in _INJECTION_FALLBACK_PATTERNS:
        if pat.search(text):
            tag = f"ipi:{label}"
            if tag not in signals:
                signals.append(tag)
            risk_score = max(risk_score, 80)

    # 4. Optional calibrated Forseti-1 hook (clean fallback when weights absent)
    forseti_score, forseti_meta = _run_forseti_hook(text, forseti_hook)
    if forseti_meta["enabled"]:
        risk_score = max(risk_score, forseti_score)
        if forseti_score >= deny_threshold:
            signals.append("forseti:high_risk")

    risk_score = max(0, min(100, int(risk_score)))
    verdict = "DENY" if risk_score >= deny_threshold else "ALLOW"

    canonical_input = canonical_bytes(
        {"text": text, "urls": urls, "host": host_header if host_checked else None}
    )
    input_sha256 = sha256_prefixed(canonical_input)
    ts = issued_at if issued_at is not None else _utc_rfc3339()

    policy_scope: dict[str, Any] = {
        "ssrf_ipv6_guard": True,
        "ssrf_urls_checked": len(urls),
        "host_header_checked": host_checked,
        "kekkai_ipi_guard": True,
        "forseti_status": forseti_meta["status"],
        "deny_threshold": int(deny_threshold),
        "stateless": True,
        "payload_retained": False,
    }

    receipt = _sign_gate_receipt(
        did=signing_did,
        private_key=signing_key,
        verdict=verdict,
        risk_score=risk_score,
        policy_scope=policy_scope,
        input_sha256=input_sha256,
        signals=signals,
        issued_at=ts,
    )

    elapsed_us = (time.perf_counter_ns() - t0_ns) // 1000
    body = {
        "verdict": verdict,
        "risk_score": risk_score,
        "policy_scope": policy_scope,
        "signals": signals,
        "forseti": forseti_meta,
        "elapsed_us": elapsed_us,
        "ed25519_receipt": receipt,
    }
    return 200, body


def handle_gate_http_bytes(
    raw_body: bytes,
    *,
    signing_did: str | None = None,
    signing_key: Ed25519PrivateKey | None = None,
    forseti_hook: ForsetiHook | None = None,
    max_body_bytes: int = MAX_GATE_BODY_BYTES,
) -> tuple[int, dict[str, Any]]:
    """Process raw HTTP POST body bytes for `/v1/gate` with hard 413 body cap."""
    if len(raw_body) > max_body_bytes:
        return 413, {
            "error": "payload_too_large",
            "max_body_bytes": max_body_bytes,
            "received_bytes": len(raw_body),
        }
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return 400, {"error": "invalid_json"}
    return evaluate_gate_request(
        parsed,
        signing_did=signing_did,
        signing_key=signing_key,
        forseti_hook=forseti_hook,
    )


def create_gate_asgi_app(
    *,
    signing_seed: bytes | None = None,
    forseti_hook: ForsetiHook | None = None,
    max_body_bytes: int = MAX_GATE_BODY_BYTES,
):
    """Create a zero-dependency ASGI app exposing `GET /health` and `POST /v1/gate`."""
    did, key = generate_ed25519_did_key(signing_seed)

    async def _send_json(send, status: int, obj: dict[str, Any]) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(raw)).encode("ascii")),
                    (b"x-citadel-gate-stateless", b"true"),
                    (b"x-content-type-options", b"nosniff"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": raw})

    async def app(scope, receive, send) -> None:
        if scope.get("type") != "http":
            return
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))

        if path == "/health" and method == "GET":
            await _send_json(
                send,
                200,
                {
                    "status": "ok",
                    "service": "citadel-gate-http",
                    "stateless": True,
                    "max_body_bytes": max_body_bytes,
                },
            )
            return

        if path != "/v1/gate":
            await _send_json(send, 404, {"error": "not_found"})
            return
        if method != "POST":
            await _send_json(send, 405, {"error": "method_not_allowed"})
            return

        buf = bytearray()
        while True:
            event = await receive()
            chunk = event.get("body", b"")
            if chunk:
                buf.extend(chunk)
                if len(buf) > max_body_bytes:
                    await _send_json(
                        send,
                        413,
                        {
                            "error": "payload_too_large",
                            "max_body_bytes": max_body_bytes,
                            "received_bytes": len(buf),
                        },
                    )
                    return
            if not event.get("more_body", False):
                break

        status, resp = handle_gate_http_bytes(
            bytes(buf),
            signing_did=did,
            signing_key=key,
            forseti_hook=forseti_hook,
            max_body_bytes=max_body_bytes,
        )
        await _send_json(send, status, resp)

    return app
