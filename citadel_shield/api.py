"""citadel_shield.api — Zero-dependency ASGI & optional FastAPI endpoints for Citadel-Shield 3.1.

Aligned with `api.whitemagic.dev` and `mcp.whitemagic.dev`, with built-in x402 v2
payment gating (Base mainnet `eip155:8453`, USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
and SQLite-persistent PoWGate replay custody.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from citadel_shield.airlock_receipt import (
    emit_airlock_receipt_bundle,
    verify_airlock_receipt_bundle,
)
from citadel_shield.middleware import (
    CitadelShieldMiddleware,
    validate_host_header,
    validate_ssrf_url,
)
from defense import kekkai_ipi_sanitizer as kekkai_ipi
from defense import violet_pow_gate as vpg

CITADEL_VERSION = "3.1.0"
DEFAULT_API_HOST = "api.whitemagic.dev"
DEFAULT_MCP_HOST = "mcp.whitemagic.dev"
BASE_MAINNET_CAIP2 = "eip155:8453"
BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
DEFAULT_X402_PAY_TO = "0x000000000000000000000000000000000000dEaD"
MAX_API_BODY_BYTES = 2 * 1024 * 1024

DEFAULT_X402_ROUTES_MICRO_USDC: dict[str, int] = {
    "/v1/citadel/ipi/sanitize": 1000,   # $0.001 USDC
    "/v1/airlock/receipt": 5000,        # $0.005 USDC
    "/v1/violet/triage": 5000,          # $0.005 USDC
}

_API_ENDPOINTS: dict[str, str] = {
    "health": "/health",
    "x402_discovery": "/.well-known/x402",
    "pow_challenge": "/v1/citadel/pow/challenge",
    "pow_verify": "/v1/citadel/pow/verify",
    "ssrf_validate": "/v1/citadel/ssrf/validate",
    "ipi_sanitize": "/v1/citadel/ipi/sanitize",
    "airlock_receipt": "/v1/airlock/receipt",
    "airlock_verify": "/v1/airlock/verify",
    "violet_triage": "/v1/violet/triage",
}


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64_json_encode(obj: Any) -> str:
    return base64.b64encode(_canonical_json_bytes(obj)).decode("ascii")


def create_x402_test_payment_header(
    *,
    resource: str,
    amount: int | str,
    pay_to: str = DEFAULT_X402_PAY_TO,
    secret: bytes,
    payer: str = "0x1111111111111111111111111111111111111111",
    network: str = BASE_MAINNET_CAIP2,
    asset: str = BASE_USDC_ASSET,
    nonce: str | None = None,
    ts: int | None = None,
) -> str:
    """Create a local HMAC-SHA256 x402 v2 payment header value for testing & local settlement."""
    payload: dict[str, Any] = {
        "x402Version": 2,
        "scheme": "exact",
        "network": network,
        "asset": asset,
        "payTo": pay_to,
        "amount": str(amount),
        "resource": resource,
        "payer": payer,
        "nonce": nonce or secrets.token_hex(12),
        "ts": int(time.time() if ts is None else ts),
    }
    sig = hmac.new(secret, _canonical_json_bytes(payload), hashlib.sha256).hexdigest()
    signed_payload = {**payload, "hmac": sig}
    return _b64_json_encode(signed_payload)


class LocalHMACx402Verifier:
    """Built-in deterministic HMAC-SHA256 x402 verifier for local/test settlement."""

    def __init__(self, secret: bytes | None = None, ttl_seconds: int = 300) -> None:
        self.secret = secret if secret is not None else secrets.token_bytes(32)
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._seen_nonces: dict[str, int] = {}

    def __call__(self, header_value: str, requirement: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        try:
            raw = header_value.strip()
            if raw.startswith("{"):
                data = json.loads(raw)
            else:
                decoded = base64.b64decode(raw, validate=True)
                data = json.loads(decoded.decode("utf-8"))
        except Exception:
            return False, {"reason": "malformed_payment_header"}

        if not isinstance(data, dict):
            return False, {"reason": "malformed_payment_header"}

        sig = data.get("hmac")
        if not isinstance(sig, str) or len(sig) != 64:
            return False, {"reason": "missing_payment_hmac"}

        unsigned = {k: v for k, v in data.items() if k != "hmac"}
        expected_sig = hmac.new(self.secret, _canonical_json_bytes(unsigned), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False, {"reason": "invalid_payment_signature"}

        accept = (requirement.get("accepts") or [{}])[0]
        resource_url = (requirement.get("resource") or {}).get("url")
        if data.get("x402Version") != 2 or data.get("scheme") != "exact":
            return False, {"reason": "unsupported_x402_scheme"}
        if data.get("network") != accept.get("network"):
            return False, {"reason": "network_mismatch"}
        if str(data.get("asset", "")).lower() != str(accept.get("asset", "")).lower():
            return False, {"reason": "asset_mismatch"}
        if str(data.get("payTo", "")).lower() != str(accept.get("payTo", "")).lower():
            return False, {"reason": "recipient_mismatch"}
        if resource_url and data.get("resource") != resource_url:
            return False, {"reason": "resource_mismatch"}

        try:
            paid_amount = int(data.get("amount", -1))
            req_amount = int(accept.get("amount", 0))
        except (TypeError, ValueError):
            return False, {"reason": "invalid_payment_amount"}
        if paid_amount < req_amount:
            return False, {"reason": "insufficient_payment_amount"}

        ts = data.get("ts")
        now = int(time.time())
        if type(ts) is not int or now - ts > self.ttl_seconds or ts > now + 30:
            return False, {"reason": "payment_expired"}

        nonce = data.get("nonce")
        if not isinstance(nonce, str) or not nonce or len(nonce) > 128:
            return False, {"reason": "invalid_payment_nonce"}

        with self._lock:
            expired = [k for k, exp in self._seen_nonces.items() if exp <= now]
            for k in expired:
                self._seen_nonces.pop(k, None)
            if nonce in self._seen_nonces:
                return False, {"reason": "payment_replay_detected"}
            self._seen_nonces[nonce] = ts + self.ttl_seconds + 30

        return True, {
            "success": True,
            "network": accept.get("network"),
            "payer": str(data.get("payer", "")),
            "transaction": f"local-hmac:{nonce}",
            "amount": str(paid_amount),
        }


class CitadelService:
    """Shared deterministic defense & receipt service backing ASGI, FastAPI, and MCP."""

    def __init__(
        self,
        *,
        pow_replay_db_path: str | Path | None = None,
        pow_secret: bytes | None = None,
        pow_difficulty: int = 4,
        enable_x402: bool = False,
        x402_pay_to: str = DEFAULT_X402_PAY_TO,
        x402_verifier: Callable[[str, dict[str, Any]], Any] | None = None,
        x402_hmac_secret: bytes | None = None,
        x402_pricing: dict[str, int] | None = None,
        airlock_signing_seed: bytes | None = None,
        api_host: str = DEFAULT_API_HOST,
        mcp_host: str = DEFAULT_MCP_HOST,
    ) -> None:
        self.pow_difficulty = pow_difficulty
        self.pow_gate = vpg.PoWGate(
            secret=pow_secret,
            replay_db_path=pow_replay_db_path,
        )
        self.ipi_sanitizer = kekkai_ipi.KekkaiIPISanitizer(default_tool_name="citadel_api")
        self.enable_x402 = bool(enable_x402)
        self.x402_pay_to = x402_pay_to
        self.x402_pricing = dict(DEFAULT_X402_ROUTES_MICRO_USDC if x402_pricing is None else x402_pricing)
        self.x402_hmac_verifier = (
            None if x402_verifier is not None else LocalHMACx402Verifier(secret=x402_hmac_secret)
        )
        self.x402_verifier = x402_verifier if x402_verifier is not None else self.x402_hmac_verifier
        self.airlock_signing_seed = airlock_signing_seed
        self.api_host = api_host
        self.mcp_host = mcp_host

    def close(self) -> None:
        self.pow_gate.close()

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "citadel-shield",
            "version": CITADEL_VERSION,
            "api_host": self.api_host,
            "mcp_host": self.mcp_host,
            "x402_enabled": self.enable_x402,
            "endpoints": dict(_API_ENDPOINTS),
        }

    def x402_discovery(self) -> dict[str, Any]:
        routes = [
            {
                "method": "POST",
                "path": path,
                "network": BASE_MAINNET_CAIP2,
                "asset": BASE_USDC_ASSET,
                "amount": str(amount),
                "currency": "USDC",
                "decimals": 6,
                "payTo": self.x402_pay_to,
            }
            for path, amount in sorted(self.x402_pricing.items())
        ]
        return {
            "x402Version": 2,
            "service": "citadel-shield",
            "version": CITADEL_VERSION,
            "api_host": self.api_host,
            "mcp_host": self.mcp_host,
            "network": BASE_MAINNET_CAIP2,
            "asset": BASE_USDC_ASSET,
            "payTo": self.x402_pay_to,
            "enabled": self.enable_x402,
            "routes": routes,
        }

    def build_payment_requirement(self, path: str) -> dict[str, Any]:
        amount = self.x402_pricing[path]
        return {
            "x402Version": 2,
            "resource": {
                "url": path,
                "description": f"Citadel-Shield metered defense endpoint {path}",
                "mimeType": "application/json",
            },
            "accepts": [
                {
                    "scheme": "exact",
                    "network": BASE_MAINNET_CAIP2,
                    "amount": str(amount),
                    "asset": BASE_USDC_ASSET,
                    "payTo": self.x402_pay_to,
                    "maxTimeoutSeconds": 300,
                    "extra": {"name": "USD Coin", "version": "2"},
                }
            ],
        }

    def pow_challenge(self, *, client_ip: str = "127.0.0.1", difficulty: int | None = None) -> dict[str, Any]:
        diff = self.pow_difficulty if difficulty is None else difficulty
        challenge = self.pow_gate.generate_challenge(client_ip=client_ip, difficulty=diff)
        return {"challenge": challenge}

    def pow_verify(
        self,
        *,
        challenge: dict[str, Any],
        nonce: str,
        client_ip: str = "127.0.0.1",
        check_replay: bool = True,
    ) -> dict[str, Any]:
        verified, reason = self.pow_gate.verify_solution(
            challenge,
            nonce,
            client_ip,
            check_replay=check_replay,
        )
        return {
            "verified": verified,
            "reason": reason,
            "challenge_id": challenge.get("challenge_id") if isinstance(challenge, dict) else None,
        }

    def ssrf_validate(
        self,
        *,
        url: str,
        host: str | None = None,
        allowed_hosts: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        url_ok, url_reason = validate_ssrf_url(url)
        host_ok: bool | None = None
        host_reason: str | None = None
        if host is not None or allowed_hosts is not None:
            host_ok, host_reason = validate_host_header(host, allowed_hosts=allowed_hosts)
        allowed = url_ok and (host_ok if host_ok is not None else True)
        if not url_ok:
            reason = url_reason
        elif host_ok is False and host_reason is not None:
            reason = host_reason
        else:
            reason = "ok"
        return {
            "allowed": allowed,
            "reason": reason,
            "url_allowed": url_ok,
            "url_reason": url_reason,
            "host_allowed": host_ok,
            "host_reason": host_reason,
        }

    def ipi_sanitize(
        self,
        *,
        text: str,
        tool_name: str = "external_text",
        source_uri: str = "",
    ) -> dict[str, Any]:
        return self.ipi_sanitizer.sanitize_dict(text, tool_name=tool_name, source_uri=source_uri)

    def airlock_receipt(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        opts = dict(params or {})
        if "signing_seed" not in opts and self.airlock_signing_seed is not None:
            opts["signing_seed"] = self.airlock_signing_seed
        bundle = emit_airlock_receipt_bundle(**opts)
        return {
            "bundle": bundle,
            "chain_head": bundle["chain_head"],
            "spec": bundle["spec"],
            "task_id": bundle["task_id"],
            "verified": True,
        }

    def airlock_verify(self, payload: dict[str, Any]) -> dict[str, Any]:
        bundle = payload.get("bundle") if isinstance(payload, dict) and "bundle" in payload else payload
        return verify_airlock_receipt_bundle(bundle)

    def violet_triage(
        self,
        *,
        text: str | None = None,
        url: str | None = None,
        host: str | None = None,
        allowed_hosts: Iterable[str] | None = None,
        tool_name: str = "violet_triage",
        source_uri: str = "",
    ) -> dict[str, Any]:
        risk_signals: list[str] = []
        ipi_result: dict[str, Any] | None = None
        ssrf_result: dict[str, Any] | None = None
        host_result: dict[str, Any] | None = None

        if text is not None:
            ipi_result = self.ipi_sanitize(text=text, tool_name=tool_name, source_uri=source_uri)
            if ipi_result["quarantined"]:
                risk_signals.extend(ipi_result["injection_signals"] or ["ipi_quarantined"])

        if url is not None:
            ssrf_result = self.ssrf_validate(url=url, host=host, allowed_hosts=allowed_hosts)
            if not ssrf_result["allowed"]:
                risk_signals.append(f"ssrf:{ssrf_result['reason']}")
        elif host is not None or allowed_hosts is not None:
            host_ok, host_reason = validate_host_header(host, allowed_hosts=allowed_hosts)
            host_result = {"allowed": host_ok, "reason": host_reason}
            if not host_ok:
                risk_signals.append(f"host:{host_reason}")

        verdict = "BLOCK" if risk_signals else "PASS"
        return {
            "verdict": verdict,
            "blocked": verdict == "BLOCK",
            "risk_signals": risk_signals,
            "ipi": ipi_result,
            "ssrf": ssrf_result,
            "host": host_result,
        }


async def _read_asgi_json(receive: Callable) -> tuple[dict[str, Any] | None, int, str]:
    chunks: list[bytes] = []
    total = 0
    more_body = True
    while more_body:
        event = await receive()
        if event.get("type") == "http.disconnect":
            break
        chunk = event.get("body", b"")
        if isinstance(chunk, (bytes, bytearray)):
            total += len(chunk)
            if total > MAX_API_BODY_BYTES:
                return None, 413, "request_body_too_large"
            chunks.append(bytes(chunk))
        more_body = bool(event.get("more_body", False))
    raw = b"".join(chunks).strip()
    if not raw:
        return {}, 200, "ok"
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, 400, "invalid_json"
    if not isinstance(parsed, dict):
        return None, 400, "json_object_required"
    return parsed, 200, "ok"


async def _send_json(
    send: Callable,
    status: int,
    payload: Any,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"server", f"Citadel-Shield/{CITADEL_VERSION[:3]}".encode("ascii")),
        (b"x-citadel-defense", b"ACTIVE"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class _CitadelASGIApp:
    """Zero-dependency ASGI 3.0 router for Citadel-Shield 3.1."""

    def __init__(self, service: CitadelService) -> None:
        self.service = service

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        client = scope.get("client")
        client_ip = client[0] if client and isinstance(client[0], str) else "127.0.0.1"

        if method == "GET" and path == "/health":
            await _send_json(send, 200, self.service.health())
            return

        if method == "GET" and path == "/.well-known/x402":
            await _send_json(send, 200, self.service.x402_discovery())
            return

        if method != "POST":
            await _send_json(send, 404, {"error": "Not found", "path": path})
            return

        # x402 payment gate for metered endpoints
        extra_headers: list[tuple[bytes, bytes]] = []
        if self.service.enable_x402 and path in self.service.x402_pricing:
            requirement = self.service.build_payment_requirement(path)
            payment_header = None
            for raw_name, raw_val in scope.get("headers", []):
                name = bytes(raw_name).lower()
                if name in (b"payment-signature", b"x-payment"):
                    payment_header = bytes(raw_val).decode("latin-1", errors="ignore").strip()
                    break

            if not payment_header:
                req_b64 = _b64_json_encode(requirement).encode("ascii")
                await _send_json(
                    send,
                    402,
                    {"error": "Payment Required", "reason": "missing_payment_header", **requirement},
                    extra_headers=[(b"payment-required", req_b64)],
                )
                return

            verifier = self.service.x402_verifier
            assert verifier is not None
            outcome = verifier(payment_header, requirement)
            if isinstance(outcome, tuple):
                paid_ok, settlement_info = outcome
            else:
                paid_ok, settlement_info = bool(outcome), {"success": bool(outcome)}

            if not paid_ok:
                req_b64 = _b64_json_encode(requirement).encode("ascii")
                await _send_json(
                    send,
                    402,
                    {
                        "error": "Payment Required",
                        "reason": settlement_info.get("reason", "payment_verification_failed"),
                        **requirement,
                    },
                    extra_headers=[(b"payment-required", req_b64)],
                )
                return

            extra_headers.append((b"payment-response", _b64_json_encode(settlement_info).encode("ascii")))

        body, parse_status, parse_err = await _read_asgi_json(receive)
        if body is None:
            await _send_json(send, parse_status, {"error": parse_err})
            return

        try:
            if path == "/v1/citadel/pow/challenge":
                res = self.service.pow_challenge(
                    client_ip=str(body.get("client_ip") or client_ip),
                    difficulty=body.get("difficulty"),
                )
                await _send_json(send, 200, res, extra_headers)
                return

            if path == "/v1/citadel/pow/verify":
                if "challenge" not in body or "nonce" not in body:
                    await _send_json(send, 400, {"error": "challenge and nonce are required"})
                    return
                res = self.service.pow_verify(
                    challenge=body["challenge"],
                    nonce=body["nonce"],
                    client_ip=str(body.get("client_ip") or client_ip),
                    check_replay=bool(body.get("check_replay", True)),
                )
                await _send_json(send, 200, res, extra_headers)
                return

            if path == "/v1/citadel/ssrf/validate":
                if "url" not in body:
                    await _send_json(send, 400, {"error": "url is required"})
                    return
                res = self.service.ssrf_validate(
                    url=body["url"],
                    host=body.get("host"),
                    allowed_hosts=body.get("allowed_hosts"),
                )
                await _send_json(send, 200, res, extra_headers)
                return

            if path == "/v1/citadel/ipi/sanitize":
                if "text" not in body:
                    await _send_json(send, 400, {"error": "text is required"})
                    return
                res = self.service.ipi_sanitize(
                    text=body["text"],
                    tool_name=str(body.get("tool_name") or "external_text"),
                    source_uri=str(body.get("source_uri") or ""),
                )
                await _send_json(send, 200, res, extra_headers)
                return

            if path == "/v1/airlock/receipt":
                res = self.service.airlock_receipt(body)
                await _send_json(send, 200, res, extra_headers)
                return

            if path == "/v1/airlock/verify":
                res = self.service.airlock_verify(body)
                await _send_json(send, 200, res, extra_headers)
                return

            if path == "/v1/violet/triage":
                res = self.service.violet_triage(
                    text=body.get("text"),
                    url=body.get("url"),
                    host=body.get("host"),
                    allowed_hosts=body.get("allowed_hosts"),
                    tool_name=str(body.get("tool_name") or "violet_triage"),
                    source_uri=str(body.get("source_uri") or ""),
                )
                await _send_json(send, 200, res, extra_headers)
                return

            await _send_json(send, 404, {"error": "Not found", "path": path})
        except (ValueError, TypeError) as exc:
            await _send_json(send, 400, {"error": str(exc)})


def create_citadel_asgi_app(
    *,
    pow_replay_db_path: str | Path | None = None,
    pow_secret: bytes | None = None,
    pow_difficulty: int = 4,
    enable_deception: bool = True,
    enable_pow_gate: bool = False,
    enable_ipi_guard: bool = False,
    allowed_hosts: Iterable[str] | None = None,
    enable_x402: bool = False,
    x402_pay_to: str = DEFAULT_X402_PAY_TO,
    x402_verifier: Callable[[str, dict[str, Any]], Any] | None = None,
    x402_hmac_secret: bytes | None = None,
    x402_pricing: dict[str, int] | None = None,
    airlock_signing_seed: bytes | None = None,
    api_host: str = DEFAULT_API_HOST,
    mcp_host: str = DEFAULT_MCP_HOST,
) -> CitadelShieldMiddleware:
    """Create a zero-dependency ASGI app wrapped in `CitadelShieldMiddleware`."""
    service = CitadelService(
        pow_replay_db_path=pow_replay_db_path,
        pow_secret=pow_secret,
        pow_difficulty=pow_difficulty,
        enable_x402=enable_x402,
        x402_pay_to=x402_pay_to,
        x402_verifier=x402_verifier,
        x402_hmac_secret=x402_hmac_secret,
        x402_pricing=x402_pricing,
        airlock_signing_seed=airlock_signing_seed,
        api_host=api_host,
        mcp_host=mcp_host,
    )
    inner = _CitadelASGIApp(service)
    middleware = CitadelShieldMiddleware(
        inner,
        enable_deception=enable_deception,
        enable_pow_gate=enable_pow_gate,
        pow_difficulty=pow_difficulty,
        pow_gate=service.pow_gate if enable_pow_gate else None,
        pow_replay_db_path=pow_replay_db_path,
        allowed_hosts=allowed_hosts,
        enable_ipi_guard=enable_ipi_guard,
    )
    middleware.service = service  # type: ignore[attr-defined]
    if middleware.pow_gate is None:
        middleware.pow_gate = service.pow_gate
    return middleware


def create_citadel_fastapi_app(
    *,
    pow_replay_db_path: str | Path | None = None,
    pow_secret: bytes | None = None,
    pow_difficulty: int = 4,
    enable_deception: bool = True,
    enable_pow_gate: bool = False,
    enable_ipi_guard: bool = False,
    allowed_hosts: Iterable[str] | None = None,
    enable_x402: bool = False,
    x402_pay_to: str = DEFAULT_X402_PAY_TO,
    x402_verifier: Callable[[str, dict[str, Any]], Any] | None = None,
    x402_hmac_secret: bytes | None = None,
    x402_pricing: dict[str, int] | None = None,
    airlock_signing_seed: bytes | None = None,
    api_host: str = DEFAULT_API_HOST,
    mcp_host: str = DEFAULT_MCP_HOST,
) -> Any:
    """Create a FastAPI app exposing all Citadel-Shield 3.1 endpoints (requires `fastapi`)."""
    try:
        from fastapi import FastAPI, Request
        from fastapi.responses import JSONResponse
    except ImportError as exc:
        raise ImportError(
            "fastapi is required for create_citadel_fastapi_app(); "
            "install with `pip install fastapi` or use create_citadel_asgi_app() for zero-dependency ASGI."
        ) from exc

    service = CitadelService(
        pow_replay_db_path=pow_replay_db_path,
        pow_secret=pow_secret,
        pow_difficulty=pow_difficulty,
        enable_x402=enable_x402,
        x402_pay_to=x402_pay_to,
        x402_verifier=x402_verifier,
        x402_hmac_secret=x402_hmac_secret,
        x402_pricing=x402_pricing,
        airlock_signing_seed=airlock_signing_seed,
        api_host=api_host,
        mcp_host=mcp_host,
    )

    app = FastAPI(title="Citadel-Shield API", version=CITADEL_VERSION)
    app.state.citadel_service = service

    @app.get("/health")
    async def _health() -> dict[str, Any]:
        return service.health()

    @app.get("/.well-known/x402")
    async def _x402_discovery() -> dict[str, Any]:
        return service.x402_discovery()

    @app.post("/v1/citadel/pow/challenge")
    async def _pow_challenge(request: Request) -> JSONResponse:
        body = await request.json()
        client_ip = str(body.get("client_ip") or (request.client.host if request.client else "127.0.0.1"))
        return JSONResponse(service.pow_challenge(client_ip=client_ip, difficulty=body.get("difficulty")))

    @app.post("/v1/citadel/pow/verify")
    async def _pow_verify(request: Request) -> JSONResponse:
        body = await request.json()
        client_ip = str(body.get("client_ip") or (request.client.host if request.client else "127.0.0.1"))
        return JSONResponse(
            service.pow_verify(
                challenge=body["challenge"],
                nonce=body["nonce"],
                client_ip=client_ip,
                check_replay=bool(body.get("check_replay", True)),
            )
        )

    @app.post("/v1/citadel/ssrf/validate")
    async def _ssrf_validate(request: Request) -> JSONResponse:
        body = await request.json()
        return JSONResponse(
            service.ssrf_validate(
                url=body["url"],
                host=body.get("host"),
                allowed_hosts=body.get("allowed_hosts"),
            )
        )

    def _check_x402(request: Request, path: str) -> tuple[JSONResponse | None, dict[str, str]]:
        if not service.enable_x402 or path not in service.x402_pricing:
            return None, {}
        requirement = service.build_payment_requirement(path)
        hdr = request.headers.get("payment-signature") or request.headers.get("x-payment")
        if not hdr:
            return JSONResponse(
                {"error": "Payment Required", "reason": "missing_payment_header", **requirement},
                status_code=402,
                headers={"PAYMENT-REQUIRED": _b64_json_encode(requirement)},
            ), {}
        verifier = service.x402_verifier
        assert verifier is not None
        outcome = verifier(hdr.strip(), requirement)
        paid_ok, info = outcome if isinstance(outcome, tuple) else (bool(outcome), {"success": bool(outcome)})
        if not paid_ok:
            return JSONResponse(
                {"error": "Payment Required", "reason": info.get("reason", "payment_verification_failed"), **requirement},
                status_code=402,
                headers={"PAYMENT-REQUIRED": _b64_json_encode(requirement)},
            ), {}
        return None, {"PAYMENT-RESPONSE": _b64_json_encode(info)}

    @app.post("/v1/citadel/ipi/sanitize")
    async def _ipi_sanitize(request: Request) -> JSONResponse:
        err_resp, pay_hdrs = _check_x402(request, "/v1/citadel/ipi/sanitize")
        if err_resp is not None:
            return err_resp
        body = await request.json()
        return JSONResponse(
            service.ipi_sanitize(
                text=body["text"],
                tool_name=str(body.get("tool_name") or "external_text"),
                source_uri=str(body.get("source_uri") or ""),
            ),
            headers=pay_hdrs,
        )

    @app.post("/v1/airlock/receipt")
    async def _airlock_receipt(request: Request) -> JSONResponse:
        err_resp, pay_hdrs = _check_x402(request, "/v1/airlock/receipt")
        if err_resp is not None:
            return err_resp
        body = await request.json()
        return JSONResponse(service.airlock_receipt(body), headers=pay_hdrs)

    @app.post("/v1/airlock/verify")
    async def _airlock_verify(request: Request) -> JSONResponse:
        body = await request.json()
        return JSONResponse(service.airlock_verify(body))

    @app.post("/v1/violet/triage")
    async def _violet_triage(request: Request) -> JSONResponse:
        err_resp, pay_hdrs = _check_x402(request, "/v1/violet/triage")
        if err_resp is not None:
            return err_resp
        body = await request.json()
        return JSONResponse(
            service.violet_triage(
                text=body.get("text"),
                url=body.get("url"),
                host=body.get("host"),
                allowed_hosts=body.get("allowed_hosts"),
                tool_name=str(body.get("tool_name") or "violet_triage"),
                source_uri=str(body.get("source_uri") or ""),
            ),
            headers=pay_hdrs,
        )

    app.add_middleware(
        CitadelShieldMiddleware,
        enable_deception=enable_deception,
        enable_pow_gate=enable_pow_gate,
        pow_difficulty=pow_difficulty,
        pow_gate=service.pow_gate if enable_pow_gate else None,
        pow_replay_db_path=pow_replay_db_path,
        allowed_hosts=allowed_hosts,
        enable_ipi_guard=enable_ipi_guard,
    )
    return app


__all__ = [
    "BASE_MAINNET_CAIP2",
    "BASE_USDC_ASSET",
    "CITADEL_VERSION",
    "DEFAULT_API_HOST",
    "DEFAULT_MCP_HOST",
    "DEFAULT_X402_PAY_TO",
    "DEFAULT_X402_ROUTES_MICRO_USDC",
    "CitadelService",
    "LocalHMACx402Verifier",
    "create_citadel_asgi_app",
    "create_citadel_fastapi_app",
    "create_x402_test_payment_header",
]
