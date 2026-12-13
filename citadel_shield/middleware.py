"""citadel_shield.middleware — Drop-in ASGI / FastAPI Middleware for Citadel Active Defense.

Provides optional decoys and client puzzle admission for Python ASGI applications:
  * Intercepts hostile probe paths (/.env, /wp-admin, /latest/meta-data, /api/v1/namespaces)
  * Serves realistic procedural digital twin decoys with watermarked canaries
  * Requires verified, single-use PoW solutions on /api/heavy routes when enabled

Usage:
    from fastapi import FastAPI
    from citadel_shield.middleware import CitadelShieldMiddleware

    app = FastAPI()
    app.add_middleware(CitadelShieldMiddleware, enable_pow_gate=True, pow_difficulty=4)
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import pathlib
import sys
from typing import Callable, Iterable
from urllib.parse import unquote_plus, urlparse

# Ensure local imports resolve
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "defense"))

try:
    import violet_digital_twin as vdt
except ImportError:
    vdt = None

from defense import kekkai_ipi_sanitizer as kekkai_ipi
from defense import violet_pow_gate as vpg

logger = logging.getLogger("citadel_shield")

DEFAULT_DECOY_PATHS = {
    "/.env", "/.env.local", "/.env.production", "/latest/meta-data",
    "/computeMetadata/v1", "/wp-admin", "/wp-login.php", "/xmlrpc.php",
    "/api/v1/namespaces", "/v1.24/containers/json", "/aws/credentials"
}
MAX_POW_HEADER_BYTES = 4096
MAX_IPI_BODY_BYTES = 1_048_576
ADMISSION_HEADER_NAMES = frozenset({
    b"x-citadel-pow-solution",
    b"x-citadel-admission",
    b"x-citadel-token",
    b"x-citadel-spa",
    b"authorization",
    b"proxy-authorization",
})
_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_SIIT_TRANSLATED_NET = ipaddress.IPv6Network("::ffff:0:0/96")


def _has_rfc9110_ctl_or_del(raw: bytes) -> bool:
    """Return True if raw contains NUL (0x00), C0 controls (0x00-0x1F), or DEL (0x7F)."""
    return any(b <= 0x1F or b == 0x7F for b in raw)


def _is_admission_header(name: bytes) -> bool:
    """Return True if header name is X-Citadel-PoW-Solution or another admission header."""
    low = name.lower()
    return low in ADMISSION_HEADER_NAMES or low.startswith(b"x-citadel-")


def validate_host_header(
    host_header: str | None,
    allowed_hosts: Iterable[str] | None = None,
) -> tuple[bool, str]:
    """Validate an HTTP Host header against RFC 9110 syntax and an optional allowlist."""
    if host_header is None or not str(host_header).strip():
        return False, "missing_host_header"
    raw = str(host_header).strip()
    if any(ord(ch) <= 0x1F or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        return False, "invalid_host_header"
    if "@" in raw or "/" in raw or "\\" in raw or "?" in raw or "#" in raw:
        return False, "invalid_host_header"
    # Validate host[:port] syntax including bracketed IPv6
    if raw.startswith("["):
        end_br = raw.find("]")
        if end_br <= 1:
            return False, "invalid_host_header"
        host_part = raw[1:end_br]
        rest = raw[end_br + 1 :]
        try:
            ipaddress.ip_address(host_part.split("%", 1)[0])
        except ValueError:
            return False, "invalid_host_header"
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return False, "invalid_host_header"
            port = int(rest[1:])
            if not (1 <= port <= 65535):
                return False, "invalid_host_header"
    else:
        if raw.count(":") > 1:
            return False, "invalid_host_header"
        if ":" in raw:
            host_part, port_str = raw.split(":", 1)
            if not host_part or not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                return False, "invalid_host_header"
    if allowed_hosts is not None:
        allowed_norm = {str(h).strip().lower() for h in allowed_hosts if str(h).strip()}
        if raw.lower() not in allowed_norm:
            return False, "host_not_allowed"
    return True, "ok"


def _is_non_global_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_non_global_ip(addr.ipv4_mapped)
        # RFC 8215 local-use NAT64 is always non-global
        if addr in _NAT64_LOCAL_NET:
            return True
        # RFC 6052 well-known NAT64 (64:ff9b::/96) and SIIT / IPv4-translated (::ffff:0:0/96)
        if addr in _NAT64_WELL_KNOWN_NET or addr in _SIIT_TRANSLATED_NET:
            return _is_non_global_ip(ipaddress.IPv4Address(addr.packed[12:]))
        # 6to4 (2002::/16) embedded IPv4
        if addr.sixtofour is not None and _is_non_global_ip(addr.sixtofour):
            return True
        # Teredo (2001::/32) embedded server & client IPv4
        if addr.teredo is not None:
            server_ip, client_ip = addr.teredo
            if _is_non_global_ip(server_ip) or _is_non_global_ip(client_ip):
                return True
        # Check IPv4-compatible IPv6 (::w.x.y.z)
        if addr.packed[:12] == b"\x00" * 12 and int(addr) > 1:
            v4 = ipaddress.IPv4Address(addr.packed[12:])
            return _is_non_global_ip(v4)
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def _parse_ipv4_component(part: str) -> int | None:
    """Parse one inet_aton component (decimal, 0x hex, or 0-prefixed octal)."""
    if not part:
        return None
    try:
        if part.startswith("0x"):
            if len(part) == 2 or any(c not in "0123456789abcdef" for c in part[2:]):
                return None
            return int(part, 16)
        if len(part) > 1 and part.startswith("0") and all(c in "01234567" for c in part):
            return int(part, 8)
        if part.isdigit():
            return int(part, 10)
    except ValueError:
        return None
    return None


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Decode decimal, hex, octal, and short-form IPv4 literals.

    Returns None when ``host`` is not an IPv4 literal (ordinary DNS names).
    """
    if "." not in host:
        if not (host.isdigit() or host.startswith("0x") or (host.startswith("0") and len(host) > 1)):
            return None
        value = _parse_ipv4_component(host)
        if value is None or value > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(value)
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values: list[int] = []
    for part in parts:
        value = _parse_ipv4_component(part)
        if value is None:
            return None
        values.append(value)
    if len(values) == 2:
        if values[0] > 0xFF or values[1] > 0xFFFFFF:
            return None
        packed = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if values[0] > 0xFF or values[1] > 0xFF or values[2] > 0xFFFF:
            return None
        packed = (values[0] << 24) | (values[1] << 16) | values[2]
    elif len(values) == 4:
        if any(v > 0xFF for v in values):
            return None
        packed = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]
    else:
        packed = values[0]
        if packed > 0xFFFFFFFF:
            return None
    return ipaddress.IPv4Address(packed)


def validate_ssrf_url(url: str) -> tuple[bool, str]:
    """Fail-closed URL validation blocking non-http(s), loopback, link-local, and IPv6-mapped SSRF."""
    raw = str(url or "").strip()
    if not raw or any(ord(ch) <= 0x1F or ord(ch) == 0x7F for ch in raw):
        return False, "invalid_url"
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, "disallowed_scheme"
    if parsed.username is not None or parsed.password is not None:
        return False, "userinfo_not_allowed"
    hostname = parsed.hostname
    if not hostname:
        return False, "missing_hostname"
    low_host = hostname.lower().rstrip(".")
    if low_host in ("localhost", "ip6-localhost", "ip6-loopback") or low_host.endswith(".localhost"):
        return False, "blocked_non_global_ip"
    host_no_zone = low_host.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(host_no_zone)
        if _is_non_global_ip(addr):
            return False, "blocked_non_global_ip"
        return True, "ok"
    except ValueError:
        pass
    # inet_aton decimal / hex / octal and short forms (2130706433, 0x7f000001, 0177.0.0.1, 127.1).
    obfuscated = _parse_obfuscated_ipv4(low_host)
    if obfuscated is not None:
        if _is_non_global_ip(obfuscated):
            return False, "blocked_non_global_ip"
        return True, "ok"
    return True, "ok"


class CitadelShieldMiddleware:
    """Drop-in ASGI middleware providing automated deception and client puzzles."""

    def __init__(
        self,
        app: Callable,
        enable_deception: bool = True,
        enable_pow_gate: bool = False,
        pow_difficulty: int = 4,
        decoy_paths: set[str] | None = None,
        state_dir: pathlib.Path | None = None,
        protected_prefixes: tuple[str, ...] = ("/api/heavy",),
        pow_gate: vpg.PoWGate | None = None,
        pow_replay_db_path: pathlib.Path | str | None = None,
        allowed_hosts: Iterable[str] | None = None,
        enable_ipi_guard: bool = False,
        max_ipi_body_bytes: int = MAX_IPI_BODY_BYTES,
    ):
        self.app = app
        self.enable_deception = enable_deception
        self.enable_pow_gate = enable_pow_gate
        self.pow_difficulty = pow_difficulty
        self.enable_ipi_guard = bool(enable_ipi_guard)
        self.max_ipi_body_bytes = int(max_ipi_body_bytes)
        if (not isinstance(protected_prefixes, tuple) or not protected_prefixes or
                any(not isinstance(prefix, str) or not prefix.startswith("/") or
                    "?" in prefix or "#" in prefix for prefix in protected_prefixes)):
            raise ValueError("protected_prefixes must be a nonempty tuple of absolute path prefixes")
        self.protected_prefixes = tuple(prefix.rstrip("/") or "/" for prefix in protected_prefixes)
        self.admission_counts: dict[str, int] = {}
        self.decoy_paths = decoy_paths or DEFAULT_DECOY_PATHS
        self.state_dir = state_dir or pathlib.Path(os.environ.get("VIOLET_STATE_DIR", "/tmp/citadel"))
        self.pow_replay_db_path = pow_replay_db_path
        self.allowed_hosts = tuple(allowed_hosts) if allowed_hosts is not None else None

        self.twin = None
        self.pow_gate = None
        if self.enable_deception:
            try:
                self.twin = vdt.ProceduralDigitalTwin()
            except Exception as e:
                logger.warning("Could not initialize ProceduralDigitalTwin: %s", e)

        if self.enable_pow_gate:
            if (type(pow_difficulty) is not int or
                    not vpg.MIN_POW_DIFFICULTY <= pow_difficulty <= vpg.MAX_POW_DIFFICULTY):
                raise ValueError("pow_difficulty must be an integer between 1 and 8")
            # An explicitly enabled protection must not silently become passthrough.
            if pow_gate is not None:
                self.pow_gate = pow_gate
            elif pow_replay_db_path is not None:
                self.pow_gate = vpg.PoWGate(replay_db_path=pow_replay_db_path)
            else:
                self.pow_gate = vpg.PoWGate()

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # 0. RFC 9110 header hygiene: reject NUL, C0 controls (0x00-0x1F), and DEL (0x7F)
        #    in X-Citadel-PoW-Solution and admission headers before any parsing or routing.
        for raw_name, raw_value in scope.get("headers", []):
            name_bytes = bytes(raw_name) if isinstance(raw_name, (bytes, bytearray)) else str(raw_name).encode("latin-1", errors="ignore")
            val_bytes = bytes(raw_value) if isinstance(raw_value, (bytes, bytearray)) else str(raw_value).encode("latin-1", errors="ignore")
            if _is_admission_header(name_bytes) and (_has_rfc9110_ctl_or_del(name_bytes) or _has_rfc9110_ctl_or_del(val_bytes)):
                self.admission_counts["invalid_header_control_chars"] = (
                    self.admission_counts.get("invalid_header_control_chars", 0) + 1
                )
                await self._send_response(
                    send,
                    400,
                    b"application/json",
                    b'{"error":"Invalid control character in admission header","reason":"invalid_header_control_chars"}',
                )
                return

        if self.allowed_hosts is not None:
            host_vals = [
                (bytes(v) if isinstance(v, (bytes, bytearray)) else str(v).encode("latin-1", errors="ignore")).decode("latin-1", errors="ignore")
                for n, v in scope.get("headers", [])
                if (bytes(n) if isinstance(n, (bytes, bytearray)) else str(n).encode("latin-1", errors="ignore")).lower() == b"host"
            ]
            host_ok, host_reason = validate_host_header(
                host_vals[0] if len(host_vals) == 1 else (None if not host_vals else "\n"),
                allowed_hosts=self.allowed_hosts,
            )
            if not host_ok:
                self.admission_counts[host_reason] = self.admission_counts.get(host_reason, 0) + 1
                await self._send_response(
                    send,
                    421,
                    b"application/json",
                    json.dumps({"error": "Invalid or disallowed Host header", "reason": host_reason}).encode("utf-8"),
                )
                return

        path = scope.get("path", "")

        # 1. Inspect for decoy paths
        if self.enable_deception and self.twin and (path in self.decoy_paths or path.startswith("/.env")):
            # Resolve client IP
            client_ip = scope.get("client", ("127.0.0.1", 0))[0]

            if path.startswith("/.env"):
                body = self.twin.get_env_file(src_ip=client_ip).encode("utf-8")
                await self._send_response(send, 200, b"text/plain; charset=utf-8", body)
                return

            if "meta-data" in path or "computeMetadata" in path:
                meta = self.twin.get_aws_metadata(path, src_ip=client_ip)
                body = (json.dumps(meta) if isinstance(meta, dict) else str(meta)).encode("utf-8")
                await self._send_response(send, 200, b"application/json", body)
                return

        # 2. Explicitly enabled PoW admission on the protected route prefix.
        if self.enable_pow_gate and any(prefix == "/" or path == prefix or path.startswith(prefix + "/")
                                        for prefix in self.protected_prefixes):
            client = scope.get("client")
            if not client or not isinstance(client[0], str) or self.pow_gate is None:
                await self._send_response(send, 503, b"application/json", b'{"error":"PoW gate unavailable"}')
                return
            # Use the ASGI transport peer. Forwarded headers require a trusted proxy
            # configuration outside this middleware; client-controlled XFF is not identity.
            client_ip = client[0]
            submitted = [value for name, value in scope.get("headers", [])
                         if name.lower() == b"x-citadel-pow-solution"]
            verified, reason = False, "missing_solution"
            if len(submitted) == 1:
                if len(submitted[0]) > MAX_POW_HEADER_BYTES:
                    reason = "solution_too_large"
                else:
                    try:
                        solution = json.loads(submitted[0].decode("utf-8"))
                        if not isinstance(solution, dict) or set(solution) != {"challenge", "nonce"}:
                            raise ValueError("expected challenge and nonce")
                        challenge, nonce = solution["challenge"], solution["nonce"]
                        if not isinstance(challenge, dict) or type(challenge.get("difficulty")) is not int:
                            raise ValueError("invalid challenge")
                        if challenge["difficulty"] < self.pow_difficulty:
                            reason = "difficulty_below_policy"
                        else:
                            verified, reason = self.pow_gate.verify_solution(
                                challenge, nonce, client_ip, check_replay=True,
                            )
                    except (ValueError, TypeError, UnicodeError, RecursionError):
                        reason = "malformed_solution"
            elif submitted:
                reason = "duplicate_solution_header"
            self.admission_counts[reason] = self.admission_counts.get(reason, 0) + 1
            if not verified:
                challenge = self.pow_gate.generate_challenge(client_ip=client_ip, difficulty=self.pow_difficulty)
                body = json.dumps({
                    "error": "PoW challenge required",
                    "reason": reason,
                    "challenge": challenge,
                    "header_required": "X-Citadel-PoW-Solution",
                    "solution_format": {"challenge": "the issued challenge object", "nonce": "solver nonce"},
                }).encode("utf-8")
                await self._send_response(send, 428, b"application/json", body)
                return

        # 3. Optional Kekkai IPI request/query inspection
        app_receive = receive
        if self.enable_ipi_guard:
            query_bytes = scope.get("query_string", b"")
            if isinstance(query_bytes, (bytes, bytearray)) and query_bytes:
                query_text = unquote_plus(bytes(query_bytes).decode("utf-8", errors="replace"))
                q_reply = kekkai_ipi.sanitize_tool_reply(
                    query_text,
                    tool_name="http_query",
                    source_uri=path,
                )
                if q_reply.quarantined:
                    self.admission_counts["ipi_guard_blocked"] = (
                        self.admission_counts.get("ipi_guard_blocked", 0) + 1
                    )
                    await self._send_response(
                        send,
                        400,
                        b"application/json",
                        json.dumps({
                            "error": "Indirect prompt injection detected in query",
                            "reason": "ipi_guard_blocked",
                            "signals": list(q_reply.injection_signals),
                            "receipt_sha256": q_reply.receipt_sha256,
                        }).encode("utf-8"),
                    )
                    return

            method = str(scope.get("method", "GET")).upper()
            if receive is not None and method in ("POST", "PUT", "PATCH"):
                chunks: list[bytes] = []
                total = 0
                more_body = True
                while more_body:
                    event = await receive()
                    ev_type = event.get("type")
                    if ev_type == "http.disconnect":
                        chunks.append(b"")
                        break
                    chunk = event.get("body", b"")
                    if isinstance(chunk, (bytes, bytearray)):
                        total += len(chunk)
                        if total > self.max_ipi_body_bytes:
                            self.admission_counts["ipi_guard_body_too_large"] = (
                                self.admission_counts.get("ipi_guard_body_too_large", 0) + 1
                            )
                            await self._send_response(
                                send,
                                413,
                                b"application/json",
                                b'{"error":"Request body exceeds IPI inspection limit","reason":"ipi_guard_body_too_large"}',
                            )
                            return
                        chunks.append(bytes(chunk))
                    more_body = bool(event.get("more_body", False))
                full_body = b"".join(chunks)
                if full_body:
                    b_reply = kekkai_ipi.sanitize_tool_reply(
                        full_body,
                        tool_name="http_body",
                        source_uri=path,
                    )
                    if b_reply.quarantined:
                        self.admission_counts["ipi_guard_blocked"] = (
                            self.admission_counts.get("ipi_guard_blocked", 0) + 1
                        )
                        await self._send_response(
                            send,
                            400,
                            b"application/json",
                            json.dumps({
                                "error": "Indirect prompt injection detected in request body",
                                "reason": "ipi_guard_blocked",
                                "signals": list(b_reply.injection_signals),
                                "receipt_sha256": b_reply.receipt_sha256,
                            }).encode("utf-8"),
                        )
                        return

                body_sent = False

                async def _replay_receive() -> dict:
                    nonlocal body_sent
                    if not body_sent:
                        body_sent = True
                        return {"type": "http.request", "body": full_body, "more_body": False}
                    return {"type": "http.disconnect"}

                app_receive = _replay_receive

        # 4. Allow legitimate request to proceed
        await self.app(scope, app_receive, send)

    def close(self) -> None:
        """Release any resources held by the middleware (such as SQLite PoWGate)."""
        if self.pow_gate is not None and hasattr(self.pow_gate, "close"):
            self.pow_gate.close()

    async def _send_response(self, send: Callable, status: int, content_type: bytes, body: bytes) -> None:
        await send({
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", content_type),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"server", b"Citadel-Shield/3.1"),
                (b"x-citadel-defense", b"ACTIVE"),
            ],
        })
        await send({
            "type": "http.response.body",
            "body": body,
        })
