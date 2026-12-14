"""citadel_shield.mcp_server — Zero-dependency JSON-RPC 2.0 MCP server for Citadel-Shield 3.1.

Supports:
  * Newline-delimited JSON-RPC 2.0 over stdio (`serve_stdio`)
  * Loopback Streamable HTTP `POST /mcp` (via stdlib `ThreadingHTTPServer` or ASGI `as_asgi_app`)
  * MCP protocol version `2025-06-18`, aligned with `mcp.whitemagic.dev/defense`

Exposed tools:
  * `citadel.ssrf.validate`
  * `citadel.ipi.sanitize`
  * `citadel.pow.challenge`
  * `citadel.pow.verify`
  * `citadel.airlock.receipt.emit`
  * `citadel.airlock.receipt.verify`
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, TextIO

from citadel_shield.api import (
    BASE_MAINNET_CAIP2,
    BASE_USDC_ASSET,
    CITADEL_VERSION,
    DEFAULT_MCP_HOST,
    DEFAULT_X402_PAY_TO,
    CitadelService,
    LocalHMACx402Verifier,
    _b64_json_encode,
    _read_asgi_json,
    _send_json,
)

MCP_PROTOCOL_VERSION = "2025-06-18"
MCP_SERVER_NAME = "citadel-shield-mcp"
MCP_ENDPOINT_PATH = "/defense"

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "citadel.ssrf.validate",
        "description": "Validate a target URL and optional Host header against IPv4/IPv6/NAT64/6to4/Teredo/SIIT SSRF controls.",
        "inputSchema": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": {"type": "string", "description": "Target HTTP/HTTPS URL to validate"},
                "host": {"type": "string", "description": "Optional HTTP Host header to validate"},
                "allowed_hosts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional allowlist of permitted Host header values",
                },
            },
        },
    },
    {
        "name": "citadel.ipi.sanitize",
        "description": "Sanitize untrusted external MCP/RAG text via Kekkai IPI sanitizer and return sealed provenance envelope.",
        "inputSchema": {
            "type": "object",
            "required": ["text"],
            "properties": {
                "text": {"type": "string", "description": "Untrusted text payload to sanitize"},
                "tool_name": {"type": "string", "description": "Originating tool identifier"},
                "source_uri": {"type": "string", "description": "Originating source URI"},
            },
        },
    },
    {
        "name": "citadel.pow.challenge",
        "description": "Issue an HMAC-signed cryptographic Proof-of-Work challenge bound to client IP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "client_ip": {"type": "string", "description": "Client IP address to bind the challenge to"},
                "difficulty": {"type": "integer", "minimum": 1, "maximum": 8},
            },
        },
    },
    {
        "name": "citadel.pow.verify",
        "description": "Verify a Proof-of-Work solution and atomically claim single-use replay custody.",
        "inputSchema": {
            "type": "object",
            "required": ["challenge", "nonce"],
            "properties": {
                "challenge": {"type": "object", "description": "Challenge object issued by citadel.pow.challenge"},
                "nonce": {"type": "string", "description": "Solved nonce string"},
                "client_ip": {"type": "string", "description": "Client IP address"},
                "check_replay": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "citadel.airlock.receipt.emit",
        "description": "Emit a signed continuity-receipt/0.6 Landlock or Bubblewrap Airlock execution bundle.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "default": "airlock.exec"},
                "sandbox_class": {"type": "string", "enum": ["landlock", "bwrap"], "default": "landlock"},
                "profile_id": {"type": "string"},
                "landlock_abi": {"type": "integer", "minimum": 0},
                "net_isolated": {"type": "boolean"},
                "env_scrubbed": {"type": "boolean"},
                "errno_controls": {"type": "object"},
                "executable_digest": {"type": "string"},
                "invocation_digest": {"type": "string"},
                "scope": {"type": "string"},
            },
        },
    },
    {
        "name": "citadel.airlock.receipt.verify",
        "description": "Verify a continuity-receipt/0.6 Airlock receipt bundle (signatures, hash chain, chain_head).",
        "inputSchema": {
            "type": "object",
            "required": ["bundle"],
            "properties": {
                "bundle": {"type": "object", "description": "continuity-receipt/0.6 bundle object"},
            },
        },
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class CitadelMCPServer:
    """Zero-dependency MCP server exposing Citadel-Shield 3.1 defense tools."""

    def __init__(
        self,
        *,
        service: CitadelService | None = None,
        pow_replay_db_path: str | Path | None = None,
        pow_secret: bytes | None = None,
        pow_difficulty: int = 4,
        airlock_signing_seed: bytes | None = None,
        mcp_host: str = DEFAULT_MCP_HOST,
        x402_verifier: Callable[[str, dict[str, Any]], Any] | None = None,
        paid_tools: dict[str, int] | None = None,
        x402_pay_to: str = DEFAULT_X402_PAY_TO,
        x402_hmac_secret: bytes | None = None,
    ) -> None:
        self._owns_service = service is None
        self.service = service or CitadelService(
            pow_replay_db_path=pow_replay_db_path,
            pow_secret=pow_secret,
            pow_difficulty=pow_difficulty,
            airlock_signing_seed=airlock_signing_seed,
            mcp_host=mcp_host,
        )
        self.mcp_host = mcp_host
        self.paid_tools: dict[str, int] = dict(paid_tools) if paid_tools else {}
        self.x402_pay_to = x402_pay_to
        if x402_verifier is not None:
            self.x402_verifier: Callable[[str, dict[str, Any]], Any] | None = x402_verifier
        elif x402_hmac_secret is not None:
            self.x402_verifier = LocalHMACx402Verifier(secret=x402_hmac_secret)
        elif self.paid_tools:
            self.x402_verifier = self.service.x402_verifier or LocalHMACx402Verifier()
        else:
            self.x402_verifier = None

    def close(self) -> None:
        if self._owns_service:
            self.service.close()

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "citadel.ssrf.validate":
            if "url" not in args:
                raise ValueError("url is required")
            return self.service.ssrf_validate(
                url=args["url"],
                host=args.get("host"),
                allowed_hosts=args.get("allowed_hosts"),
            )
        if name == "citadel.ipi.sanitize":
            if "text" not in args:
                raise ValueError("text is required")
            return self.service.ipi_sanitize(
                text=args["text"],
                tool_name=str(args.get("tool_name") or "mcp_tool"),
                source_uri=str(args.get("source_uri") or ""),
            )
        if name == "citadel.pow.challenge":
            return self.service.pow_challenge(
                client_ip=str(args.get("client_ip") or "127.0.0.1"),
                difficulty=args.get("difficulty"),
            )
        if name == "citadel.pow.verify":
            if "challenge" not in args or "nonce" not in args:
                raise ValueError("challenge and nonce are required")
            return self.service.pow_verify(
                challenge=args["challenge"],
                nonce=args["nonce"],
                client_ip=str(args.get("client_ip") or "127.0.0.1"),
                check_replay=bool(args.get("check_replay", True)),
            )
        if name == "citadel.airlock.receipt.emit":
            return self.service.airlock_receipt(args)
        if name == "citadel.airlock.receipt.verify":
            if "bundle" not in args:
                raise ValueError("bundle is required")
            return self.service.airlock_verify(args["bundle"])
        raise KeyError(name)

    def handle_message(self, message: dict[str, Any] | str | bytes) -> dict[str, Any] | None:
        """Handle one JSON-RPC 2.0 MCP message; returns response dict or None for notifications."""
        if isinstance(message, (bytes, bytearray)):
            try:
                message = json.loads(bytes(message).decode("utf-8"))
            except Exception:
                return _jsonrpc_error(None, -32700, "Parse error")
        elif isinstance(message, str):
            try:
                message = json.loads(message)
            except Exception:
                return _jsonrpc_error(None, -32700, "Parse error")

        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, -32600, "Invalid Request")

        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(message.get("id"), -32600, "Invalid Request")

        has_id = "id" in message
        req_id = message.get("id")
        params = message.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params") if has_id else None

        if method.startswith("notifications/") and not has_id:
            return None

        if method == "initialize":
            return _jsonrpc_result(req_id, {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": MCP_SERVER_NAME,
                    "version": CITADEL_VERSION,
                    "endpoint": f"https://{self.mcp_host}{MCP_ENDPOINT_PATH}",
                },
            })

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name:
                return _jsonrpc_error(req_id, -32602, "Tool name is required")
            if arguments is None:
                arguments = {}
            elif not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "Tool arguments must be an object")
            try:
                result = self._call_tool(tool_name, arguments)
            except KeyError:
                return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")
            except (ValueError, TypeError) as exc:
                err_payload = {"error": str(exc)}
                return _jsonrpc_result(req_id, {
                    "content": [{"type": "text", "text": json.dumps(err_payload)}],
                    "structuredContent": err_payload,
                    "isError": True,
                })
            return _jsonrpc_result(req_id, {
                "content": [{"type": "text", "text": json.dumps(result)}],
                "structuredContent": result,
                "isError": False,
            })

        if not has_id:
            return None
        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Process newline-delimited JSON-RPC 2.0 messages from stdin to stdout."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            response = self.handle_message(line)
            if response is not None:
                out_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
                out_stream.flush()

    def _build_tool_payment_requirement(
        self,
        tool_name: str,
        amount: int,
        pay_to: str,
    ) -> dict[str, Any]:
        return {
            "x402Version": 2,
            "resource": {
                "url": f"mcp://tools/{tool_name}",
                "description": f"Citadel-Shield metered MCP tool {tool_name}",
                "mimeType": "application/json",
            },
            "accepts": [
                {
                    "scheme": "exact",
                    "network": BASE_MAINNET_CAIP2,
                    "amount": str(amount),
                    "asset": BASE_USDC_ASSET,
                    "payTo": pay_to,
                    "maxTimeoutSeconds": 300,
                    "extra": {"name": "USD Coin", "version": "2"},
                }
            ],
        }

    def _check_x402_gate(
        self,
        body: Any,
        headers: list[tuple[bytes, bytes]] | dict[str, str],
        *,
        verifier: Callable[[str, dict[str, Any]], Any] | None,
        paid_tools: dict[str, int],
        pay_to: str,
    ) -> tuple[int | None, dict[str, Any] | None, list[tuple[bytes, bytes]]]:
        """Enforce opt-in x402 gating on metered MCP `tools/call` invocations."""
        if not paid_tools or not isinstance(body, dict):
            return None, None, []
        if body.get("method") != "tools/call":
            return None, None, []
        params = body.get("params")
        if not isinstance(params, dict):
            return None, None, []
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or tool_name not in paid_tools:
            return None, None, []

        requirement = self._build_tool_payment_requirement(tool_name, paid_tools[tool_name], pay_to)
        payment_header: str | None = None
        if isinstance(headers, dict):
            for hk, hv in headers.items():
                if str(hk).lower() in ("payment-signature", "x-payment"):
                    payment_header = str(hv).strip()
                    break
        else:
            for raw_name, raw_val in headers:
                if bytes(raw_name).lower() in (b"payment-signature", b"x-payment"):
                    payment_header = bytes(raw_val).decode("latin-1", errors="ignore").strip()
                    break

        if not payment_header:
            req_b64 = _b64_json_encode(requirement).encode("ascii")
            return (
                402,
                {"error": "Payment Required", "reason": "missing_payment_header", **requirement},
                [(b"payment-required", req_b64)],
            )

        active_verifier = verifier or LocalHMACx402Verifier()
        outcome = active_verifier(payment_header, requirement)
        if isinstance(outcome, tuple):
            paid_ok, settlement_info = outcome
        else:
            paid_ok, settlement_info = bool(outcome), {"success": bool(outcome)}

        if not paid_ok:
            req_b64 = _b64_json_encode(requirement).encode("ascii")
            return (
                402,
                {
                    "error": "Payment Required",
                    "reason": settlement_info.get("reason", "payment_verification_failed"),
                    **requirement,
                },
                [(b"payment-required", req_b64)],
            )

        return None, None, [(b"payment-response", _b64_json_encode(settlement_info).encode("ascii"))]

    def as_asgi_app(
        self,
        *,
        x402_verifier: Callable[[str, dict[str, Any]], Any] | None = None,
        paid_tools: dict[str, int] | None = None,
        x402_pay_to: str | None = None,
    ) -> Callable:
        """Return an ASGI 3.0 Streamable HTTP MCP endpoint (`POST /mcp`, `GET /health`)."""
        server = self
        active_paid_tools = dict(paid_tools) if paid_tools is not None else dict(self.paid_tools)
        active_pay_to = x402_pay_to if x402_pay_to is not None else self.x402_pay_to
        active_verifier = x402_verifier if x402_verifier is not None else self.x402_verifier
        if active_paid_tools and active_verifier is None:
            active_verifier = LocalHMACx402Verifier()

        async def _mcp_asgi(scope: dict, receive: Callable, send: Callable) -> None:
            if scope.get("type") != "http":
                return
            method = str(scope.get("method", "GET")).upper()
            path = str(scope.get("path", "/"))
            if method == "GET" and path == "/health":
                await _send_json(send, 200, {
                    "status": "ok",
                    "service": MCP_SERVER_NAME,
                    "version": CITADEL_VERSION,
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "mcp_host": server.mcp_host,
                    "mcp_path": "/mcp",
                    "x402_enabled": bool(active_paid_tools),
                })
                return
            if method == "POST" and path in ("/mcp", MCP_ENDPOINT_PATH):
                body, parse_status, parse_err = await _read_asgi_json(receive)
                if body is None:
                    await _send_json(send, parse_status, _jsonrpc_error(None, -32700, parse_err))
                    return
                gate_status, gate_payload, extra_headers = server._check_x402_gate(
                    body,
                    list(scope.get("headers", [])),
                    verifier=active_verifier,
                    paid_tools=active_paid_tools,
                    pay_to=active_pay_to,
                )
                if gate_status is not None and gate_payload is not None:
                    await _send_json(send, gate_status, gate_payload, extra_headers=extra_headers)
                    return
                response = server.handle_message(body)
                if response is None:
                    await send({
                        "type": "http.response.start",
                        "status": 202,
                        "headers": [(b"content-length", b"0")],
                    })
                    await send({"type": "http.response.body", "body": b""})
                    return
                await _send_json(send, 200, response, extra_headers=extra_headers)
                return
            await _send_json(send, 404, {"error": "Not found", "path": path})

        return _mcp_asgi

    def create_http_server(self, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
        """Create a loopback-only stdlib `ThreadingHTTPServer` serving `POST /mcp`."""
        try:
            addr = ipaddress.ip_address(host)
            if not addr.is_loopback:
                raise ValueError(f"Refusing non-loopback MCP HTTP bind host: {host!r}")
        except ValueError as exc:
            if host not in ("localhost",):
                raise ValueError(f"MCP HTTP server requires a loopback address, got {host!r}") from exc

        mcp_server = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _write_json(
                self,
                status: int,
                payload: Any,
                extra_headers: list[tuple[bytes, bytes]] | None = None,
            ) -> None:
                data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Server", f"Citadel-Shield/{CITADEL_VERSION[:3]}")
                if extra_headers:
                    for hk, hv in extra_headers:
                        self.send_header(hk.decode("ascii"), hv.decode("ascii"))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                if self.path == "/health":
                    self._write_json(200, {
                        "status": "ok",
                        "service": MCP_SERVER_NAME,
                        "version": CITADEL_VERSION,
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "mcp_host": mcp_server.mcp_host,
                        "x402_enabled": bool(mcp_server.paid_tools),
                    })
                    return
                self._write_json(404, {"error": "Not found"})

            def do_POST(self) -> None:
                if self.path not in ("/mcp", MCP_ENDPOINT_PATH):
                    self._write_json(404, {"error": "Not found"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._write_json(400, _jsonrpc_error(None, -32700, "Invalid Content-Length"))
                    return
                if length <= 0 or length > 2 * 1024 * 1024:
                    self._write_json(400, _jsonrpc_error(None, -32700, "Invalid body size"))
                    return
                raw = self.rfile.read(length)
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except Exception:
                    self._write_json(400, _jsonrpc_error(None, -32700, "Parse error"))
                    return
                hdr_dict = {k: v for k, v in self.headers.items()}
                gate_status, gate_payload, extra_headers = mcp_server._check_x402_gate(
                    parsed,
                    hdr_dict,
                    verifier=mcp_server.x402_verifier,
                    paid_tools=mcp_server.paid_tools,
                    pay_to=mcp_server.x402_pay_to,
                )
                if gate_status is not None and gate_payload is not None:
                    self._write_json(gate_status, gate_payload, extra_headers=extra_headers)
                    return
                response = mcp_server.handle_message(parsed)
                if response is None:
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._write_json(200, response, extra_headers=extra_headers)

        return ThreadingHTTPServer((host, port), _Handler)


def create_citadel_mcp_asgi_app(**kwargs: Any) -> Callable:
    """Factory returning an ASGI 3.0 MCP Streamable HTTP app (`POST /mcp`)."""
    server = CitadelMCPServer(**kwargs)
    app = server.as_asgi_app()
    app.mcp_server = server  # type: ignore[attr-defined]
    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="citadel-shield-mcp")
    parser.add_argument("--http", action="store_true", help="Serve Streamable HTTP on loopback")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--pow-db", default=None, help="SQLite path for persistent PoWGate replay custody")
    args = parser.parse_args(argv)

    server = CitadelMCPServer(pow_replay_db_path=args.pow_db)
    try:
        if args.http:
            httpd = server.create_http_server(host=args.host, port=args.port)
            try:
                httpd.serve_forever()
            finally:
                httpd.server_close()
        else:
            server.serve_stdio()
    finally:
        server.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

__all__ = [
    "MCP_ENDPOINT_PATH",
    "MCP_PROTOCOL_VERSION",
    "MCP_SERVER_NAME",
    "TOOL_DEFINITIONS",
    "CitadelMCPServer",
    "create_citadel_mcp_asgi_app",
]
