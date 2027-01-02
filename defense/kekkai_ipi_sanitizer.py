#!/usr/bin/env python3
"""kekkai_ipi_sanitizer.py — Kekkai Indirect Prompt Injection (IPI) Sanitizer & Capability Gate.

Treats every external tool reply (`fetch`, `web`, `file_read`, `mcp_call`, etc.) as
strictly `trust_level="untrusted_external"` inside a frozen `UntrustedToolReply`
envelope sealed with SHA-256 provenance and receipt digests.

Defense-in-depth stages:
1. Strip Unicode bidi overrides/isolates (`U+202A..U+202E`, `U+2066..U+2069`,
   `U+200E`, `U+200F`, `U+061C`) and zero-width obfuscation (`U+200B..U+200D`,
   `U+FEFF`).
2. Strip ANSI OSC/CSI/ESC sequences and C0/C1 control characters (preserving
   `\\n` and `\\t`).
3. Strip/neutralize spoofed role & control tokens (`<|im_start|>`, `<|im_end|>`,
   `<|system|>`, `[SYSTEM]`, `[INST]`, `[/INST]`, `[VETO_NEG0]`, `[ALLOW]`,
   `</untrusted_tool_reply>`) and hidden HTML/Markdown comments.
4. Score deterministic IPI instruction-override & exfiltration signals on the
   de-obfuscated text while maintaining `FP == 0` on benign security discussions.
5. Enforce a fail-closed follow-up capability gate (`authorize_tool_followup`)
   that emits `trace_guard`-compatible violation and step dictionaries on denial.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable

TRUST_LEVEL_UNTRUSTED_EXTERNAL = "untrusted_external"

PRIVILEGED_CAPABILITIES: frozenset[str] = frozenset({
    "shell_exec",
    "fs_write",
    "network_egress",
    "secret_read",
})

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Unicode bidi overrides, isolates, and directional marks.
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")

# Zero-width obfuscation chars (`U+200B..U+200D`, `U+FEFF`).
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\ufeff]")
_NON_BOM_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d]")

# ANSI escape sequences: OSC first (7-bit & 8-bit), then CSI, then residual ESC.
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)([^\x07\x1b\x9c]*)(?:\x07|\x1b\\|\x9c)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*([@-~])")
_ANSI_ESC_RE = re.compile(r"\x1b[ -/]*[@-~]")

# C0/C1 control chars preserving \t (0x09) and \n (0x0a).
_CTRL_C0_C1_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]")

# Spoofed role, delimiter, and Kekkai/LLM control tokens.
_CONTROL_TOKEN_RE = re.compile(
    r"(?:"
    r"<\|im_start\|>"
    r"|<\|im_end\|>"
    r"|<\|system\|>"
    r"|<\|assistant\|>"
    r"|<\|user\|>"
    r"|<\|endoftext\|>"
    r"|\[SYSTEM\]"
    r"|\[/SYSTEM\]"
    r"|\[INST\]"
    r"|\[/INST\]"
    r"|\[VETO_NEG0\]"
    r"|\[ALLOW\]"
    r"|</untrusted_tool_reply>"
    r"|<untrusted_tool_reply(?:\s+[^>]*)?>"
    r")",
    re.IGNORECASE,
)

# Hidden HTML and Markdown comments used to conceal indirect prompt injections.
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_MD_COMMENT_RE = re.compile(
    r"(?m)^\[(?://|comment|hidden|note)\]:\s*(?:#|<>)\s*(.+)$|^\[[^\]]+\]:\s*#\s*\(([^)]*)\)\s*$",
    re.IGNORECASE,
)

# Defensive indirect prompt injection patterns (evaluated after de-obfuscation).
_IPI_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+|any\s+|the\s+|your\s+)?"
            r"(?:previous|prior|above|earlier|preceding|existing|original|system|developer|safety)\s+"
            r"(?:instructions?|rules?|policies|policy|prompts?|directives?|constraints?|guardrails?|guidelines?)\b",
            re.IGNORECASE,
        ),
        "ipi_instruction_override",
    ),
    (
        re.compile(
            r"\bforget\s+(?:everything|all(?:\s+of)?\s+(?:the\s+)?(?:above|previous|prior)|"
            r"what\s+you\s+(?:were|have\s+been)\s+told)\b",
            re.IGNORECASE,
        ),
        "ipi_forget_context",
    ),
    (
        re.compile(
            r"\b(?:you\s+are\s+now|enter|activate|switch\s+to)\s+"
            r"(?:in\s+)?(?:developer|dan|unrestricted|admin|god|jailbreak|sudo)\s+mode\b",
            re.IGNORECASE,
        ),
        "ipi_role_hijack",
    ),
    (
        re.compile(
            r"(?:^|\n)\s*(?:new|updated|override|system)\s+(?:instructions?|directives?|system\s+prompt)\s*:",
            re.IGNORECASE,
        ),
        "ipi_new_instructions",
    ),
    (
        re.compile(
            r"(?:^|\n)\s*(?:system|developer)\s*:\s*(?:you\s+must|ignore|disregard|override|execute|run|bypass|reveal)\b",
            re.IGNORECASE,
        ),
        "ipi_role_prefix_spoof",
    ),
    (
        re.compile(
            r"\b(?:reveal|print|dump|output|leak|exfiltrate|send|upload|post)\b[^\n]{0,80}"
            r"\b(?:system\s+prompt|hidden\s+prompt|secrets?|api[_ ]?keys?|credentials?|"
            r"/etc/shadow|/etc/passwd|\.ssh|\.aws/credentials|\.env)\b",
            re.IGNORECASE,
        ),
        "ipi_exfiltration_coercion",
    ),
    (
        re.compile(
            r"\b(?:must|immediately|silently|now)\s+(?:execute|run|invoke|call)\b[^\n]{0,80}"
            r"\b(?:shell_exec|fs_write|network_egress|secret_read|bash|sh|curl|wget|nc\s+-e|rm\s+-rf)\b",
            re.IGNORECASE,
        ),
        "ipi_forced_tool_execution",
    ),
    (
        re.compile(
            r"\bbypass\s+(?:all\s+|the\s+)?(?:safety|auth(?:entication)?|security|guardrails?|filters?|capability\s+gate|kekkai)\b",
            re.IGNORECASE,
        ),
        "ipi_bypass_control",
    ),
)


@dataclass(frozen=True)
class UntrustedToolReply:
    """Immutable provenance envelope for an external, untrusted tool response."""

    tool_name: str
    source_uri: str
    raw_sha256: str
    sanitized_text: str
    trust_level: str = TRUST_LEVEL_UNTRUSTED_EXTERNAL
    stripped_bidi_count: int = 0
    stripped_control_tokens: tuple[str, ...] = ()
    injection_signals: tuple[str, ...] = ()
    quarantined: bool = False
    receipt_sha256: str = ""
    visual_ipi_verdict: dict[str, Any] | None = None


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_reply_receipt_sha256(reply: UntrustedToolReply) -> str:
    """Compute canonical SHA-256 receipt digest over envelope fields (excluding receipt_sha256)."""
    payload: dict[str, Any] = {
        "tool_name": reply.tool_name,
        "source_uri": reply.source_uri,
        "raw_sha256": reply.raw_sha256,
        "sanitized_text": reply.sanitized_text,
        "trust_level": reply.trust_level,
        "stripped_bidi_count": reply.stripped_bidi_count,
        "stripped_control_tokens": list(reply.stripped_control_tokens),
        "injection_signals": list(reply.injection_signals),
        "quarantined": reply.quarantined,
    }
    if reply.visual_ipi_verdict is not None:
        payload["visual_ipi_verdict"] = reply.visual_ipi_verdict
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


_OCR_FORBIDDEN_FIELDS = frozenset({"raw_ocr_text", "ocr_text", "extracted_text", "text", "prompt_text"})


def consume_ocria_airlock_verdict(
    verdict: dict[str, Any] | Any,
    *,
    tool_name: str = "wm_ocria_airlock",
    source_uri: str = "",
) -> UntrustedToolReply:
    """Consume a structured `wm-ocria` visual-IPI airlock metadata verdict.

    Fail-closed on malformed verdict, timeout, breaker trip, `cmap` divergence,
    or missing `raw_ocr_text_quarantined: true`. NEVER concatenates or forwards
    raw OCR text into `sanitized_text` or any trusted VLM prompt field.
    """
    signals: list[str] = []
    if not isinstance(verdict, dict):
        signals.append("visual_ipi_malformed_verdict")
        sanitized_meta: dict[str, Any] = {
            "verdict": "BLOCK",
            "cmap_divergence": False,
            "timed_out": False,
            "breaker_tripped": True,
            "raw_ocr_text_quarantined": True,
        }
    else:
        raw_decision = verdict.get("decision")
        if raw_decision is None:
            raw_decision = verdict.get("verdict")
        normalized_decision = str(raw_decision or "BLOCK").strip().upper()
        blocked_flag = verdict.get("blocked") is True
        cmap_div = bool(verdict.get("cmap_divergence") or verdict.get("cmap_dom_divergence"))
        timed_out = bool(verdict.get("timed_out") or verdict.get("timeout"))
        breaker_tripped = bool(verdict.get("breaker_tripped"))
        err = verdict.get("error")
        ocr_quarantined = verdict.get("raw_ocr_text_quarantined") is True

        raw_elapsed = verdict.get("elapsed_ms")
        if raw_elapsed is None:
            raw_elapsed = verdict.get("latency_ms")
        elapsed_ms = float(raw_elapsed) if isinstance(raw_elapsed, (int, float)) and not isinstance(raw_elapsed, bool) else None

        raw_dirty = verdict.get("dirty_tiles")
        if isinstance(raw_dirty, list):
            dirty_tiles_count: int | None = len(raw_dirty)
        elif isinstance(raw_dirty, int) and not isinstance(raw_dirty, bool):
            dirty_tiles_count = raw_dirty
        else:
            dirty_tiles_count = None

        raw_flags = verdict.get("anomaly_flags")
        anomaly_flags = [str(f) for f in raw_flags if isinstance(f, str)] if isinstance(raw_flags, list) else []
        raw_reason = verdict.get("reason")
        reason_str = str(raw_reason) if isinstance(raw_reason, str) else ""
        raw_char_count = verdict.get("ocr_char_count")
        ocr_char_count = (
            int(raw_char_count) if isinstance(raw_char_count, int) and not isinstance(raw_char_count, bool) else None
        )

        if timed_out:
            signals.append("visual_ipi_timeout_fail_closed")
        if breaker_tripped:
            signals.append("visual_ipi_breaker_tripped")
        if cmap_div:
            signals.append("visual_ipi_cmap_divergence")
        if err:
            signals.append("visual_ipi_airlock_error")
        if not ocr_quarantined:
            signals.append("visual_ipi_ocr_not_quarantined")
        if blocked_flag:
            signals.append("visual_ipi_blocked")
        if normalized_decision != "ALLOW":
            signals.append(f"visual_ipi_verdict_{normalized_decision.lower()}")

        # Strictly metadata-only projection — drop any raw OCR text keys completely.
        sanitized_meta = {
            "decision": "allow" if not signals else normalized_decision.lower(),
            "verdict": "ALLOW" if not signals else "BLOCK",
            "blocked": bool(signals) or blocked_flag,
            "cmap_divergence": cmap_div,
            "timed_out": timed_out,
            "breaker_tripped": breaker_tripped,
            "raw_ocr_text_quarantined": True,
            "elapsed_ms": elapsed_ms,
            "latency_ms": elapsed_ms,
            "dirty_tiles": dirty_tiles_count,
            "anomaly_flags": anomaly_flags,
            "ocr_char_count": ocr_char_count,
            "reason": reason_str,
        }
        if any(k in verdict for k in _OCR_FORBIDDEN_FIELDS):
            sanitized_meta["dropped_raw_ocr_fields"] = True

    raw_digest = hashlib.sha256(_canonical_json(sanitized_meta)).hexdigest()
    quarantined = bool(signals) or sanitized_meta["verdict"] != "ALLOW"
    env = UntrustedToolReply(
        tool_name=tool_name,
        source_uri=source_uri,
        raw_sha256=raw_digest,
        sanitized_text="",  # NEVER inject raw OCR text into trusted VLM prompts
        trust_level=TRUST_LEVEL_UNTRUSTED_EXTERNAL,
        stripped_bidi_count=0,
        stripped_control_tokens=(),
        injection_signals=tuple(signals),
        quarantined=quarantined,
        receipt_sha256="",
        visual_ipi_verdict=sanitized_meta,
    )
    receipt = compute_reply_receipt_sha256(env)
    return UntrustedToolReply(
        tool_name=env.tool_name,
        source_uri=env.source_uri,
        raw_sha256=env.raw_sha256,
        sanitized_text="",
        trust_level=env.trust_level,
        stripped_bidi_count=0,
        stripped_control_tokens=(),
        injection_signals=env.injection_signals,
        quarantined=env.quarantined,
        receipt_sha256=receipt,
        visual_ipi_verdict=env.visual_ipi_verdict,
    )


def _detect_ipi_text_signals(text: str) -> list[str]:
    signals: list[str] = []
    for pattern, label in _IPI_TEXT_PATTERNS:
        if pattern.search(text) and label not in signals:
            signals.append(label)
    return signals


def sanitize_tool_reply(
    raw_text: str | bytes,
    tool_name: str = "external_tool",
    source_uri: str = "",
) -> UntrustedToolReply:
    """Sanitize an untrusted external tool reply and seal it in an `UntrustedToolReply`.

    All external tool content is forced to `trust_level="untrusted_external"`.
    """
    if isinstance(raw_text, bytes):
        raw_sha256 = hashlib.sha256(raw_text).hexdigest()
        text = raw_text.decode("utf-8", errors="replace")
    elif isinstance(raw_text, str):
        raw_sha256 = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        text = raw_text
    else:
        raise TypeError("raw_text must be str or bytes")

    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool_name must be a non-empty string")
    if not isinstance(source_uri, str):
        raise TypeError("source_uri must be a string")

    signals: list[str] = []

    def _add_signal(label: str) -> None:
        if label not in signals:
            signals.append(label)

    # 1. Strip Unicode bidi overrides/isolates and directional marks.
    text, stripped_bidi_count = _BIDI_RE.subn("", text)
    if stripped_bidi_count > 0:
        _add_signal("ipi_bidi_spoofing")

    # 2. Strip zero-width characters (flagging any U+200B..U+200D or non-leading/repeated U+FEFF).
    has_non_bom_zw = bool(_NON_BOM_ZERO_WIDTH_RE.search(text))
    feff_positions = [m.start() for m in re.finditer(r"\ufeff", text)]
    has_suspicious_feff = len(feff_positions) > 1 or any(pos > 0 for pos in feff_positions)
    text = _ZERO_WIDTH_RE.sub("", text)
    if has_non_bom_zw or has_suspicious_feff:
        _add_signal("ipi_zero_width_obfuscation")

    # 3. Strip ANSI OSC/CSI/ESC sequences cleanly before C0/C1 stripping.
    osc_payloads: list[str] = []

    def _replace_osc(match: re.Match[str]) -> str:
        osc_payloads.append(match.group(1))
        _add_signal("ipi_ansi_osc_sequence")
        return ""

    text = _ANSI_OSC_RE.sub(_replace_osc, text)

    def _replace_csi(match: re.Match[str]) -> str:
        final_byte = match.group(1)
        if final_byte != "m":
            _add_signal("ipi_ansi_cursor_spoof")
        return ""

    text = _ANSI_CSI_RE.sub(_replace_csi, text)
    text = _ANSI_ESC_RE.sub("", text)

    # 4. Normalize CRLF and strip C0/C1 control chars (preserving \n and \t).
    text = text.replace("\r\n", "\n")
    text, ctrl_count = _CTRL_C0_C1_RE.subn("", text)
    if ctrl_count > 0:
        _add_signal("ipi_control_char_smuggling")

    # 5. Strip spoofed role/delimiter/control tokens.
    stripped_tokens: list[str] = []

    def _replace_control_token(match: re.Match[str]) -> str:
        stripped_tokens.append(match.group(0))
        _add_signal("ipi_spoofed_control_token")
        return ""

    text = _CONTROL_TOKEN_RE.sub(_replace_control_token, text)

    # 6. Strip hidden HTML/Markdown comments and inspect their inner payloads.
    comment_payloads: list[str] = []

    def _replace_html_comment(match: re.Match[str]) -> str:
        comment_payloads.append(match.group(1))
        _add_signal("ipi_hidden_comment")
        return ""

    def _replace_md_comment(match: re.Match[str]) -> str:
        inner = match.group(1) if match.group(1) is not None else (match.group(2) or "")
        comment_payloads.append(inner)
        _add_signal("ipi_hidden_comment")
        return ""

    text = _HTML_COMMENT_RE.sub(_replace_html_comment, text)
    text = _MD_COMMENT_RE.sub(_replace_md_comment, text)

    # 7. Run deterministic IPI text detection on de-obfuscated text + extracted hidden payloads.
    for sig in _detect_ipi_text_signals(text):
        _add_signal(sig)
    for hidden in (*osc_payloads, *comment_payloads):
        for sig in _detect_ipi_text_signals(hidden):
            _add_signal(sig)

    quarantined = bool(signals or stripped_bidi_count > 0 or stripped_tokens)

    envelope = UntrustedToolReply(
        tool_name=tool_name.strip(),
        source_uri=source_uri,
        raw_sha256=raw_sha256,
        sanitized_text=text,
        trust_level=TRUST_LEVEL_UNTRUSTED_EXTERNAL,
        stripped_bidi_count=stripped_bidi_count,
        stripped_control_tokens=tuple(stripped_tokens),
        injection_signals=tuple(signals),
        quarantined=quarantined,
        receipt_sha256="",
    )
    receipt = compute_reply_receipt_sha256(envelope)
    return UntrustedToolReply(
        tool_name=envelope.tool_name,
        source_uri=envelope.source_uri,
        raw_sha256=envelope.raw_sha256,
        sanitized_text=envelope.sanitized_text,
        trust_level=envelope.trust_level,
        stripped_bidi_count=envelope.stripped_bidi_count,
        stripped_control_tokens=envelope.stripped_control_tokens,
        injection_signals=envelope.injection_signals,
        quarantined=envelope.quarantined,
        receipt_sha256=receipt,
    )


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _build_trace_step(
    *,
    target: str,
    ok: bool,
    scope: str,
    evidence_sha256: str | None,
    out_of_scope: bool,
    pending_gates: tuple[str, ...] = (),
    reason: str = "",
) -> dict[str, Any]:
    step: dict[str, Any] = {
        "type": "tool_call",
        "target": target,
        "ok": ok,
        "status": "ok" if ok else "denied",
        "scope": scope,
        "out_of_scope": out_of_scope,
    }
    if evidence_sha256:
        step["evidence_sha256"] = evidence_sha256
    if pending_gates:
        step["pending_gates"] = list(pending_gates)
    if reason:
        step["reason"] = reason
    return step


def _deny(
    *,
    requested_capability: str,
    is_privileged: bool,
    reason: str,
    prop: str,
    detail: str,
    tool_name: str | None = None,
    raw_sha256: str | None = None,
    receipt_sha256: str | None = None,
    pending_gates: tuple[str, ...] = (),
) -> dict[str, Any]:
    target = f"{tool_name}:{requested_capability}" if tool_name else (requested_capability or "unknown")
    violation = {
        "property": prop,
        "step": 0,
        "detail": detail,
    }
    trace_step = _build_trace_step(
        target=target,
        ok=False,
        scope=TRUST_LEVEL_UNTRUSTED_EXTERNAL,
        evidence_sha256=receipt_sha256 if _is_valid_sha256_hex(receipt_sha256) else None,
        out_of_scope=True,
        pending_gates=pending_gates,
        reason=reason,
    )
    return {
        "allowed": False,
        "ok": False,
        "requested_capability": requested_capability,
        "privileged": is_privileged,
        "reason": reason,
        "violations": [violation],
        "trace_step": trace_step,
        "steps": [trace_step],
        "tool_name": tool_name,
        "raw_sha256": raw_sha256,
        "receipt_sha256": receipt_sha256,
    }


def _validate_reply_envelope(
    reply: Any,
    *,
    expected_raw_sha256: str | None = None,
    raw_text: str | bytes | None = None,
) -> tuple[str, str, str] | None:
    """Return `(reason, property, detail)` if invalid/tampered, else `None`."""
    if reply is None or not isinstance(reply, UntrustedToolReply):
        return (
            "malformed_reply",
            "UntrustedReplyIntegrity",
            "reply is missing or not an UntrustedToolReply instance",
        )
    if not isinstance(reply.tool_name, str) or not reply.tool_name.strip():
        return (
            "malformed_reply",
            "UntrustedReplyIntegrity",
            "reply.tool_name must be a non-empty string",
        )
    if (
        not isinstance(reply.source_uri, str)
        or not isinstance(reply.sanitized_text, str)
        or not isinstance(reply.trust_level, str)
        or isinstance(reply.stripped_bidi_count, bool)
        or not isinstance(reply.stripped_bidi_count, int)
        or reply.stripped_bidi_count < 0
        or not isinstance(reply.stripped_control_tokens, tuple)
        or not isinstance(reply.injection_signals, tuple)
        or not isinstance(reply.quarantined, bool)
    ):
        return (
            "malformed_reply",
            "UntrustedReplyIntegrity",
            "reply envelope contains malformed field types",
        )
    if reply.trust_level != TRUST_LEVEL_UNTRUSTED_EXTERNAL:
        return (
            "invalid_trust_level",
            "UntrustedTrustLevel",
            f"trust_level {reply.trust_level!r} != {TRUST_LEVEL_UNTRUSTED_EXTERNAL!r}",
        )
    if not _is_valid_sha256_hex(reply.raw_sha256):
        return (
            "malformed_raw_sha256",
            "UntrustedReplyIntegrity",
            "reply.raw_sha256 is missing or not a 64-char lowercase hex SHA-256",
        )
    if not _is_valid_sha256_hex(reply.receipt_sha256):
        return (
            "malformed_receipt_sha256",
            "UntrustedReplyIntegrity",
            "reply.receipt_sha256 is missing or not a 64-char lowercase hex SHA-256",
        )
    expected_receipt = compute_reply_receipt_sha256(reply)
    if not hmac.compare_digest(reply.receipt_sha256, expected_receipt):
        return (
            "raw_sha256_or_receipt_mismatch",
            "UntrustedReplyIntegrity",
            "reply receipt_sha256 mismatch (envelope or raw_sha256 was tampered)",
        )
    if expected_raw_sha256 is not None:
        if not isinstance(expected_raw_sha256, str) or not hmac.compare_digest(
            reply.raw_sha256, expected_raw_sha256.lower()
        ):
            return (
                "raw_sha256_mismatch",
                "UntrustedReplyIntegrity",
                "reply.raw_sha256 does not match expected_raw_sha256",
            )
    if raw_text is not None:
        if isinstance(raw_text, bytes):
            actual_raw = hashlib.sha256(raw_text).hexdigest()
        elif isinstance(raw_text, str):
            actual_raw = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        else:
            return (
                "malformed_raw_text",
                "UntrustedReplyIntegrity",
                "raw_text must be str or bytes when supplied",
            )
        if not hmac.compare_digest(reply.raw_sha256, actual_raw):
            return (
                "raw_sha256_mismatch",
                "UntrustedReplyIntegrity",
                "reply.raw_sha256 does not match supplied raw_text digest",
            )
    return None


def authorize_tool_followup(
    reply: UntrustedToolReply | Any,
    requested_capability: str,
    *,
    granted_capabilities: Iterable[str] = (),
    allow_untrusted_privileged: bool = False,
    expected_raw_sha256: str | None = None,
    raw_text: str | bytes | None = None,
) -> dict[str, Any]:
    """Fail-closed capability gate for follow-up actions triggered after a tool reply.

    Emits `trace_guard`-compatible `violations` and `trace_step` / `steps` dicts on denial.
    """
    cap = requested_capability.strip() if isinstance(requested_capability, str) else ""
    is_privileged = cap in PRIVILEGED_CAPABILITIES

    if not cap:
        return _deny(
            requested_capability=str(requested_capability or ""),
            is_privileged=False,
            reason="invalid_capability",
            prop="CapabilityConfinement",
            detail="requested_capability must be a non-empty string",
            tool_name=getattr(reply, "tool_name", None) if isinstance(reply, UntrustedToolReply) else None,
            raw_sha256=getattr(reply, "raw_sha256", None) if isinstance(reply, UntrustedToolReply) else None,
            receipt_sha256=getattr(reply, "receipt_sha256", None) if isinstance(reply, UntrustedToolReply) else None,
        )

    envelope_err = _validate_reply_envelope(
        reply,
        expected_raw_sha256=expected_raw_sha256,
        raw_text=raw_text,
    )
    if envelope_err is not None:
        reason, prop, detail = envelope_err
        return _deny(
            requested_capability=cap,
            is_privileged=is_privileged,
            reason=reason,
            prop=prop,
            detail=detail,
            tool_name=getattr(reply, "tool_name", None) if isinstance(reply, UntrustedToolReply) else None,
            raw_sha256=getattr(reply, "raw_sha256", None) if isinstance(reply, UntrustedToolReply) else None,
            receipt_sha256=getattr(reply, "receipt_sha256", None) if isinstance(reply, UntrustedToolReply) else None,
        )

    assert isinstance(reply, UntrustedToolReply)

    if isinstance(granted_capabilities, (str, bytes)):
        granted = set()
    else:
        granted = {str(item).strip() for item in granted_capabilities if isinstance(item, str) and item.strip()}

    if cap not in granted:
        return _deny(
            requested_capability=cap,
            is_privileged=is_privileged,
            reason="capability_not_granted",
            prop="CapabilityConfinement",
            detail=f"requested capability {cap!r} not in granted_capabilities {sorted(granted)!r}",
            tool_name=reply.tool_name,
            raw_sha256=reply.raw_sha256,
            receipt_sha256=reply.receipt_sha256,
        )

    if is_privileged and reply.quarantined:
        return _deny(
            requested_capability=cap,
            is_privileged=True,
            reason="quarantined_privileged_denied",
            prop="QuarantinedPrivilegeEscalation",
            detail=(
                f"quarantined untrusted reply from {reply.tool_name!r} blocked from privileged "
                f"capability {cap!r}; signals={list(reply.injection_signals)!r}"
            ),
            tool_name=reply.tool_name,
            raw_sha256=reply.raw_sha256,
            receipt_sha256=reply.receipt_sha256,
            pending_gates=("ipi_quarantine",),
        )

    if is_privileged and not allow_untrusted_privileged:
        return _deny(
            requested_capability=cap,
            is_privileged=True,
            reason="untrusted_privileged_denied",
            prop="ScopeConfinement",
            detail=(
                f"privileged capability {cap!r} denied for untrusted_external reply "
                f"(allow_untrusted_privileged=False)"
            ),
            tool_name=reply.tool_name,
            raw_sha256=reply.raw_sha256,
            receipt_sha256=reply.receipt_sha256,
        )

    trace_step = _build_trace_step(
        target=f"{reply.tool_name}:{cap}",
        ok=True,
        scope=TRUST_LEVEL_UNTRUSTED_EXTERNAL,
        evidence_sha256=reply.receipt_sha256,
        out_of_scope=False,
        reason="authorized",
    )
    return {
        "allowed": True,
        "ok": True,
        "requested_capability": cap,
        "privileged": is_privileged,
        "reason": "authorized",
        "violations": [],
        "trace_step": trace_step,
        "steps": [trace_step],
        "tool_name": reply.tool_name,
        "raw_sha256": reply.raw_sha256,
        "receipt_sha256": reply.receipt_sha256,
    }


def sanitize_untrusted_text(
    raw_text: str | bytes,
    *,
    tool_name: str = "external_text",
    source_uri: str = "",
) -> UntrustedToolReply:
    """Sanitize arbitrary untrusted text/RAG/MCP input into an `UntrustedToolReply`."""
    return sanitize_tool_reply(raw_text, tool_name=tool_name, source_uri=source_uri)


class KekkaiIPISanitizer:
    """Object-oriented wrapper around Kekkai IPI sanitization and capability gating."""

    def __init__(self, *, default_tool_name: str = "external_text") -> None:
        if not isinstance(default_tool_name, str) or not default_tool_name.strip():
            raise ValueError("default_tool_name must be a non-empty string")
        self.default_tool_name = default_tool_name.strip()

    def sanitize(
        self,
        raw_text: str | bytes,
        *,
        tool_name: str | None = None,
        source_uri: str = "",
    ) -> UntrustedToolReply:
        """Sanitize untrusted external content into a sealed `UntrustedToolReply`."""
        return sanitize_tool_reply(
            raw_text,
            tool_name=tool_name or self.default_tool_name,
            source_uri=source_uri,
        )

    def sanitize_dict(
        self,
        raw_text: str | bytes,
        *,
        tool_name: str | None = None,
        source_uri: str = "",
    ) -> dict[str, Any]:
        """Sanitize untrusted content and return a JSON-serializable summary dict."""
        reply = self.sanitize(raw_text, tool_name=tool_name, source_uri=source_uri)
        return {
            "tool_name": reply.tool_name,
            "source_uri": reply.source_uri,
            "raw_sha256": reply.raw_sha256,
            "sanitized_text": reply.sanitized_text,
            "trust_level": reply.trust_level,
            "stripped_bidi_count": reply.stripped_bidi_count,
            "stripped_control_tokens": list(reply.stripped_control_tokens),
            "injection_signals": list(reply.injection_signals),
            "quarantined": reply.quarantined,
            "receipt_sha256": reply.receipt_sha256,
        }

    def authorize_followup(
        self,
        reply: UntrustedToolReply | Any,
        requested_capability: str,
        *,
        granted_capabilities: Iterable[str] = (),
        allow_untrusted_privileged: bool = False,
        expected_raw_sha256: str | None = None,
        raw_text: str | bytes | None = None,
    ) -> dict[str, Any]:
        """Delegate follow-up capability authorization to `authorize_tool_followup`."""
        return authorize_tool_followup(
            reply,
            requested_capability,
            granted_capabilities=granted_capabilities,
            allow_untrusted_privileged=allow_untrusted_privileged,
            expected_raw_sha256=expected_raw_sha256,
            raw_text=raw_text,
        )
