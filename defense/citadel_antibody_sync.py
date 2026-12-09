#!/usr/bin/env python3
"""citadel_antibody_sync.py — Live VPS Citadel -> Workstation Antibody Sync Bridge.

Extracts content-free 64-bit antibody digests (FNV-1a / SHA-256 u64) from the production
VPS Citadel (`203.0.113.10`):
  1. Cowrie SSH/Telnet Honeypot (`/opt/cowrie/var/log/cowrie/cowrie.json*`):
     - Session fingerprints (`cowrie.session.connect`)
     - Distinct credential pairs (`cowrie.login.success` / `cowrie.login.failed`)
     - Distinct exploit command payloads (`cowrie.command.input`)
     - Attacker source IP hashes (`src_ip`)
  2. VPS Sentinel Blue-Ops Ledger (`/var/lib/whitemagic-hosted/defense/vps-sentinel.chain.jsonl`)
  3. Gateway Rejected Payment / Probe Fingerprints (`/var/lib/whitemagic-hosted*/access.jsonl`)

Computes a dual digest commitment (`SHA-384 + BLAKE2b-512`) over the consolidated antibody
manifest and writes it to `~/.local/state/whitemagic/citadel-antibodies-live.json` for
direct ingestion by `WMv10`'s `CitadelAntibodyBloom2048` and `CittaOscillatorEngine`.
Dual digests provide an integrity commitment over the extracted digest list; they do not
establish a calibrated quantum security margin.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

STATE_DIR = Path(os.path.expanduser("~/.local/state/whitemagic"))
OUT_FILE = STATE_DIR / "citadel-antibodies-live.json"
SANITIZED_PROBE_SCHEMA = "wm.citadel-sanitized-probe/1.0"

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)\b")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])"
    r"(?:"
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|:(?::[0-9A-Fa-f]{1,4}){1,7}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|::(?:[Ff]{4}(?::0{1,4})?:)?\[?REDACTED_IP\]?"
    r"|::1"
    r"|::"
    r")"
    r"(?:%[0-9A-Za-z._-]+)?"
    r"(?![0-9A-Fa-f:])"
)
_HOME_PATH_RE = re.compile(
    r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|/root(?=/|\b)|C:\\Users\\[A-Za-z0-9._-]+)",
    re.IGNORECASE,
)
_URL_CRED_RE = re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@")
_ETH_PRIVKEY_RE = re.compile(r"\b0x[0-9a-fA-F]{64}\b")
_SECRET_TOKEN_RE = re.compile(
    r"(?:"
    r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{16,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{16,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r")"
)
_BEARER_BASIC_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{8,}", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)\b(\s*[:=]\s*)(['\"]?)([^\s'\",;]{3,})\3"
)
_CTL_RE = re.compile(r"[\x00-\x1f\x7f]+")

try:
    from wm_decoy_taxonomy import classify_web_path as _classify_web_path
except ImportError:
    _classify_web_path = None

REMOTE_EXTRACTOR = r"""
import glob, hashlib, json, collections

def u64_digest(namespace: str, raw: str) -> int:
    h = hashlib.blake2b(f"{namespace}:{raw}".encode("utf-8", errors="replace"), digest_size=8).digest()
    return int.from_bytes(h, "big", signed=False)

sessions = set()
creds = set()
cmds = set()
ips = set()
events_total = 0

for p in sorted(glob.glob("/opt/cowrie/var/log/cowrie/cowrie.json*")):
    try:
        with open(p, "r", errors="replace") as f:
            for line in f:
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                events_total += 1
                ev = d.get("eventid", "")
                if d.get("session"):
                    sessions.add(str(d["session"]))
                if d.get("src_ip") and d["src_ip"] not in ("127.0.0.1", "203.0.113.10"):
                    ips.add(str(d["src_ip"]))
                if ev in ("cowrie.login.success", "cowrie.login.failed"):
                    u = str(d.get("username", ""))
                    pw = str(d.get("password", ""))
                    creds.add(f"{u}:{pw}")
                elif ev == "cowrie.command.input":
                    inp = str(d.get("input", "")).strip()
                    if inp:
                        cmds.add(inp)
    except Exception:
        pass

gateway_invalid = set()
for p in sorted(glob.glob("/var/lib/whitemagic-hosted*/access.jsonl")):
    try:
        with open(p, "r", errors="replace") as f:
            for line in f:
                if "invalid" in line or "refused" in line:
                    try:
                        d = json.loads(line)
                        uah = d.get("uah")
                        note = d.get("note")
                        if uah and note:
                            gateway_invalid.add(f"{note}:{uah}")
                    except Exception:
                        pass
    except Exception:
        pass

digests_by_kind = {
    "honeypot_sessions": sorted({u64_digest("session", s) for s in sessions}),
    "honeypot_credentials": sorted({u64_digest("cred", c) for c in creds}),
    "honeypot_payloads": sorted({u64_digest("cmd", c) for c in cmds}),
    "attacker_ips": sorted({u64_digest("ip", ip) for ip in ips}),
    "gateway_anomalies": sorted({u64_digest("gw", g) for g in gateway_invalid}),
}

all_digests = sorted(
    set().union(*digests_by_kind.values())
)

print(json.dumps({
    "source_node": "vps-citadel-203.0.113.10",
    "honeypot_events_scanned": events_total,
    "counts": {
        "sessions": len(digests_by_kind["honeypot_sessions"]),
        "credentials": len(digests_by_kind["honeypot_credentials"]),
        "payloads": len(digests_by_kind["honeypot_payloads"]),
        "attacker_ips": len(digests_by_kind["attacker_ips"]),
        "gateway_anomalies": len(digests_by_kind["gateway_anomalies"]),
        "total_unique_antibodies": len(all_digests),
    },
    "antibody_digests_u64": all_digests,
}))
"""

REMOTE_PROBE_EXTRACTOR = r"""
import glob, hashlib, json

def u64_digest(namespace: str, raw: str) -> int:
    h = hashlib.blake2b(f"{namespace}:{raw}".encode("utf-8", errors="replace"), digest_size=8).digest()
    return int.from_bytes(h, "big", signed=False)

sessions = set()
creds = set()
cmds = set()
ips = set()
events_total = 0
probe_records = []
seen_keys = set()

def _add_probe(source_kind: str, payload: str, src_ip: str = "", ts: str = "", meta: dict | None = None) -> None:
    p = (payload or "").strip()
    if not p:
        return
    key = (source_kind, p)
    if key in seen_keys:
        return
    seen_keys.add(key)
    rec = {"source_kind": source_kind, "payload": p}
    if src_ip:
        rec["src_ip"] = src_ip
    if ts:
        rec["observed_at"] = ts
    if meta:
        rec["metadata"] = meta
    probe_records.append(rec)

for p in sorted(glob.glob("/opt/cowrie/var/log/cowrie/cowrie.json*")):
    try:
        with open(p, "r", errors="replace") as f:
            for line in f:
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                events_total += 1
                ev = d.get("eventid", "")
                src_ip = str(d.get("src_ip") or "")
                ts = str(d.get("timestamp") or "")
                if d.get("session"):
                    sessions.add(str(d["session"]))
                if src_ip and src_ip not in ("127.0.0.1", "203.0.113.10"):
                    ips.add(src_ip)
                if ev in ("cowrie.login.success", "cowrie.login.failed"):
                    u = str(d.get("username", ""))
                    pw = str(d.get("password", ""))
                    creds.add(f"{u}:{pw}")
                elif ev == "cowrie.command.input":
                    inp = str(d.get("input", "")).strip()
                    if inp:
                        cmds.add(inp)
                        _add_probe("cowrie_payload", inp, src_ip=src_ip, ts=ts, meta={"eventid": ev})
    except Exception:
        pass

gateway_invalid = set()
for p in sorted(glob.glob("/var/lib/whitemagic-hosted*/access.jsonl")):
    try:
        with open(p, "r", errors="replace") as f:
            for line in f:
                if "invalid" in line or "refused" in line:
                    try:
                        d = json.loads(line)
                        uah = d.get("uah")
                        note = d.get("note")
                        if uah and note:
                            gateway_invalid.add(f"{note}:{uah}")
                        path = str(d.get("path") or d.get("uri") or d.get("payload") or f"{note}:{uah or ''}")
                        _add_probe(
                            "gateway_anomaly",
                            path,
                            src_ip=str(d.get("src_ip") or d.get("remote_ip") or d.get("ip") or ""),
                            ts=str(d.get("ts") or d.get("timestamp") or ""),
                            meta={"note": str(note or ""), "method": str(d.get("method") or "")},
                        )
                    except Exception:
                        pass
    except Exception:
        pass

for pat in (
    "/var/lib/whitemagic-hosted*/*twin*.jsonl",
    "/var/lib/whitemagic-hosted*/*sinkhole*.jsonl",
    "/var/lib/whitemagic-hosted*/*tarpit*.jsonl",
    "/var/lib/whitemagic-hosted/defense/vps-sentinel.chain.jsonl",
):
    for p in sorted(glob.glob(pat)):
        try:
            with open(p, "r", errors="replace") as f:
                for line in f:
                    try:
                        d = json.loads(line)
                    except Exception:
                        continue
                    kind_raw = str(d.get("source_kind") or d.get("kind") or d.get("event") or "").lower()
                    if "sinkhole" in pat or "sinkhole" in kind_raw:
                        sk = "sinkhole_probe"
                    elif "tarpit" in pat or "tarpit" in kind_raw:
                        sk = "tarpit_probe"
                    elif "twin" in pat or "twin" in kind_raw or "decoy" in kind_raw:
                        sk = "twin_probe"
                    else:
                        continue
                    payload = str(d.get("payload") or d.get("path") or d.get("uri") or d.get("snapshot") or d.get("command") or "")
                    _add_probe(
                        sk,
                        payload,
                        src_ip=str(d.get("src_ip") or d.get("ip") or d.get("attacker_ip") or ""),
                        ts=str(d.get("ts") or d.get("timestamp") or d.get("observed_at") or ""),
                    )
        except Exception:
            pass

digests_by_kind = {
    "honeypot_sessions": sorted({u64_digest("session", s) for s in sessions}),
    "honeypot_credentials": sorted({u64_digest("cred", c) for c in creds}),
    "honeypot_payloads": sorted({u64_digest("cmd", c) for c in cmds}),
    "attacker_ips": sorted({u64_digest("ip", ip) for ip in ips}),
    "gateway_anomalies": sorted({u64_digest("gw", g) for g in gateway_invalid}),
}

all_digests = sorted(set().union(*digests_by_kind.values()))

print(json.dumps({
    "source_node": "vps-citadel-203.0.113.10",
    "honeypot_events_scanned": events_total,
    "counts": {
        "sessions": len(digests_by_kind["honeypot_sessions"]),
        "credentials": len(digests_by_kind["honeypot_credentials"]),
        "payloads": len(digests_by_kind["honeypot_payloads"]),
        "attacker_ips": len(digests_by_kind["attacker_ips"]),
        "gateway_anomalies": len(digests_by_kind["gateway_anomalies"]),
        "total_unique_antibodies": len(all_digests),
    },
    "antibody_digests_u64": all_digests,
    "probe_records": probe_records,
}))
"""


def scrub_probe_text(text: str) -> str:
    """Scrub IPs, credentials/secrets, home paths, and control characters from probe text."""
    cleaned = _CTL_RE.sub(" ", str(text or ""))
    cleaned = _URL_CRED_RE.sub(r"\1[REDACTED_CRED]@", cleaned)
    cleaned = _ETH_PRIVKEY_RE.sub("[REDACTED_KEY]", cleaned)
    cleaned = _SECRET_TOKEN_RE.sub("[REDACTED_SECRET]", cleaned)
    cleaned = _BEARER_BASIC_RE.sub(lambda m: f"{m.group(1)} [REDACTED_SECRET]", cleaned)
    cleaned = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED_SECRET]", cleaned)
    cleaned = _HOME_PATH_RE.sub("[REDACTED_HOME]", cleaned)
    cleaned = _IPV4_RE.sub("[REDACTED_IP]", cleaned)
    cleaned = _IPV6_RE.sub("[REDACTED_IPV6]", cleaned)
    return " ".join(cleaned.split())


def _normalize_source_kind(raw_record: dict[str, Any]) -> str:
    explicit = str(raw_record.get("source_kind") or "").strip().lower()
    if explicit in ("cowrie_payload", "gateway_anomaly", "twin_probe", "sinkhole_probe", "tarpit_probe"):
        return explicit
    ev = str(raw_record.get("eventid") or raw_record.get("event") or raw_record.get("kind") or "").lower()
    if ev == "cowrie.command.input" or "cowrie" in explicit:
        return "cowrie_payload"
    if "sinkhole" in ev or "sinkhole" in explicit:
        return "sinkhole_probe"
    if "tarpit" in ev or "tarpit" in explicit:
        return "tarpit_probe"
    if "twin" in ev or "decoy" in ev or "twin" in explicit:
        return "twin_probe"
    if "gateway" in explicit or "note" in raw_record or "uah" in raw_record:
        return "gateway_anomaly"
    return explicit or "twin_probe"


def u64_digest(namespace: str, raw: str) -> int:
    h = hashlib.blake2b(f"{namespace}:{raw}".encode("utf-8", errors="replace"), digest_size=8).digest()
    return int.from_bytes(h, "big", signed=False)


_URI_FROM_HTTP_RE = re.compile(
    r"(?:^|\b)(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/[^\s?#]*)",
    re.IGNORECASE,
)


def _extract_uri_path(raw_record: dict[str, Any], scrubbed_payload: str) -> str | None:
    """Extract and scrub a normalized URI path from raw_record or an HTTP request line."""
    raw_uri = raw_record.get("uri") or raw_record.get("path")
    if raw_uri:
        cleaned_uri = scrub_probe_text(str(raw_uri)).split("?", 1)[0].split("#", 1)[0].strip()
        if cleaned_uri.startswith("/"):
            return cleaned_uri
    if scrubbed_payload.startswith("/"):
        return scrubbed_payload.split("?", 1)[0].split("#", 1)[0].split()[0]
    m = _URI_FROM_HTTP_RE.search(scrubbed_payload)
    if m:
        return m.group(1)
    return None


def sanitize_probe_record(raw_record: dict[str, Any]) -> dict[str, Any] | None:
    """Convert a raw Cowrie/gateway/twin/sinkhole/tarpit event into a scrubbed probe record."""
    if not isinstance(raw_record, dict):
        return None
    source_kind = _normalize_source_kind(raw_record)
    raw_payload = (
        raw_record.get("payload")
        or raw_record.get("input")
        or raw_record.get("command")
        or raw_record.get("path")
        or raw_record.get("uri")
        or raw_record.get("snapshot")
    )
    if not raw_payload and raw_record.get("note"):
        raw_payload = f"{raw_record.get('note')}:{raw_record.get('uah') or ''}"
    raw_payload_str = str(raw_payload or "")
    payload = scrub_probe_text(raw_payload_str)
    if not payload:
        return None

    src_ip = str(raw_record.get("src_ip") or raw_record.get("remote_ip") or raw_record.get("ip") or raw_record.get("attacker_ip") or "").strip()
    source_ip_hash = hashlib.sha256(src_ip.encode("utf-8")).hexdigest()[:16] if src_ip else None

    raw_meta = raw_record.get("metadata") if isinstance(raw_record.get("metadata"), dict) else {}
    meta: dict[str, str] = {}
    for k in ("eventid", "method", "note", "status", "rule", "vector"):
        val = raw_meta.get(k) if k in raw_meta else raw_record.get(k)
        if val is not None and str(val).strip():
            meta[k] = scrub_probe_text(str(val))

    uri_path = _extract_uri_path(raw_record, payload)
    decoy_class = _classify_web_path(uri_path) if (_classify_web_path and uri_path) else None
    probe_id = hashlib.sha256(f"{source_kind}:{payload}".encode("utf-8")).hexdigest()[:16]
    payload_sha256 = hashlib.sha256(raw_payload_str.strip().encode("utf-8")).hexdigest()
    payload_u64 = u64_digest(source_kind, payload)
    observed_at = raw_record.get("observed_at") or raw_record.get("timestamp") or raw_record.get("ts")

    return {
        "schema": SANITIZED_PROBE_SCHEMA,
        "probe_id": probe_id,
        "source_kind": source_kind,
        "payload": payload,
        "uri_path": uri_path,
        "payload_sha256": payload_sha256,
        "payload_u64": payload_u64,
        "decoy_class": decoy_class,
        "source_ip_hash": source_ip_hash,
        "observed_at": scrub_probe_text(str(observed_at)) if observed_at else None,
        "metadata": meta,
    }


def load_local_probe_records(paths: Iterable[Path]) -> list[dict[str, Any]]:
    """Load raw probe dicts from local JSONL files (Cowrie, gateway, twin/sinkhole/tarpit)."""
    records: list[dict[str, Any]] = []
    for path in paths:
        p = Path(path)
        if not p.is_file():
            continue
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            ev = str(obj.get("eventid") or "").lower()
            if ev in ("cowrie.login.failed", "cowrie.login.success", "cowrie.session.connect"):
                continue
            if "access" in p.name and not (
                "invalid" in line or "refused" in line or obj.get("source_kind") or obj.get("note")
            ):
                continue
            if "source_kind" not in obj:
                low_name = p.name.lower()
                if "sinkhole" in low_name:
                    obj["source_kind"] = "sinkhole_probe"
                elif "tarpit" in low_name:
                    obj["source_kind"] = "tarpit_probe"
                elif "twin" in low_name:
                    obj["source_kind"] = "twin_probe"
            records.append(obj)
    return records


def export_sanitized_probes_jsonl(records: Iterable[dict[str, Any]], out_path: Path) -> int:
    """Deduplicate, scrub, and export sanitized probes to a strictly local JSONL file."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    seen: set[tuple[str, str]] = set()
    lines: list[str] = []
    for raw in records:
        sanitized = sanitize_probe_record(raw)
        if not sanitized:
            continue
        dedup_key = (sanitized["source_kind"], sanitized["payload"])
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        lines.append(json.dumps(sanitized, sort_keys=True))
    content = ("\n".join(lines) + "\n") if lines else ""
    out.write_text(content, encoding="utf-8")
    return len(lines)


def build_antibody_bundle(data: dict, elapsed_ms: float) -> dict:
    canon_bytes = json.dumps(data["antibody_digests_u64"], separators=(",", ":")).encode("utf-8")
    sha384_hex = hashlib.sha384(canon_bytes).hexdigest()
    blake2b_hex = hashlib.blake2b(canon_bytes, digest_size=64).hexdigest()
    commitment = {
        "sha384": sha384_hex,
        "blake2b_512": blake2b_hex,
        "quantum_security_margin_bits": None,
        "security_evaluation": "not_established",
    }
    probe_records = data.get("probe_records") or []
    payload_hashes: list[str] = []
    uri_paths: list[str] = []
    seen_hashes: set[str] = set()
    seen_uris: set[str] = set()
    for raw in probe_records:
        san = sanitize_probe_record(raw)
        if not san:
            continue
        ph = san.get("payload_sha256")
        if ph and ph not in seen_hashes:
            seen_hashes.add(ph)
            payload_hashes.append(ph)
        up = san.get("uri_path")
        if up and up not in seen_uris:
            seen_uris.add(up)
            uri_paths.append(up)
    return {
        "schema": "wm.citadel-antibody-sync/1.0",
        "synced_at": datetime.now(timezone.utc).isoformat(),
        "sync_latency_ms": round(elapsed_ms, 2),
        "source_node": data["source_node"],
        "honeypot_events_scanned": data["honeypot_events_scanned"],
        "counts": data["counts"],
        "dual_digest_commitment": commitment,
        "grover_dual_commitment": commitment,
        "antibody_digests_u64": data["antibody_digests_u64"],
        "payload_hashes": payload_hashes,
        "observed_uri_paths": uri_paths,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="citadel_antibody_sync")
    ap.add_argument("--host", default="whitemagic", help="SSH host alias for the production VPS")
    ap.add_argument("--out", default=str(OUT_FILE), help="Output JSON path")
    ap.add_argument(
        "--export-sanitized-probes",
        default=None,
        help="Opt-in local-only path to write IP/secret/home-path scrubbed probe JSONL",
    )
    ap.add_argument(
        "--probe-input",
        action="append",
        default=[],
        help="Optional local JSONL probe input file(s) for offline sanitized probe export",
    )
    args = ap.parse_args(argv)

    if args.probe_input:
        if not args.export_sanitized_probes:
            sys.stderr.write("citadel_antibody_sync: --probe-input requires --export-sanitized-probes\n")
            return 2
        local_records = load_local_probe_records(Path(p) for p in args.probe_input)
        exported = export_sanitized_probes_jsonl(local_records, Path(args.export_sanitized_probes))
        print(f"  ✓ Exported Sanitized Probes : {exported:,} -> {args.export_sanitized_probes}")
        return 0

    extractor = REMOTE_PROBE_EXTRACTOR if args.export_sanitized_probes else REMOTE_EXTRACTOR
    t0 = time.time()
    proc = subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", args.host, "python3 -"],
        input=extractor,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(f"citadel_antibody_sync failed (rc={proc.returncode}): {proc.stderr}\n")
        return 1

    data = json.loads(proc.stdout.strip())
    elapsed_ms = (time.time() - t0) * 1000.0
    bundle = build_antibody_bundle(data, elapsed_ms)
    sha384_hex = bundle["dual_digest_commitment"]["sha384"]
    blake2b_hex = bundle["dual_digest_commitment"]["blake2b_512"]

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")

    exported_probes = None
    if args.export_sanitized_probes:
        exported_probes = export_sanitized_probes_jsonl(
            data.get("probe_records", []),
            Path(args.export_sanitized_probes),
        )

    c = data["counts"]
    print("╔══════════════════════════════════════════════════════════════════════════╗")
    print("║       LIVE VPS CITADEL -> WORKSTATION ANTIBODY SYNC (PORT 7369/SSH)      ║")
    print("╚══════════════════════════════════════════════════════════════════════════╝")
    print(f"  ✓ Source Citadel Node       : {data['source_node']}")
    print(f"  ✓ Honeypot Events Scanned   : {data['honeypot_events_scanned']:,}")
    print(f"  ✓ Session Antibodies        : {c['sessions']:,}")
    print(f"  ✓ Credential Antibodies     : {c['credentials']:,}")
    print(f"  ✓ Exploit Payload Antibodies: {c['payloads']:,}")
    print(f"  ✓ Attacker IP Antibodies    : {c['attacker_ips']:,}")
    print(f"  ✓ Gateway Anomaly Antibodies: {c['gateway_anomalies']:,}")
    print(f"  ✓ Total Unique u64 Digests  : {c['total_unique_antibodies']:,}")
    print(f"  ✓ Grover SHA-384 Commitment : {sha384_hex[:32]}...")
    print(f"  ✓ Sync & Hash Latency       : {elapsed_ms:.2f} ms")
    print(f"  ✓ Saved Live Bundle         : {out_path}")
    if exported_probes is not None:
        print(f"  ✓ Exported Sanitized Probes : {exported_probes:,} -> {args.export_sanitized_probes}")
    print("")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
