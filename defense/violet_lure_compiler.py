#!/usr/bin/env python3
"""violet_lure_compiler.py — Leg B: VIOLET -> Citadel Non-Weaponized Lure Compiler.

Consumes `radar_latest.json` (`ALERT` and `VARIANT_TRIGGER` items) and compiles
strictly non-weaponized endpoint/schema decoy metadata (`violet_lure_pack/1.0`)
plus `citadel_shield` hardening fixtures (Host-header & IPv6-SSRF invariants).

Never emits exploit payloads, crash inputs, or weaponized PoCs.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LURE_PACK_SCHEMA = "violet_lure_pack/1.0"


def _collect_trigger_refs(row: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    ghsas: list[str] = []
    commits: list[str] = []
    kinds: list[str] = []
    for g in row.get("recent_ghsas") or []:
        gid = str(g.get("ghsa_id") or "").strip()
        if gid and gid not in ghsas:
            ghsas.append(gid)
    for vt in row.get("variant_triggers") or []:
        k = str(vt.get("kind") or "").strip()
        if k and k not in kinds:
            kinds.append(k)
        for g in vt.get("ghsas") or []:
            gid = str(g.get("ghsa_id") or "").strip()
            if gid and gid not in ghsas:
                ghsas.append(gid)
        for c in vt.get("commits") or []:
            cs = str(c).strip()
            if cs and cs not in commits:
                commits.append(cs)
    return kinds, ghsas, commits


def _compile_target_lures(row: dict[str, Any]) -> list[dict[str, Any]]:
    slug = str(row.get("slug") or "")
    repo = str(row.get("repo") or "").lower()
    status = str(row.get("status") or "")
    if status not in ("ALERT", "VARIANT_TRIGGER"):
        return []

    kinds, ghsas, commits = _collect_trigger_refs(row)
    lures: list[dict[str, Any]] = []

    if "vllm" in slug or "vllm-project/vllm" in repo:
        lures.append({
            "lure_id": "vllm_inference_surface_lure",
            "source_slug": slug,
            "source_repo": row.get("repo"),
            "trigger_kinds": kinds,
            "references": ghsas[:5],
            "taxonomy_class": "ai_inference_probe",
            "endpoints": ["/score", "/rerank", "/tokenize", "/v1/score", "/v1/rerank", "/v1/tokenize"],
            "handler_type": "vllm_inference_decoy",
            "counter_economic_action": "pow_gate_on_oversized_or_malformed_then_token_sponge",
            "non_weaponized": True,
        })

    if "better-auth" in slug or "better-auth/better-auth" in repo:
        lures.append({
            "lure_id": "better_auth_session_canary_lure",
            "source_slug": slug,
            "source_repo": row.get("repo"),
            "trigger_kinds": kinds,
            "references": commits[:5],
            "taxonomy_class": "auth_session_probe",
            "endpoints": ["/api/auth/get-session", "/api/auth/token", "/api/auth/session"],
            "handler_type": "better_auth_canary_cookie",
            "counter_economic_action": "mint_hmac_canary_cookie_1touch_flytrap_on_replay",
            "non_weaponized": True,
        })

    if "svelte" in slug or "sveltejs/kit" in repo:
        lures.append({
            "lure_id": "sveltekit_ssr_data_lure",
            "source_slug": slug,
            "source_repo": row.get("repo"),
            "trigger_kinds": kinds,
            "references": ghsas[:5],
            "taxonomy_class": "framework_ssr_probe",
            "endpoints": ["/__data.json", "/_app/remote/form", "/_app/version.json"],
            "handler_type": "framework_ssr_decoy",
            "counter_economic_action": "taxonomy_capture_and_canary_metadata",
            "non_weaponized": True,
        })

    if "workflow" in slug or "vercel/workflow" in repo:
        lures.append({
            "lure_id": "vercel_workflow_rebinding_lure",
            "source_slug": slug,
            "source_repo": row.get("repo"),
            "trigger_kinds": kinds,
            "references": ghsas[:5],
            "taxonomy_class": "framework_ssr_probe",
            "endpoints": ["/_workflow/status"],
            "handler_type": "framework_ssr_decoy",
            "counter_economic_action": "strict_host_header_and_ipv6_ssrf_assertion",
            "non_weaponized": True,
        })

    return lures


def build_shield_hardening_fixtures() -> dict[str, Any]:
    """Non-weaponized Host-header (DNS rebinding) & IPv6-SSRF fixtures for citadel_shield."""
    return {
        "host_header_cases": [
            {"host": "127.0.0.1:8760", "allowed_hosts": ["127.0.0.1:8760", "localhost:8760"], "expected_allow": True},
            {"host": "evil-rebinding.attacker.example:8760", "allowed_hosts": ["127.0.0.1:8760", "localhost:8760"], "expected_allow": False, "reason": "host_not_allowed"},
            {"host": "127.0.0.1:8760@evil.example", "allowed_hosts": ["127.0.0.1:8760"], "expected_allow": False, "reason": "invalid_host_header"},
            {"host": "", "allowed_hosts": ["127.0.0.1:8760"], "expected_allow": False, "reason": "missing_host_header"},
        ],
        "ipv6_ssrf_cases": [
            {"url": "https://api.example.com/v1/health", "expected_allow": True},
            {"url": "http://[::1]:8080/admin", "expected_allow": False, "reason": "blocked_non_global_ip"},
            {"url": "http://[::ffff:127.0.0.1]/latest/meta-data/", "expected_allow": False, "reason": "blocked_non_global_ip"},
            {"url": "http://[::ffff:169.254.169.254]/latest/meta-data/", "expected_allow": False, "reason": "blocked_non_global_ip"},
            {"url": "http://[fe80::1%25eth0]/metrics", "expected_allow": False, "reason": "blocked_non_global_ip"},
            {"url": "http://[fc00::1]/internal", "expected_allow": False, "reason": "blocked_non_global_ip"},
        ],
    }


def compile_lure_pack(radar_report: dict[str, Any]) -> dict[str, Any]:
    """Compile a `violet_lure_pack/1.0` bundle from a VIOLET radar JSON report."""
    lures: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for row in radar_report.get("results") or []:
        for lure in _compile_target_lures(row):
            if lure["lure_id"] not in seen_ids:
                seen_ids.add(lure["lure_id"])
                lures.append(lure)

    all_endpoints: list[str] = []
    taxonomy_classes: list[str] = []
    for lure in lures:
        for ep in lure["endpoints"]:
            if ep not in all_endpoints:
                all_endpoints.append(ep)
        tc = lure["taxonomy_class"]
        if tc not in taxonomy_classes:
            taxonomy_classes.append(tc)

    return {
        "schema": LURE_PACK_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_radar_schema": radar_report.get("schema"),
        "source_radar_generated_at": radar_report.get("generated_at"),
        "non_weaponized": True,
        "lure_count": len(lures),
        "taxonomy_classes": taxonomy_classes,
        "decoy_endpoints": all_endpoints,
        "lures": lures,
        "shield_fixtures": build_shield_hardening_fixtures(),
    }


def compile_lure_pack_from_file(radar_path: Path) -> dict[str, Any]:
    radar_report = json.loads(Path(radar_path).read_text(encoding="utf-8"))
    return compile_lure_pack(radar_report)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="violet_lure_compiler")
    ap.add_argument("--radar", required=True, help="Input radar_latest.json path")
    ap.add_argument("--out", default=None, help="Optional output JSON path")
    args = ap.parse_args(argv)

    pack = compile_lure_pack_from_file(Path(args.radar))
    rendered = json.dumps(pack, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
