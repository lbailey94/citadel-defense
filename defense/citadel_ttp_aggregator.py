#!/usr/bin/env python3
"""citadel_ttp_aggregator.py — Leg A: Citadel -> VIOLET TTP Signal & Radar Noise Filter.

Consumes Citadel daily IOC snapshots (2026-12-*.json), Flytrap promotion logs,
gateway access telemetry (access.jsonl), and optional sanitized probe streams
(`wm.citadel-sanitized-probe/1.0`) to produce `citadel_ttp_signal/1.0`.

Also provides deterministic VIOLET Radar noise filtering (`.changeset/*.md`,
`.config/*`, `*.lock`, root `*.toml`) and demand-weighted target prioritization
with explicit signal-to-noise ablation metrics (no synthetic security scores).
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

try:
    from defense import wm_decoy_taxonomy as tax
except ImportError:
    import wm_decoy_taxonomy as tax

TTP_SIGNAL_SCHEMA = "citadel_ttp_signal/1.0"

_DAILY_JSON_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\.json$")
_CODE_EXTENSIONS = frozenset({
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".go", ".rs", ".sol", ".c", ".cc", ".cpp", ".h", ".hpp",
    ".java", ".kt", ".rb", ".php", ".svelte", ".vue",
})

# Explicit mapping from target slugs/repos to normalized probed surface tags.
TARGET_SURFACE_MAP: dict[str, tuple[str, ...]] = {
    "vllm-project-vllm": ("ai_inference_dos", "deserialization_rce"),
    "ollama-ollama": ("ai_inference_dos", "ssrf_cloud_metadata"),
    "langgenius-dify": ("ai_inference_dos", "ssrf_cloud_metadata", "framework_ssr_path"),
    "vercel-ai": ("ai_inference_dos", "framework_ssr_path"),
    "vercel-eve": ("ai_inference_dos", "container_escape"),
    "better-auth-better-auth": ("auth_session_cookie",),
    "sveltejs-kit": ("framework_ssr_path",),
    "vercel-workflow": ("framework_ssr_path", "ssrf_cloud_metadata"),
    "paradigmxyz-reth": ("evm_execution",),
}


def is_radar_noise_path(rel_path: str) -> bool:
    """Return True for VIOLET radar noise paths (.changeset/*.md, .config/*, *.lock, root *.toml)."""
    norm = str(rel_path or "").replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    if not norm:
        return True
    p = PurePosixPath(norm)
    parts = [part.lower() for part in p.parts]
    name = p.name.lower()

    if ".changeset" in parts and name.endswith(".md"):
        return True
    if ".config" in parts:
        return True
    if name.endswith(".lock"):
        return True
    if len(parts) == 1 and name.endswith(".toml"):
        return True
    return False


def is_code_source_path(rel_path: str) -> bool:
    """Return True if path looks like executable/source code rather than prose/config."""
    if is_radar_noise_path(rel_path):
        return False
    return PurePosixPath(rel_path).suffix.lower() in _CODE_EXTENSIONS


def filter_radar_result(row: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of one radar target row with noise paths and pure-noise triggers filtered."""
    out = copy.deepcopy(row)
    raw_changed = list(out.get("changed_prod_files") or [])
    kept_changed = [f for f in raw_changed if not is_radar_noise_path(f)]
    removed_changed = [f for f in raw_changed if is_radar_noise_path(f)]
    out["changed_prod_files"] = kept_changed
    out["noise_filtered_changed_files"] = len(removed_changed)

    new_triggers: list[dict[str, Any]] = []
    suppressed_triggers: list[dict[str, Any]] = []

    for vt in out.get("variant_triggers") or []:
        vt_copy = copy.deepcopy(vt)
        if vt_copy.get("kind") == "SECURITY_COMMIT_DIFF":
            raw_patched = list(vt_copy.get("patched_files") or [])
            raw_siblings = list(vt_copy.get("sibling_files_to_audit") or [])
            kept_patched = [f for f in raw_patched if not is_radar_noise_path(f)]
            kept_siblings = [f for f in raw_siblings if not is_radar_noise_path(f)]
            vt_copy["patched_files"] = kept_patched
            vt_copy["sibling_files_to_audit"] = kept_siblings
            vt_copy["noise_removed_count"] = (len(raw_patched) - len(kept_patched)) + (
                len(raw_siblings) - len(kept_siblings)
            )
            # Suppress pure-config/harness SECURITY_COMMIT_DIFF triggers that carry no code siblings
            # unless security commits explicitly reference runtime/crypto/auth handlers.
            commits_text = " ".join(vt_copy.get("commits") or []).lower()
            has_security_surface_commit = any(
                kw in commits_text for kw in ("hmac", "secret", "cookie", "session", "auth", "token", "ssrf", "csrf", "rce", "cve-", "ghsa-")
            )
            has_code_patched = any(is_code_source_path(f) for f in kept_patched)
            if not has_code_patched and not kept_siblings and not has_security_surface_commit:
                vt_copy["suppressed_reason"] = "no_non_noise_code_files_or_siblings"
                suppressed_triggers.append(vt_copy)
                continue
            if not kept_siblings and not has_security_surface_commit:
                vt_copy["suppressed_reason"] = "test_harness_or_config_only_diff"
                suppressed_triggers.append(vt_copy)
                continue
        new_triggers.append(vt_copy)

    out["variant_triggers"] = new_triggers
    if suppressed_triggers:
        out["suppressed_variant_triggers"] = suppressed_triggers

    if out.get("findings"):
        out["status"] = "ALERT"
    elif new_triggers:
        out["status"] = "VARIANT_TRIGGER"
    elif out.get("status") == "VARIANT_TRIGGER":
        out["status"] = "CLEAN_DIFF"

    return out


def _load_daily_reports(citadel_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    reports: list[tuple[str, dict[str, Any]]] = []
    if not citadel_dir.is_dir():
        return reports
    for p in sorted(citadel_dir.iterdir()):
        if p.is_file() and _DAILY_JSON_RE.match(p.name):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                reports.append((p.stem, data))
            except (OSError, json.JSONDecodeError):
                continue
    return reports


def _load_flytrap_promoted(flytrap_path: Path | None) -> dict[str, Any]:
    if not flytrap_path or not flytrap_path.is_file():
        return {}
    try:
        data = json.loads(flytrap_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _scan_access_telemetry(access_path: Path | None) -> dict[str, Any]:
    stats: dict[str, Any] = {
        "rows_scanned": 0,
        "input_rejected_count": 0,
        "status_counts": Counter(),
        "rejected_paths": Counter(),
    }
    if not access_path or not access_path.is_file():
        return stats
    with access_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            stats["rows_scanned"] += 1
            st = str(row.get("status") or "unknown")
            stats["status_counts"][st] += 1
            note = str(row.get("note") or "")
            if note == "input-rejected":
                stats["input_rejected_count"] += 1
                stats["rejected_paths"][str(row.get("path") or "unknown")] += 1
    stats["status_counts"] = dict(stats["status_counts"])
    stats["rejected_paths"] = dict(stats["rejected_paths"])
    return stats


def _load_sanitized_probes(probes_path: Path | None) -> list[dict[str, Any]]:
    if not probes_path or not probes_path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in probes_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                out.append(obj)
        except json.JSONDecodeError:
            continue
    return out


def aggregate_citadel_ttp_signal(
    *,
    citadel_dir: Path,
    flytrap_path: Path | None = None,
    access_path: Path | None = None,
    sanitized_probes_path: Path | None = None,
) -> dict[str, Any]:
    """Produce `citadel_ttp_signal/1.0` from synced Citadel + Gateway + Probe telemetry."""
    daily = _load_daily_reports(Path(citadel_dir))
    flytrap = _load_flytrap_promoted(flytrap_path or (Path(citadel_dir) / "flytrap-promoted.json"))
    access_stats = _scan_access_telemetry(access_path)
    probes = _load_sanitized_probes(sanitized_probes_path)

    class_daily: dict[str, list[int]] = {cls: [] for cls in tax.ALL_CLASSES}
    proxy_shifts: list[dict[str, Any]] = []
    total_unique_ips = 0
    total_web_probes = 0
    total_proxy_attempts = 0
    total_commands = 0
    campaign_note = "Shared tooling, scanner banners, or proxy targets do not prove a single actor."

    for day, rep in daily:
        s = rep.get("summary") or {}
        total_unique_ips += int(s.get("unique_ips") or 0)
        total_web_probes += int(s.get("web_probes") or 0)
        total_proxy_attempts += int(s.get("proxy_attempts") or 0)
        total_commands += int(s.get("commands") or 0)
        if rep.get("campaign_note"):
            campaign_note = str(rep["campaign_note"])

        by_cls = ((rep.get("flytrap") or {}).get("by_decoy_class") or {})
        for cls in tax.ALL_CLASSES:
            class_daily[cls].append(int(by_cls.get(cls) or 0))

        proxy_services = dict(rep.get("proxy_services") or {})
        top_proxy = max(proxy_services.items(), key=lambda kv: kv[1])[0] if proxy_services else None
        clusters = [
            {
                "hassh": c.get("hassh"),
                "client_version": c.get("client_version"),
                "unique_ips": c.get("unique_ips", 0),
                "behavior_profile": c.get("behavior_profile"),
            }
            for c in (rep.get("campaign_clusters") or [])
        ]
        proxy_shifts.append({
            "date": day,
            "unique_ips": int(s.get("unique_ips") or 0),
            "web_probes": int(s.get("web_probes") or 0),
            "proxy_attempts": int(s.get("proxy_attempts") or 0),
            "dominant_proxy_service": top_proxy,
            "proxy_services": proxy_services,
            "clusters": clusters,
            "advisory_only": True,
        })

    # Include probe-derived decoy counts in latest velocity view
    probe_class_counts: Counter[str] = Counter()
    for pr in probes:
        dc = pr.get("decoy_class")
        if dc:
            probe_class_counts[str(dc)] += 1

    # Lifetime Flytrap totals by class
    promoted_map = flytrap.get("promoted") or {}
    promoted_by_class: Counter[str] = Counter()
    for entry in (promoted_map.values() if isinstance(promoted_map, dict) else promoted_map):
        for cls in (entry.get("classes") or []):
            promoted_by_class[str(cls)] += 1

    decoy_class_velocity: dict[str, dict[str, Any]] = {}
    for cls in tax.ALL_CLASSES:
        series = class_daily[cls]
        latest_val = (series[-1] if series else 0) + probe_class_counts.get(cls, 0)
        prior_window = series[:-1][-7:] if len(series) > 1 else []
        prior_mean = (sum(prior_window) / len(prior_window)) if prior_window else 0.0
        delta = round(latest_val - prior_mean, 3)
        velocity_ratio = round((latest_val + 1.0) / (prior_mean + 1.0), 3)
        decoy_class_velocity[cls] = {
            "latest_24h": latest_val,
            "prior_7d_mean": round(prior_mean, 3),
            "delta": delta,
            "velocity_ratio": velocity_ratio,
            "lifetime_promoted_count": promoted_by_class.get(cls, 0),
            "sanitized_probe_count": probe_class_counts.get(cls, 0),
        }

    # Aggregate raw surface counts to derive bounded [0.0, 1.0] demand multipliers
    sum_web = sum(sum(class_daily[c]) for c in ("secret_files", "vcs_exposure", "app_debug", "cms_php"))
    sum_ai = (
        sum(class_daily["llm_api_probe"])
        + sum(class_daily["ai_inference_probe"])
        + promoted_by_class.get("llm_api_probe", 0)
        + probe_class_counts.get("llm_api_probe", 0)
        + probe_class_counts.get("ai_inference_probe", 0)
        + access_stats["input_rejected_count"]
    )
    sum_cloud = sum(class_daily["cloud_metadata"]) + promoted_by_class.get("cloud_metadata", 0)
    sum_container = sum(class_daily["container_api"]) + promoted_by_class.get("container_api", 0)
    sum_auth = (
        sum(class_daily["auth_session_probe"])
        + promoted_by_class.get("auth_session_probe", 0)
        + probe_class_counts.get("auth_session_probe", 0)
        + sum(class_daily["canary_replay"])
    )
    sum_ssr = (
        sum(class_daily["framework_ssr_probe"])
        + promoted_by_class.get("framework_ssr_probe", 0)
        + probe_class_counts.get("framework_ssr_probe", 0)
        + total_web_probes
    )
    sum_ssh = sum(class_daily["ssh_decoy_action"]) + sum(class_daily["ssh_decoy_session"])

    def _norm(count: int, scale: float) -> float:
        return round(min(1.0, math.log1p(max(0, count)) / math.log1p(scale)), 4)

    probed_surface_tags = {
        "ai_inference_dos": {
            "observed_events": sum_ai,
            "demand_multiplier": _norm(sum_ai, 50.0),
        },
        "ssrf_cloud_metadata": {
            "observed_events": sum_cloud,
            "demand_multiplier": _norm(sum_cloud, 50.0),
        },
        "auth_session_cookie": {
            "observed_events": sum_auth,
            "demand_multiplier": _norm(sum_auth, 50.0),
        },
        "framework_ssr_path": {
            "observed_events": sum_ssr,
            "demand_multiplier": _norm(sum_ssr, 500.0),
        },
        "deserialization_rce": {
            "observed_events": total_commands,
            "demand_multiplier": _norm(total_commands, 2000.0),
        },
        "container_escape": {
            "observed_events": sum_container,
            "demand_multiplier": _norm(sum_container, 50.0),
        },
        "secret_exposure": {
            "observed_events": sum_web,
            "demand_multiplier": _norm(sum_web, 500.0),
        },
        "ssh_proxy_pivot": {
            "observed_events": sum_ssh,
            "demand_multiplier": _norm(sum_ssh, 5000.0),
        },
    }

    return {
        "schema": TTP_SIGNAL_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "window_summary": {
            "days_analyzed": len(daily),
            "latest_date": daily[-1][0] if daily else None,
            "total_unique_ips_sum": total_unique_ips,
            "total_web_probes": total_web_probes,
            "total_proxy_attempts": total_proxy_attempts,
            "total_commands": total_commands,
            "flytrap_promoted_total": len(promoted_map),
            "access_rows_scanned": access_stats["rows_scanned"],
            "input_rejected_count": access_stats["input_rejected_count"],
            "sanitized_probes_ingested": len(probes),
        },
        "decoy_class_velocity": decoy_class_velocity,
        "campaign_shifts": {
            "advisory_only": True,
            "campaign_note": campaign_note,
            "daily_transitions": proxy_shifts,
        },
        "probed_surface_tags": probed_surface_tags,
    }


def _surface_tags_for_target(row: dict[str, Any]) -> tuple[str, ...]:
    slug = str(row.get("slug") or "")
    if slug in TARGET_SURFACE_MAP:
        return TARGET_SURFACE_MAP[slug]
    repo = str(row.get("repo") or "").lower()
    if any(k in repo for k in ("vllm", "ollama", "dify", "ai")):
        return ("ai_inference_dos",)
    if "auth" in repo:
        return ("auth_session_cookie",)
    if "svelte" in repo or "workflow" in repo:
        return ("framework_ssr_path",)
    return ()


def score_radar_targets(radar_report: dict[str, Any], ttp_signal: dict[str, Any]) -> dict[str, Any]:
    """Filter noise across all radar targets and re-weight priority using Citadel TTP demand."""
    raw_results = list(radar_report.get("results") or [])
    filtered_results = [filter_radar_result(r) for r in raw_results]

    surface_tags = ttp_signal.get("probed_surface_tags") or {}
    ranked: list[dict[str, Any]] = []

    raw_changed_total = 0
    filtered_changed_total = 0
    raw_vt_files_total = 0
    filtered_vt_files_total = 0
    raw_variant_targets = 0
    filtered_variant_targets = 0
    suppressed_trigger_targets: list[str] = []

    for raw_row, filt_row in zip(raw_results, filtered_results):
        raw_changed_total += len(raw_row.get("changed_prod_files") or [])
        filtered_changed_total += len(filt_row.get("changed_prod_files") or [])
        for vt in raw_row.get("variant_triggers") or []:
            raw_vt_files_total += len(vt.get("patched_files") or []) + len(vt.get("sibling_files_to_audit") or [])
        for vt in filt_row.get("variant_triggers") or []:
            filtered_vt_files_total += len(vt.get("patched_files") or []) + len(vt.get("sibling_files_to_audit") or [])

        if raw_row.get("status") == "VARIANT_TRIGGER":
            raw_variant_targets += 1
        if filt_row.get("status") == "VARIANT_TRIGGER":
            filtered_variant_targets += 1
        if raw_row.get("status") == "VARIANT_TRIGGER" and filt_row.get("status") != "VARIANT_TRIGGER":
            suppressed_trigger_targets.append(str(filt_row.get("slug") or filt_row.get("repo")))

        status = filt_row.get("status")
        if status not in ("ALERT", "VARIANT_TRIGGER", "CLEAN_DIFF"):
            continue

        bounty = float(filt_row.get("max_bounty_usd") or 0.0)
        status_weight = 1.0 if status == "ALERT" else (0.75 if status == "VARIANT_TRIGGER" else 0.02)
        base_ev = bounty * status_weight
        tags = _surface_tags_for_target(filt_row)
        tag_mults = [
            float((surface_tags.get(tag) or {}).get("demand_multiplier") or 0.0)
            for tag in tags
        ]
        demand_mult = max(tag_mults) if tag_mults else 0.0
        priority_score = round(base_ev * (1.0 + demand_mult), 2)

        status_tier = 0 if status == "ALERT" else (1 if status == "VARIANT_TRIGGER" else 2)
        ranked.append({
            "slug": filt_row.get("slug"),
            "repo": filt_row.get("repo"),
            "status_raw": raw_row.get("status"),
            "status_filtered": status,
            "status_tier": status_tier,
            "max_bounty_usd": bounty,
            "matched_surface_tags": list(tags),
            "base_ev": round(base_ev, 2),
            "demand_multiplier": round(demand_mult, 4),
            "priority_score": priority_score,
        })

    ranked.sort(key=lambda item: (item["status_tier"], -item["priority_score"], item["slug"] or ""))

    noise_removed_files = (raw_changed_total - filtered_changed_total) + (
        raw_vt_files_total - filtered_vt_files_total
    )
    raw_total_inspected_paths = raw_changed_total + raw_vt_files_total
    noise_reduction_pct = (
        round((noise_removed_files / raw_total_inspected_paths) * 100.0, 2)
        if raw_total_inspected_paths > 0
        else 0.0
    )

    return {
        "schema": "violet_radar_filtered/1.0",
        "targets_checked": len(raw_results),
        "ablation": {
            "raw_changed_sample_files": raw_changed_total,
            "filtered_changed_sample_files": filtered_changed_total,
            "raw_variant_trigger_paths": raw_vt_files_total,
            "filtered_variant_trigger_paths": filtered_vt_files_total,
            "total_noise_paths_removed": noise_removed_files,
            "noise_reduction_pct": noise_reduction_pct,
            "raw_variant_trigger_targets": raw_variant_targets,
            "filtered_variant_trigger_targets": filtered_variant_targets,
            "suppressed_noise_trigger_targets": suppressed_trigger_targets,
        },
        "ranked_active_targets": ranked,
        "filtered_results": filtered_results,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="citadel_ttp_aggregator")
    ap.add_argument("--citadel-dir", required=True, help="Directory with daily Citadel JSONs")
    ap.add_argument("--flytrap", default=None, help="Optional flytrap-promoted.json path")
    ap.add_argument("--access", default=None, help="Optional gateway access.jsonl path")
    ap.add_argument("--probes", default=None, help="Optional sanitized_probes.jsonl path")
    ap.add_argument("--radar", default=None, help="Optional radar_latest.json to filter & re-rank")
    ap.add_argument("--out", default=None, help="Optional output JSON path")
    args = ap.parse_args(argv)

    signal = aggregate_citadel_ttp_signal(
        citadel_dir=Path(args.citadel_dir),
        flytrap_path=Path(args.flytrap) if args.flytrap else None,
        access_path=Path(args.access) if args.access else None,
        sanitized_probes_path=Path(args.probes) if args.probes else None,
    )
    output: dict[str, Any] = {"ttp_signal": signal}
    if args.radar:
        radar_doc = json.loads(Path(args.radar).read_text(encoding="utf-8"))
        output["radar_ablation"] = score_radar_targets(radar_doc, signal)

    rendered = json.dumps(output, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
