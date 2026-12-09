"""test_violet_citadel_synthesis.py — Unit, control, and 4-Bench tests for VIOLET x Citadel synthesis."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from citadel_shield.middleware import CitadelShieldMiddleware, validate_host_header, validate_ssrf_url
from defense import bench_violet_citadel_synthesis as bench
from defense import citadel_antibody_sync as antibody_sync
from defense import citadel_ttp_aggregator as leg_a
from defense import violet_digital_twin as vdt
from defense import violet_lure_compiler as leg_b
from defense import wm_decoy_taxonomy as tax

SYNC_DIR = Path("/home/lucas/SharedWorkspace/vps_sync/2026-12-09")


class _MockApp:
    def __init__(self) -> None:
        self.called = False

    async def __call__(self, scope: dict, receive, send) -> None:
        self.called = True
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"OK"})


def test_taxonomy_modern_probe_classes_and_1touch_canary_flytrap():
    assert tax.classify_web_path("/score") == "ai_inference_probe"
    assert tax.classify_web_path("/rerank") == "ai_inference_probe"
    assert tax.classify_web_path("/tokenize") == "ai_inference_probe"
    assert tax.classify_web_path("/v1/rerank") == "ai_inference_probe"
    assert tax.classify_web_path("/api/auth/get-session") == "auth_session_probe"
    assert tax.classify_web_path("/api/auth/token") == "auth_session_probe"
    assert tax.classify_web_path("/__data.json") == "framework_ssr_probe"
    assert tax.classify_web_path("/dashboard/__data.json") == "framework_ssr_probe"
    assert tax.classify_web_path("/_app/remote/form") == "framework_ssr_probe"
    assert tax.classify_web_path("/_workflow/status") == "framework_ssr_probe"
    assert tax.classify_web_path("/mcp") is None
    assert tax.classify_web_path("/api/v1/users") is None

    # 1-touch CANARY_REPLAY promotes immediately; single non-canary touch does not
    assert tax.should_promote_flytrap(["auth_session_probe"], canary_replayed=True) == (True, tax.CANARY_REPLAY)
    assert tax.should_promote_flytrap(["auth_session_probe"], canary_replayed=False) == (False, None)
    assert tax.should_promote_flytrap(["auth_session_probe", "ai_inference_probe"]) == (True, "distinct_decoy_classes")


def test_radar_noise_path_filters():
    for noisy in (
        ".changeset/cache-hmac-keys.md",
        ".config/async-primitives/clippy.toml",
        ".config/nextest.toml",
        "Cargo.lock",
        "flake.lock",
        "Cargo.toml",
        "Cross.toml",
        "deny.toml",
    ):
        assert leg_a.is_radar_noise_path(noisy) is True

    for real_code in (
        "vllm/model_executor/models/registry.py",
        "packages/better-auth/src/api/routes/session.ts",
        "bin/reth-bb/src/evm_config.rs",
        "packages/kit/src/runtime/server/page/data.js",
    ):
        assert leg_a.is_radar_noise_path(real_code) is False


@pytest.mark.asyncio
async def test_citadel_shield_strict_host_header_and_ipv6_ssrf_controls():
    app = _MockApp()
    shield = CitadelShieldMiddleware(
        app,
        enable_deception=False,
        allowed_hosts=("127.0.0.1:8760", "localhost:8760"),
    )

    # Disallowed DNS-rebinding Host header blocked with 421
    events: list[dict] = []
    async def send(ev: dict) -> None:
        events.append(ev)

    await shield(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/status",
            "headers": [(b"host", b"evil.attacker.example:8760")],
            "client": ("127.0.0.1", 1234),
        },
        None,
        send,
    )
    assert app.called is False
    assert events[0]["status"] == 421

    # Allowed Host passes through
    events.clear()
    await shield(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/status",
            "headers": [(b"host", b"127.0.0.1:8760")],
            "client": ("127.0.0.1", 1234),
        },
        None,
        send,
    )
    assert app.called is True
    assert events[0]["status"] == 200

    # SSRF positive and negative controls
    fixtures = leg_b.build_shield_hardening_fixtures()
    for case in fixtures["host_header_cases"]:
        ok, _ = validate_host_header(case["host"], case["allowed_hosts"])
        assert ok is case["expected_allow"]
    for case in fixtures["ipv6_ssrf_cases"]:
        ok, _ = validate_ssrf_url(case["url"])
        assert ok is case["expected_allow"]


def test_digital_twin_non_weaponized_modern_decoys(tmp_path: Path):
    from defense.canary_manager import CanaryManager
    key_path = tmp_path / "k.key"
    key_path.write_bytes(b"test-canary-hmac-secret-32-bytes!")
    twin = vdt.ProceduralDigitalTwin(
        canary_mgr=CanaryManager(canary_path=tmp_path / "c.json", key_path=key_path)
    )
    res_ok = twin.vllm_decoy("/rerank", body_text=json.dumps({"query": "x", "documents": ["y"]}))
    assert res_ok is not None
    payload, requires_pow, _ = res_ok
    assert requires_pow is False and "results" in payload

    res_pad = twin.vllm_decoy("/score", body_text=json.dumps({"chat_template_kwargs": {"padding": True}}))
    assert res_pad is not None and res_pad[1] is True

    ba_res = twin.better_auth_decoy("/api/auth/get-session", src_ip="198.51.100.10")
    assert ba_res is not None
    ba_body, set_cookie = ba_res
    assert "better-auth.session_token=" in set_cookie
    hit = twin.canary_mgr.check_token(set_cookie, src_ip="198.51.100.10")
    assert hit["is_canary"] is True

    ssr = twin.framework_ssr_decoy("/__data.json", src_ip="198.51.100.10")
    assert ssr is not None and ssr["type"] == "data"


def test_bench_4_antibody_redaction_and_uri_hash_preservation():
    b4 = bench.run_bench_4_antibody_redaction()
    assert b4["redaction_pct"] == 100.0
    assert b4["secret_and_ip_leaks"] == []
    assert b4["preserved_payload_hashes_count"] == 4
    assert b4["bundle_payload_hashes_count"] == 4
    assert "/rerank" in b4["bundle_observed_uri_paths"]
    assert "/api/auth/get-session" in b4["bundle_observed_uri_paths"]
    assert "/admin/__data.json" in b4["bundle_observed_uri_paths"]
    assert set(b4["classified_decoy_classes"]) >= {"ai_inference_probe", "auth_session_probe", "framework_ssr_probe"}


def test_benches_1_2_3_against_synced_vps_data():
    if not SYNC_DIR.is_dir():
        pytest.skip("Synced VPS telemetry not present on this host")

    b1 = bench.run_bench_1_access_replay(SYNC_DIR)
    assert b1["access_rows_replayed"] == 5201
    assert b1["total_false_positives"] == 0
    assert b1["per_row_fp_hits"] == 0
    assert b1["total_true_positives"] >= 6
    assert b1["negative_overbroad_control"]["verified_safe"] is False

    b2 = bench.run_bench_2_radar_ablation(SYNC_DIR)
    assert b2["targets_checked"] == 24
    assert b2["ablation"]["total_noise_paths_removed"] > 0
    assert "paradigmxyz-reth" in b2["ablation"]["suppressed_noise_trigger_targets"]
    ranked_slugs = [r["slug"] for r in b2["ranked_active_targets"]]
    assert ranked_slugs[0] == "vllm-project-vllm"
    assert ranked_slugs.index("better-auth-better-auth") < ranked_slugs.index("paradigmxyz-reth")

    b3 = bench.run_bench_3_lures_flytrap_pow(SYNC_DIR)
    assert b3["decoy_false_positives"] == 0
    assert b3["decoy_positive_recall"] == "10/10"
    assert b3["oversized_or_padding_pow_429"] is True
    assert b3["sqlite_pow_first_accepted"] is True
    assert b3["sqlite_pow_restart_replay_rejected"] is True
    assert b3["canary_cookie_tripwire_triggered"] is True
    assert b3["one_touch_canary_flytrap_promoted"] is True
    assert b3["single_touch_non_canary_not_promoted"] is True
    assert b3["host_header_fixtures_pass"] is True
    assert b3["ipv6_ssrf_fixtures_pass"] is True
