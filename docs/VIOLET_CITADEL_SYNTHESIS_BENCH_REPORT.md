# VIOLET × Citadel Bidirectional Synthesis — Benchmark & Wave-2 Upgrade Report

- **Branch:** `feat/violet-citadel-synthesis-bench` (branched from `feat/citadel-shield-3.1-sqlite-powgate` @ `f787b97`)
- **Policy Posture:** `0.00 CU` · `NO_CLAUDE=1` · `ZERO_EA=1` · `ZERO_EXTERNAL_PUSHES=1` · `RED_LANE=HOLD` (no VPS deployment or external pushes)
- **Audit-Scope Compliance (`docs/AUDIT_SCOPE.md`):** Zero synthetic composite scores; all metrics below are directly measured from deterministic local runs with explicit positive/negative controls, TP/FP counts, and p50/p99 latencies.

---

## 1. Implemented Architecture

1. **Leg A — Citadel → VIOLET TTP Aggregator & Radar Noise Filter (`defense/citadel_ttp_aggregator.py`)**
   - Emits `citadel_ttp_signal/1.0` from synced Citadel daily IOC JSONs (`2026-12-01..09.json`), `flytrap-promoted.json`, gateway `access.jsonl`, and optional `wm.citadel-sanitized-probe/1.0` streams.
   - Implements `is_radar_noise_path` filtering `.changeset/*.md`, `.config/*`, `*.lock`, and root `*.toml`, plus `filter_radar_result` and `score_radar_targets` (`violet_radar_filtered/1.0`) to suppress pure config/harness `SECURITY_COMMIT_DIFF` false positives and re-weight targets by live probe demand.
2. **Leg B — VIOLET → Citadel Non-Weaponized Lure Compiler (`defense/violet_lure_compiler.py`)**
   - Compiles `violet_lure_pack/1.0` strictly from endpoint/schema metadata on `ALERT` and `VARIANT_TRIGGER` targets (`vllm-project/vllm`, `better-auth/better-auth`, `sveltejs/kit`, `vercel/workflow`) plus Host-header (DNS rebinding) and IPv6-SSRF fixtures.
3. **Taxonomy & Deception Surface Extensions**
   - `defense/wm_decoy_taxonomy.py`: Added `ai_inference_probe` (`/score`, `/rerank`, `/tokenize`, `/v1/score`, `/v1/rerank`, `/v1/tokenize`), `auth_session_probe` (`/api/auth/`, `/api/auth`), `framework_ssr_probe` (`/__data.json`, `*/__data.json`, `/_app/`, `/_workflow/`), and `should_promote_flytrap` enforcing 1-touch `CANARY_REPLAY` promotion.
   - `defense/violet_digital_twin.py`: Added non-weaponized `vllm_decoy` (enforcing `PoWGate` HTTP 429 on oversized/malformed/`chat_template_kwargs` padding requests), `better_auth_decoy` (minting HMAC canary `Set-Cookie: better-auth.session_token=...` and scanning incoming `Cookie` headers for 1-touch `CANARY_REPLAY` tripwire), and `framework_ssr_decoy`.
   - `citadel_shield/middleware.py`: Added `validate_host_header`, `validate_ssrf_url` (blocking `[::1]`, `[::ffff:127.0.0.1]`, `[::ffff:169.254.169.254]`, `[fe80::1%eth0]`, `[fc00::1]`, integer/hex/octal IPs), and opt-in `allowed_hosts` enforcement (HTTP 421).
4. **Loop A Scrubbing & URI/Hash Preservation (`defense/citadel_antibody_sync.py`)**
   - Fixed compressed IPv6 (`::1`, `::ffff:...`, zone IDs) redaction in `_IPV6_RE`, added module-level `u64_digest`, preserved scrubbed `uri_path` and `payload_sha256` / `payload_hashes` + `observed_uri_paths`, and fixed `decoy_class` extraction from HTTP request lines (`GET /.env HTTP/1.1`, `POST /rerank ...`).
   - Fixed URL-path extraction in `defense/violet_immunize.py` (`FastPathImmunizer.synthesize_rule`) so full HTTP request lines extract the URI path rather than the HTTP verb.

---

## 2. Reproducible 4-Bench Results (`defense/bench_violet_citadel_synthesis.py`)

Synced read-only VPS dataset: `/home/lucas/SharedWorkspace/vps_sync/2026-12-09/` (`access.jsonl`: 5,201 rows; `radar_latest.json`: 24 targets; `2026-12-01..09.json`: 9 daily reports; `flytrap-promoted.json`: 1,520 IPs).

| Bench | Scope & Controls | Measured Result | Latency |
| :--- | :--- | :--- | :--- |
| **Bench 1: Access Replay** | `FastPathImmunizer.replay_verify` across all **5,201** real `access.jsonl` rows; 6 positive attack controls (`/.env`, `/rerank`, `/score`, `/tokenize`, `/api/auth/get-session`, `/__data.json`) + 1 overbroad negative control (`/mcp`) | **TP = 6/6**, **FP = 0** (`per_row_fp_hits = 0`); negative control `/mcp` correctly rejected (`FP = 5,074`, `verified_safe = false`) | Rule eval **p50 = 1.201 ms**, **p99 = 1.710 ms**; per-row scan **p50 = 0.0016 ms**, **p99 = 0.0054 ms** |
| **Bench 2: Radar Ablation** | Signal-to-noise ablation over all **24** live targets in `radar_latest.json` | **65 noise paths removed** (**36.52%** reduction over 178 inspected sample/trigger paths: 35/148 changed-sample paths + 30/30 noisy trigger paths); `paradigmxyz-reth` `SECURITY_COMMIT_DIFF` suppressed to `CLEAN_DIFF`; `vllm-project-vllm` (`ALERT`, `$40k`) ranked #1 (`78,400.0`) | **75.671 ms** total |
| **Bench 3: Lures, Flytrap & SQLite PoWGate** | 10 positive decoy paths + 6 negative paths; live `ProceduralDigitalTwin` + `PoWGate` (SQLite) + `CanaryManager` + Host/IPv6-SSRF fixtures | Decoy recall **10/10**, **FP = 0**; `/score` padding triggers **HTTP 429**; SQLite PoWGate accepts fresh d=3 solution (**5,181 iters**, **9.28 ms**), rejects cross-restart replay (`challenge_already_consumed`), logs **3** `BountyLedger` entries; `better-auth` cookie replay triggers `X-Citadel-Canary-Tripwire: TRIGGERED` + 1-touch `canary_replay` Flytrap promotion (single non-canary touch not promoted); Host-header & IPv6-SSRF controls **100% pass** | Twin roundtrip **p50 = 45.825 ms**, **p99 = 62.053 ms** (includes 30–80 ms biomimetic jitter) |
| **Bench 4: Antibody Redaction** | 4 multi-source probe records containing IPv4, IPv6 (`2001:db8::42`, `::1`, `::ffff:198.51.100.99`), `/home/lucas`, `sk-proj-...`, `ghp_...`, `0x` + 64 hex, and `password=...` | **100.0% redaction** (`secret_and_ip_leaks = []`), **4/4 `payload_hashes`** preserved, **3/3 HTTP `uri_path`s** (`/rerank`, `/api/auth/get-session`, `/admin/__data.json`) preserved and classified | **1.191 ms** |

---

## 3. Pytest Verification & Baseline Caveats

- **Full Repository Suite (`pytest -q`):** **123 passed, 24 subtests passed in 7.68s**, with **1** pre-existing failure (`defense/test_violet_blue_red_loop.py::test_ops01_patch_config_allowlist_symlink_perm_pin_and_opsec`, unchanged from baseline `f787b97` where 117 passed, 1 failed).
- **Synthesis + Core Defense Suite (`defense/test_violet_citadel_synthesis.py` + `test_wm_decoy_taxonomy.py` + `test_citadel_shield.py` + `test_pow_gate.py` + `test_bounty_ledger.py` + `test_citadel_benchmark.py`):** **65 passed, 9 subtests passed in 5.06s**.
- **Pre-existing External Patch Drift (Disclosed per `AUDIT_SCOPE.md`):** On baseline `f787b97` before any edits, `defense/test_violet_blue_red_loop.py::test_ops01_patch_config_allowlist_symlink_perm_pin_and_opsec` failed because external live `/home/lucas/Desktop/cybersecurity/ops/cybersec.py` diverged from `ops_patches/cybersec_ops01_hardening.patch` (Hunk #2 failed at line 56). This external drift is outside `citadel-defense` and left untouched.

---

## 4. Wave-2 Upgrade Recommendations (Staged, RED_LANE=HOLD)

1. **Upstream `VIOLET/stage01/04_farm/run/violet_radar.py` Noise Filter:** Port `is_radar_noise_path` + AST/symbol proximity gating directly into `violet_radar.py` so VPS radar runs stop emitting `.changeset/*.md` and `.config/*.toml` siblings at capture time.
2. **Wire `citadel_antibody_sync.py --export-sanitized-probes` into Daily Sync (RED_LANE):** Eliminate the `payload_hashes: []` blind spot in `2026-12-*.json` and feed `ai_inference_probe` / `auth_session_probe` / `framework_ssr_probe` hits directly into `citadel_ttp_signal/1.0`.
3. **VPS DigitalTwin + Caddy Rollout (RED_LANE):** Deploy the vLLM `/score`/`/rerank`/`/tokenize` + `better-auth` canary cookie routes and `citadel_shield` strict `Host`/IPv6-SSRF guards behind Caddy on `152.53.195.47` only after operator approval.
4. **Refresh `ops_patches/cybersec_ops01_hardening.patch`:** Rebase hunk #2 against current `/home/lucas/Desktop/cybersecurity/ops/cybersec.py` in a separate `cybersec` ops maintenance pass.
