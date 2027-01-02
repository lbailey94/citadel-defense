#!/usr/bin/env python3
"""violet_immunize.py — Replay-Driven Fast-Path Synthesizer for VIOLET.

Bridges the Deliberative Path (local SLM) to the sub-second Fast Path (Caddy/Fail2ban/nftables)
WITHOUT putting the LLM inline and WITHOUT risking false-positive outages.

Methodology:
1. Receives an anomaly probe pattern flagged by sentinel or wm-judge.
2. Synthesizes a candidate deterministic rule (Caddy matcher or Fail2ban regex).
3. Replays candidate rule against historical clean traffic logs.
4. Requires invariant: True Positives >= 1 AND False Positives == 0.
5. If verified, signs the rule with Ed25519 (redops.key) and stages it for fast-path promotion.

Lineage: VIOLET Pillar P3 (Fail-Closed) & P5 (Explain-or-Execute).
"""

import base64
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

STATE_DIR = Path(os.environ.get("VIOLET_STATE_DIR", os.path.expanduser("~/.local/state/whitemagic")))
RULES_DIR = STATE_DIR / "active-rules"
KEY_PATH = Path(os.environ.get("VIOLET_KEY_PATH", os.path.expanduser("~/.config/whitemagic/violet/redops.key")))
CHAIN_PATH = STATE_DIR / "vps-sentinel.chain.jsonl"

ANTIBODY_IR_SCHEMA = "wm.antibody.ir/1.0"
VALK4_FORMAT_VERSION = "VALK4 v3"

KNOWN_DEFAULT_SEEDS: frozenset[bytes] = frozenset({
    b"citadel-mcp-honeypot-synthetic-canary-wm1-seed-v1",
    b"citadel-mcp-honeypot-cpr-corpus-signing-seed-v1",
    b"default",
    b"test-seed",
})
KNOWN_DEFAULT_SEED_SHA256: frozenset[str] = frozenset(
    hashlib.sha256(s).hexdigest() for s in KNOWN_DEFAULT_SEEDS
)


def deterministic_rule_id(pattern: str) -> str:
    """Compute a deterministic SHA-256 rule ID stable across Python processes."""
    digest = hashlib.sha256(str(pattern).encode("utf-8")).hexdigest()
    return f"rule_{digest[:12]}"


def assert_non_default_seed(seed: bytes | str, *, prod_mode: bool = True) -> str:
    """Fail-closed seed guard rejecting known default canary/corpus seeds in prod mode."""
    raw = seed.encode("utf-8") if isinstance(seed, str) else bytes(seed)
    fp = hashlib.sha256(raw).hexdigest()
    if prod_mode and (not raw or raw in KNOWN_DEFAULT_SEEDS or fp in KNOWN_DEFAULT_SEED_SHA256):
        raise ValueError("Default or empty canary/corpus seed rejected in prod_mode (fail-closed)")
    return fp


def compile_antibody_ir(
    rule: dict,
    *,
    verification: dict | None = None,
    valk4_version: str = VALK4_FORMAT_VERSION,
) -> dict:
    """Compile a synthesized rule into typed `wm.antibody.ir/1.0` targeting Caddy, Nonary `-0`, and VALK4 v3."""
    pattern = str(rule.get("pattern") or "")
    rule_id = str(rule.get("rule_id") or deterministic_rule_id(pattern))
    pattern_sha = hashlib.sha256(pattern.encode("utf-8")).hexdigest()
    caddy_directive = rule.get(
        "caddy_directive",
        f"@block_{rule_id} path {pattern}*\nrespond @block_{rule_id} 403\n",
    )
    ir = {
        "schema": ANTIBODY_IR_SCHEMA,
        "rule_id": rule_id,
        "pattern": pattern,
        "pattern_sha256": pattern_sha,
        "targets": {
            "caddy": {
                "matcher": f"@block_{rule_id}",
                "directive": caddy_directive,
            },
            "nonary_veto_row": {
                "slot": "-0",
                "action": "VETO",
                "rule_id": rule_id,
                "pattern": pattern,
                "pattern_sha256": pattern_sha,
            },
            "valk4": {
                "format": valk4_version,
                "antibody_id": f"ab_{pattern_sha[:16]}",
                "pattern_sha256": pattern_sha,
            },
        },
        "verification": verification,
    }
    canonical = json.dumps(ir, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ir["ir_sha256"] = hashlib.sha256(canonical).hexdigest()
    return ir


def verify_maker_checker_bundle(bundle: dict, *, prod_mode: bool = False) -> dict:
    """Enforce 4-gate `Maker != Checker` promotion invariant and fail-closed seed guard.

    Gates:
      1. Structure & deterministic SHA-256 `rule_id`
      2. Replay invariant (`verified_safe=True`, `TP >= 1`, `FP == 0`)
      3. Distinct Maker and Checker Ed25519 keys (`maker_pubkey != checker_pubkey`) + valid dual signatures
      4. Shadow canary passed with `false_positives == 0`
    """
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return {"valid": False, "errors": ["bundle must be a dict"], "gates_passed": 0}

    seed_fp = bundle.get("seed_fingerprint")
    if prod_mode:
        if not isinstance(seed_fp, str) or not seed_fp or seed_fp in KNOWN_DEFAULT_SEED_SHA256:
            errors.append("default_or_missing_seed_rejected_in_prod")

    gates_passed = 0
    # Gate 1: deterministic rule_id & antibody IR
    rule = bundle.get("rule")
    if isinstance(rule, dict) and isinstance(rule.get("pattern"), str):
        expected_id = deterministic_rule_id(rule["pattern"])
        if rule.get("rule_id") == expected_id:
            gates_passed += 1
        else:
            errors.append(f"non_deterministic_rule_id:{rule.get('rule_id')}!={expected_id}")
    else:
        errors.append("missing_rule_or_pattern")

    # Gate 2: replay invariant
    ver = bundle.get("verification")
    if (
        isinstance(ver, dict)
        and bool(ver.get("verified_safe"))
        and int(ver.get("true_positives") or 0) >= 1
        and int(ver.get("false_positives_count") if ver.get("false_positives_count") is not None else -1) == 0
    ):
        gates_passed += 1
    else:
        errors.append("replay_invariant_failed")

    # Gate 3: Maker != Checker distinct Ed25519 keys and signatures
    maker_hex = bundle.get("maker_pubkey")
    checker_hex = bundle.get("checker_pubkey")
    maker_sig = bundle.get("maker_signature")
    checker_sig = bundle.get("checker_signature")
    if not all(isinstance(x, str) and x for x in (maker_hex, checker_hex, maker_sig, checker_sig)):
        errors.append("missing_maker_or_checker_credentials")
    elif maker_hex.lower() == checker_hex.lower():
        errors.append("self_signed_maker_equals_checker_rejected")
    else:
        signable = {
            "rule": bundle.get("rule"),
            "verification": bundle.get("verification"),
            "antibody_ir": bundle.get("antibody_ir"),
            "shadow_canary": bundle.get("shadow_canary"),
            "promoted_at": bundle.get("promoted_at"),
        }
        payload = json.dumps(signable, sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            mpub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(maker_hex))
            cpub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(checker_hex))
            mpub.verify(base64.urlsafe_b64decode(maker_sig + "=="), payload)
            cpub.verify(base64.urlsafe_b64decode(checker_sig + "=="), payload)
            gates_passed += 1
        except (InvalidSignature, ValueError, TypeError) as exc:
            errors.append(f"dual_signature_invalid:{exc}")

    # Gate 4: shadow canary
    canary = bundle.get("shadow_canary")
    if (
        isinstance(canary, dict)
        and canary.get("passed") is True
        and int(canary.get("false_positives") if canary.get("false_positives") is not None else -1) == 0
    ):
        gates_passed += 1
    else:
        errors.append("shadow_canary_not_passed")

    return {"valid": len(errors) == 0 and gates_passed == 4, "gates_passed": gates_passed, "errors": errors}


class FastPathImmunizer:
    def __init__(self, key_path: Path = KEY_PATH):
        self.key_path = key_path
        RULES_DIR.mkdir(parents=True, exist_ok=True)
        self.priv_key = self._load_privkey()

    def _load_privkey(self) -> Ed25519PrivateKey:
        if not self.key_path.exists():
            raise FileNotFoundError(f"Missing signing key at {self.key_path}")
        raw = self.key_path.read_text().strip()
        seed = base64.urlsafe_b64decode(raw + "==")
        return Ed25519PrivateKey.from_private_bytes(seed)

    def synthesize_rule(self, probe_sample: str, rule_type: str = "caddy") -> dict:
        """Synthesize a deterministic blocking rule from an attack probe sample."""
        # Sanitize and extract core malicious token/path
        raw_sample = probe_sample.strip()
        path_match = re.search(r"(/[a-zA-Z0-9_\-\.\/]+)", raw_sample)
        if path_match:
            target_path = path_match.group(1)
        else:
            cleaned = raw_sample.split()[0] if " " in raw_sample else raw_sample
            target_path = cleaned
        target_path = target_path.split("?")[0]  # strip query params for base path match

        rule_id = deterministic_rule_id(target_path)
        now = datetime.now(timezone.utc).isoformat()

        if rule_type == "caddy":
            definition = {
                "rule_id": rule_id,
                "type": "caddy",
                "matcher": f"@block_{rule_id}",
                "pattern": target_path,
                "caddy_directive": f"@block_{rule_id} path {target_path}*\nrespond @block_{rule_id} 403\n",
                "created_at": now
            }
        else:
            escaped = re.escape(target_path)
            definition = {
                "rule_id": rule_id,
                "type": "fail2ban",
                "pattern": target_path,
                "failregex": f'^<HOST> -.*"(GET|POST|HEAD) {escaped}.*" (?:400|403|404)',
                "created_at": now
            }

        definition["antibody_ir"] = compile_antibody_ir(definition)
        return definition

    def replay_verify(self, rule: dict, attack_samples: list, clean_traffic_log: list) -> dict:
        """Replay candidate rule against attack samples and clean traffic logs."""
        pattern = rule.get("pattern", "")
        regex = re.compile(re.escape(pattern))

        true_positives = 0
        false_positives = []

        # 1. Test against attack samples
        for sample in attack_samples:
            if regex.search(sample):
                true_positives += 1

        # 2. Test against historical clean traffic
        for log_line in clean_traffic_log:
            if regex.search(log_line):
                false_positives.append(log_line)

        is_safe = (true_positives >= 1) and (len(false_positives) == 0)

        result = {
            "rule_id": rule["rule_id"],
            "pattern": pattern,
            "true_positives": true_positives,
            "false_positives_count": len(false_positives),
            "false_positives_samples": false_positives[:3],
            "verified_safe": is_safe,
            "evaluated_at": datetime.now(timezone.utc).isoformat()
        }

        return result

    def sign_and_promote(self, rule: dict, verification: dict) -> Path:
        """Sign verified rule with Ed25519 and save to active-rules."""
        if not verification.get("verified_safe"):
            raise ValueError(f"Cannot promote unsafe rule: {verification}")

        bundle = {
            "rule": rule,
            "verification": verification,
            "promoted_at": datetime.now(timezone.utc).isoformat()
        }

        bundle_bytes = json.dumps(bundle, sort_keys=True).encode("utf-8")
        sig = self.priv_key.sign(bundle_bytes)
        bundle["signature"] = base64.urlsafe_b64encode(sig).decode("ascii")
        bundle["pubkey"] = self.priv_key.public_key().public_bytes_raw().hex()

        out_path = RULES_DIR / f"{rule['rule_id']}.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2)

        # Append to Blue-Ops evidence chain
        self._record_immunization_evidence(bundle)
        return out_path

    def sign_and_promote_dual(
        self,
        rule: dict,
        verification: dict,
        *,
        checker_priv_key: Ed25519PrivateKey,
        shadow_canary: dict | None = None,
        seed: bytes | str | None = None,
        prod_mode: bool = False,
        out_dir: Path | None = None,
    ) -> Path:
        """4-gate `Maker != Checker` dual-signed promotion with `wm.antibody.ir/1.0` & seed guard."""
        if not verification.get("verified_safe"):
            raise ValueError(f"Cannot promote unsafe rule: {verification}")

        seed_fp = assert_non_default_seed(seed if seed is not None else b"", prod_mode=prod_mode) if (prod_mode or seed is not None) else None
        canary_obj = shadow_canary if shadow_canary is not None else {
            "passed": False,
            "false_positives": -1,
            "reason": "shadow_canary_missing",
        }
        antibody_ir = compile_antibody_ir(rule, verification=verification)
        promoted_at = datetime.now(timezone.utc).isoformat()
        signable = {
            "rule": rule,
            "verification": verification,
            "antibody_ir": antibody_ir,
            "shadow_canary": canary_obj,
            "promoted_at": promoted_at,
        }
        payload = json.dumps(signable, sort_keys=True, separators=(",", ":")).encode("utf-8")
        maker_pub = self.priv_key.public_key().public_bytes_raw().hex()
        checker_pub = checker_priv_key.public_key().public_bytes_raw().hex()
        if maker_pub.lower() == checker_pub.lower():
            raise ValueError("Maker != Checker violation: self-signed bundle rejected")

        bundle = {
            **signable,
            "maker_pubkey": maker_pub,
            "maker_signature": base64.urlsafe_b64encode(self.priv_key.sign(payload)).decode("ascii"),
            "checker_pubkey": checker_pub,
            "checker_signature": base64.urlsafe_b64encode(checker_priv_key.sign(payload)).decode("ascii"),
            "seed_fingerprint": seed_fp,
        }
        check = verify_maker_checker_bundle(bundle, prod_mode=prod_mode)
        if not check["valid"]:
            raise ValueError(f"4-gate Maker != Checker promotion rejected: {check['errors']}")

        target_dir = Path(out_dir) if out_dir is not None else RULES_DIR
        target_dir.mkdir(parents=True, exist_ok=True)
        out_path = target_dir / f"{rule['rule_id']}.dual.json"
        out_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        self._record_immunization_evidence(bundle)
        return out_path

    def _record_immunization_evidence(self, bundle: dict):
        try:
            import hashlib
            prev_hash = ""
            if CHAIN_PATH.exists():
                lines = CHAIN_PATH.read_text().strip().splitlines()
                if lines:
                    last_entry = json.loads(lines[-1])
                    prev_hash = last_entry.get("hash", "")

            snapshot = f"IMMUNIZE_PROMOTION:{bundle['rule']['rule_id']}:{bundle['rule']['pattern']}:{bundle['promoted_at']}"
            entry_hash = hashlib.sha256((prev_hash + snapshot).encode("utf-8")).hexdigest()
            entry = {
                "ts": bundle["promoted_at"],
                "snapshot": snapshot,
                "prev": prev_hash,
                "hash": entry_hash,
                "detail": bundle
            }
            with open(CHAIN_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception as e:
            sys.stderr.write(f"Chain record failed: {e}\n")


def run_immunization_benchmark():
    """Benchmark the synthesis and replay-verification pipeline."""
    immunizer = FastPathImmunizer()
    print("== Benchmarking Replay-Driven Rule Synthesis ==")

    attack_samples = [
        "GET /.env HTTP/1.1",
        "POST /app/.env.production HTTP/2.0",
        "GET /core/.env.local HTTP/1.1"
    ]

    clean_traffic = [
        '127.0.0.1 - - [18/Oct/2026:10:00:00 +0000] "GET /api/v1/health HTTP/1.1" 200 120',
        '127.0.0.1 - - [18/Oct/2026:10:01:00 +0000] "GET /index.html HTTP/1.1" 200 4500',
        '127.0.0.1 - - [18/Oct/2026:10:02:00 +0000] "POST /api/v2/messages HTTP/1.1" 201 80',
        '127.0.0.1 - - [18/Oct/2026:10:03:00 +0000] "GET /static/app.js HTTP/1.1" 200 120000',
        '127.0.0.1 - - [18/Oct/2026:10:04:00 +0000] "GET /favicon.ico HTTP/1.1" 200 420'
    ]

    start = time.time()
    # 1. Synthesize candidate rule
    rule = immunizer.synthesize_rule("/.env", rule_type="caddy")

    # 2. Replay verify against clean traffic
    verification = immunizer.replay_verify(rule, attack_samples, clean_traffic)

    # 3. Promote & sign
    promoted_file = immunizer.sign_and_promote(rule, verification)
    elapsed = time.time() - start

    print(f"Rule ID: {rule['rule_id']}")
    print(f"Pattern: {rule['pattern']}")
    print(f"True Positives: {verification['true_positives']} | False Positives: {verification['false_positives_count']}")
    print(f"Verified Safe: {verification['verified_safe']}")
    print(f"Promoted and Signed to: {promoted_file}")
    print(f"Synthesis + Replay + Signature Duration: {elapsed*1000:.2f}ms")
    return elapsed, rule, verification


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--bench":
        run_immunization_benchmark()
    elif len(sys.argv) > 1 and sys.argv[1] == "synthesize":
        pattern = sys.argv[2]
        imm = FastPathImmunizer()
        r = imm.synthesize_rule(pattern)
        print(json.dumps(r, indent=2))
    else:
        print("Usage: violet_immunize.py [--bench | synthesize <pattern>]")
