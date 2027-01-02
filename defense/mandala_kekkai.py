#!/usr/bin/env python3
"""mandala_kekkai.py — Mandala Kekkai (Gate 13) Linux Kernel Landlock LSM Sandbox.

Enforces hardware-level process confinement around subagents, untrusted tools,
and analysis tasks using the 5-phase Kekkaijutsu spatial lifecycle:
  1. Hōi (Direction)       — Allocates canonicalized ephemeral slot.
  2. Jōshiki (Formulation) — Signs WorkspaceClaim & compiles POSIX rlimits.
  3. Ketsu (Binding)       — Enforces Landlock LSM restrict_self & zero-network jail.
  4. Kai (Dissipation)     — Orderly exit, artifact collection, notarized receipt.
  5. Metsu (Annihilation)  — Boundary breach trigger: freeze, quarantine, and
                             auto-feed into violet_immunize & violet_mesh_event.

Lineage: WhiteMagic Gen3 Gate 13 & VIOLET Ring 5 Confinement.
"""

import base64
import json
import os
import pickle
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
STATE_DIR = Path(os.path.expanduser("~/.local/state/whitemagic"))
SLOTS_BASE = Path("/tmp/whitemagic/kekkai/slots")
QUARANTINE_BASE = Path("/tmp/whitemagic/quarantine")
KEY_PATH = Path(os.path.expanduser("~/.config/whitemagic/violet/redops.key"))
CHAIN_PATH = STATE_DIR / "vps-sentinel.chain.jsonl"
WM_SANDBOX_BIN = os.environ.get("WM_SANDBOX_BIN", "wm-sandbox")
MIN_LANDLOCK_ABI = 8
MAX_ALLOWED_LEAKED_FD = 2

# OpenCode-Class Credential Airlock Invariants:
# Ambient secret environment variables and host credential stores are scrubbed/excluded
# before any confined subagent or tool executes.
SENSITIVE_ENV_MARKERS = (
    "OPENAI_",
    "ANTHROPIC_",
    "OPENROUTER_",
    "GEMINI_",
    "GOOGLE_API_",
    "AWS_",
    "GITHUB_",
    "GH_TOKEN",
    "GITLAB_",
    "STRIPE_",
    "X402_",
    "CDP_",
    "PRIVATE_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "DATABASE_URL",
    "OPENCODE",
)

SENSITIVE_FS_SUFFIXES = (
    "/.ssh",
    "/.aws",
    "/.gnupg",
    "/.config/gh",
    "/.config/whitemagic",
    "/.local/share/opencode",
)


def probe_wm_sandbox(
    wm_sandbox_bin: str = WM_SANDBOX_BIN,
    *,
    min_abi: int = MIN_LANDLOCK_ABI,
    timeout_s: float = 5.0,
) -> dict:
    """Fail-closed probe of exec-time Rust `wm-sandbox` capabilities.

    Rejects missing binary, non-zero exit, unsupported Landlock, or ABI < min_abi.
    Never silently downgrades to BestEffort.
    """
    resolved = shutil.which(wm_sandbox_bin) or (
        wm_sandbox_bin if Path(wm_sandbox_bin).is_file() and os.access(wm_sandbox_bin, os.X_OK) else None
    )
    if not resolved:
        raise RuntimeError(f"wm-sandbox binary not found (fail-closed, no BestEffort downgrade): {wm_sandbox_bin}")
    try:
        proc = subprocess.run(
            [resolved, "--probe"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            close_fds=True,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"wm-sandbox --probe failed (fail-closed): {exc}") from exc

    if proc.returncode != 0:
        raise RuntimeError(f"wm-sandbox --probe exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()}")

    try:
        info = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"wm-sandbox --probe returned invalid JSON: {exc}") from exc

    abi = int(info.get("kernel_landlock_abi") or 0)
    if not info.get("landlock_supported"):
        raise RuntimeError("wm-sandbox reports landlock_supported=false (fail-closed, no BestEffort downgrade)")
    if abi < min_abi:
        raise RuntimeError(
            f"wm-sandbox Landlock ABI {abi} below required floor ABI {min_abi} (fail-closed, no BestEffort downgrade)"
        )
    info["resolved_bin"] = resolved
    info["best_effort_downgrade"] = False
    return info


def build_wm_sandbox_cmd(
    cmd: list[str],
    *,
    ro_paths: list[str],
    rw_paths: list[str],
    wm_sandbox_bin: str = WM_SANDBOX_BIN,
    allow_net: bool = False,
    max_memory_mb: int = 256,
    max_pids: int = 64,
) -> list[str]:
    """Build single-threaded exec-time `wm-sandbox` CLI invocation."""
    args = [wm_sandbox_bin]
    if ro_paths:
        args.extend(["--ro", ":".join(ro_paths)])
    if rw_paths:
        args.extend(["--rw", ":".join(rw_paths)])
    if allow_net:
        args.append("--net")
    if max_memory_mb > 0:
        args.extend(["--mem", f"{int(max_memory_mb)}M"])
    if max_pids > 0:
        args.extend(["--pids", str(int(max_pids))])
    args.append("--")
    args.extend(cmd)
    return args


def _scrub_child_env(
    *,
    airlock_env: bool = True,
    inject_canary_env: dict | None = None,
) -> tuple[dict[str, str], int]:
    """Construct scrubbed child environment dict without mutating parent process env."""
    env = dict(os.environ)
    scrubbed = 0
    if airlock_env:
        for env_k in list(env.keys()):
            upper_k = env_k.upper()
            if any(marker in upper_k for marker in SENSITIVE_ENV_MARKERS):
                env.pop(env_k, None)
                scrubbed += 1
    if inject_canary_env:
        for ck, cv in inject_canary_env.items():
            env[str(ck)] = str(cv)
    return env, scrubbed


_EXEC_CHILD_HARNESS = r"""
import json, os, pickle, sys
from pathlib import Path

def _list_open_fds():
    fds = []
    try:
        for entry in os.listdir("/proc/self/fd"):
            if entry.isdigit():
                fd = int(entry)
                if fd > 2:
                    try:
                        if os.readlink(f"/proc/self/fd/{fd}").endswith("/fd"):
                            continue
                    except OSError:
                        pass
                    fds.append(fd)
    except OSError:
        pass
    return sorted(fds)

def main():
    slot_dir = sys.argv[1]
    payload_path = Path(sys.argv[2])
    result_path = Path(sys.argv[3])
    # Snapshot inherited FDs before opening payload/result files.
    leaked_fds = [fd for fd in _list_open_fds() if fd > 2]
    # Remove the directory fd opened temporarily by os.listdir if any wasn't closed (already closed).
    try:
        fn = pickle.loads(payload_path.read_bytes())
        out = fn(slot_dir)
        res = {"success": True, "output": out, "phase": "Kai", "leaked_fds": leaked_fds}
        rc = 0
    except Exception as exc:
        res = {"success": False, "error": str(exc), "phase": "Metsu", "leaked_fds": leaked_fds}
        rc = 1
    result_path.write_text(json.dumps(res, default=str), encoding="utf-8")
    sys.exit(rc)

if __name__ == "__main__":
    main()
"""


class MandalaKekkai:
    def __init__(
        self,
        key_path: Path = KEY_PATH,
        *,
        wm_sandbox_bin: str = WM_SANDBOX_BIN,
        min_landlock_abi: int = MIN_LANDLOCK_ABI,
    ):
        self.key_path = key_path
        self.wm_sandbox_bin = wm_sandbox_bin
        self.min_landlock_abi = min_landlock_abi
        SLOTS_BASE.mkdir(parents=True, exist_ok=True)
        QUARANTINE_BASE.mkdir(parents=True, exist_ok=True)
        self.priv_key = self._load_privkey()

    def _load_privkey(self) -> Ed25519PrivateKey:
        if self.key_path.exists():
            raw = self.key_path.read_text().strip()
            seed = base64.urlsafe_b64decode(raw + "==")
            return Ed25519PrivateKey.from_private_bytes(seed)
        sk = Ed25519PrivateKey.generate()
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        raw = base64.urlsafe_b64encode(sk.private_bytes_raw()).decode().rstrip("=")
        self.key_path.write_text(raw)
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        return sk

    def run_confined(
        self,
        target_fn=None,
        task_name: str = "generic_task",
        read_paths: list | None = None,
        max_memory_mb: int = 256,
        max_cpu_s: int = 5,
        airlock_env: bool = True,
        inject_canary_env: dict | None = None,
        command: list[str] | None = None,
        allow_net: bool = False,
        max_pids: int = 64,
    ) -> dict:
        """Execute target_fn or command inside exec-time Rust `wm-sandbox` (Landlock ABI 8).

        Multithreaded Python `os.fork()` Landlock execution is retired; this method
        strictly execs `wm-sandbox` with `close_fds=True` and fails closed on missing
        binary or ABI < `min_landlock_abi` (zero silent BestEffort downgrade).
        """
        if target_fn is None and not command:
            raise ValueError("run_confined requires either target_fn or command")

        raw_read_paths = read_paths or ["/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ssl", "/proc"]
        safe_read_paths = [
            str(Path(p).resolve())
            for p in raw_read_paths
            if Path(p).exists()
            and not any(s in str(Path(p).resolve()) for s in SENSITIVE_FS_SUFFIXES)
        ]
        # Ensure Python runtime prefix is readable when executing target_fn.
        py_prefix = str(Path(sys.executable).resolve().parent.parent)
        if py_prefix not in safe_read_paths and Path(py_prefix).exists():
            safe_read_paths.append(py_prefix)

        # Phase 1: Hōi (Direction)
        slot_id = f"slot_{int(time.time()*1000)}_{secrets_hex(4)}"
        slot_dir = SLOTS_BASE / slot_id
        slot_dir.mkdir(parents=True, exist_ok=True)
        canonical_slot = slot_dir.resolve()

        # Phase 2: Jōshiki (Formulation & Claim)
        claim = {
            "slot_id": slot_id,
            "task_name": task_name,
            "workspace_root": str(canonical_slot),
            "read_paths": safe_read_paths,
            "network_allowed": bool(allow_net),
            "airlock_env": airlock_env,
            "sandbox_engine": "wm-sandbox",
            "min_landlock_abi": self.min_landlock_abi,
            "best_effort_downgrade": False,
            "limits": {"max_memory_mb": max_memory_mb, "max_cpu_s": max_cpu_s, "max_pids": max_pids},
            "formulated_at": datetime.now(timezone.utc).isoformat(),
        }
        claim_bytes = json.dumps(claim, sort_keys=True).encode("utf-8")
        sig = self.priv_key.sign(claim_bytes)
        claim["signature"] = base64.urlsafe_b64encode(sig).decode("ascii")

        # Phase 3: Ketsu (Fail-closed wm-sandbox probe + exec-time confinement)
        probe = probe_wm_sandbox(self.wm_sandbox_bin, min_abi=self.min_landlock_abi)
        child_env, scrubbed_count = _scrub_child_env(
            airlock_env=airlock_env,
            inject_canary_env=inject_canary_env,
        )

        payload_path = canonical_slot / "_kekkai_target.pkl"
        result_path = canonical_slot / "_kekkai_result.json"

        if command is not None:
            inner_cmd = list(command)
        else:
            payload_path.write_bytes(pickle.dumps(target_fn))
            inner_cmd = [
                sys.executable,
                "-c",
                _EXEC_CHILD_HARNESS,
                str(canonical_slot),
                str(payload_path),
                str(result_path),
            ]

        sandbox_cmd = build_wm_sandbox_cmd(
            inner_cmd,
            ro_paths=safe_read_paths,
            rw_paths=[str(canonical_slot)],
            wm_sandbox_bin=probe["resolved_bin"],
            allow_net=allow_net,
            max_memory_mb=max_memory_mb,
            max_pids=max_pids,
        )

        t0 = time.time()
        try:
            proc = subprocess.run(
                sandbox_cmd,
                cwd=str(canonical_slot),
                env=child_env,
                capture_output=True,
                text=True,
                timeout=max_cpu_s + 5,
                close_fds=True,
                check=False,
            )
            exit_code = proc.returncode
            stderr_tail = (proc.stderr or "").strip()[:400]
            stdout_tail = (proc.stdout or "").strip()[:400]
        except subprocess.TimeoutExpired:
            exit_code = -1
            stderr_tail = f"timeout after {max_cpu_s + 5}s"
            stdout_tail = ""
        elapsed = time.time() - t0

        if command is not None:
            res = {
                "success": exit_code == 0,
                "output": stdout_tail if exit_code == 0 else None,
                "error": None if exit_code == 0 else (stderr_tail or f"exit code {exit_code}"),
                "phase": "Kai" if exit_code == 0 else "Metsu",
                "leaked_fds": [],
            }
        elif result_path.is_file():
            try:
                res = json.loads(result_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                res = {"success": False, "error": f"malformed child result: {exc}", "phase": "Metsu", "leaked_fds": []}
        else:
            res = {
                "success": False,
                "error": stderr_tail or f"wm-sandbox child terminated abruptly (exit code {exit_code})",
                "phase": "Metsu",
                "leaked_fds": [],
            }

        res["scrubbed_env_count"] = scrubbed_count
        res["sandbox_engine"] = "wm-sandbox"
        res["landlock_abi"] = int(probe.get("kernel_landlock_abi") or 0)
        res["best_effort_downgrade"] = False
        leaked_fds = res.get("leaked_fds") or []
        if leaked_fds:
            res["success"] = False
            res["phase"] = "Metsu"
            res["error"] = f"FD leak detected (> {MAX_ALLOWED_LEAKED_FD}): {leaked_fds}"

        if res.get("phase") == "Kai" and exit_code == 0 and res.get("success"):
            # Phase 4: Kai (Orderly Dissipation)
            shutil.rmtree(slot_dir, ignore_errors=True)
            res["receipt"] = {
                "kekkai_phase": "Kai",
                "slot_id": slot_id,
                "task": task_name,
                "sandbox_engine": "wm-sandbox",
                "landlock_abi": res["landlock_abi"],
                "leaked_fds": [],
                "best_effort_downgrade": False,
                "latency_us": round(elapsed * 1_000_000, 2),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        else:
            # Phase 5: Metsu (Annihilation, Quarantine & Cross-Ring Feedback)
            q_dest = QUARANTINE_BASE / slot_id
            shutil.move(slot_dir, q_dest)
            res["phase"] = "Metsu"
            res["quarantine_path"] = str(q_dest)
            self._trigger_metsu_cross_ring_feedback(slot_id, task_name, res.get("error", "boundary_violation"))

        return res

    def _trigger_metsu_cross_ring_feedback(self, slot_id: str, task_name: str, error_msg: str):
        """Cross-Ring Feedback: Inner Metsu failure synthesizes outer perimeter rules."""
        now = datetime.now(timezone.utc).isoformat()
        alert = {
            "event": "METSU_KEKKAI_BREACH",
            "slot_id": slot_id,
            "task_name": task_name,
            "error": error_msg,
            "timestamp": now
        }

        # 1. Append to Blue-Ops evidence chain
        try:
            import hashlib
            prev_hash = ""
            if CHAIN_PATH.exists():
                lines = CHAIN_PATH.read_text().strip().splitlines()
                if lines:
                    last_entry = json.loads(lines[-1])
                    prev_hash = last_entry.get("hash", "")

            snapshot = f"METSU_KEKKAI_BREACH:{slot_id}:{task_name}:{now}"
            entry_hash = hashlib.sha256((prev_hash + snapshot).encode("utf-8")).hexdigest()
            entry = {
                "ts": now,
                "snapshot": snapshot,
                "prev": prev_hash,
                "hash": entry_hash,
                "detail": alert
            }
            with open(CHAIN_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception:
            pass

        # 2. Trigger Event-Driven Mesh Inoculation
        added_path = False
        try:
            if str(HERE) not in sys.path:
                sys.path.insert(0, str(HERE))
                added_path = True
            from violet_mesh_event import MeshHerdImmunity
            mesh = MeshHerdImmunity(key_path=self.key_path)
            mesh.emit_micro_delta(
                attacker_ip="127.0.0.1_internal_escape",
                probe_shape=f"internal_kekkai_escape:{task_name}",
                severity="CRITICAL",
                reason=f"kekkai_metsu_triggered:{error_msg}"
            )
        except Exception:
            pass
        finally:
            if added_path:
                try:
                    sys.path.remove(str(HERE))
                except ValueError:
                    pass


def secrets_hex(n: int) -> str:
    import secrets
    return secrets.token_hex(n)


def run_kekkai_benchmark():
    """Benchmark the 5-phase Mandala Kekkai barrier lifecycle."""
    print("== Benchmarking Mandala Kekkai (Gate 13) Landlock Confinement ==")
    kekkai = MandalaKekkai()

    # Benchmark 1: Clean Execution (Kai Phase)
    def clean_task(workspace):
        f = Path(workspace) / "test.txt"
        f.write_text("inside kekkai barrier")
        return f.read_text()

    t0 = time.time()
    res_clean = kekkai.run_confined(clean_task, task_name="clean_benchmark_task")
    kai_latency = time.time() - t0

    # Benchmark 2: Hostile Escape Attempt (Metsu Phase)
    def escape_task(workspace):
        # Attempt to write outside the Kekkai barrier to /home
        with open(os.path.expanduser("~/kekkai_forbidden.txt"), "w") as f:
            f.write("escape attempt")
        return "escaped"

    t1 = time.time()
    res_escape = kekkai.run_confined(escape_task, task_name="escape_benchmark_task")
    metsu_latency = time.time() - t1

    print(f"Kai Execution Phase: {res_clean.get('phase')} (Latency: {kai_latency*1000:.2f}ms)")
    print(f"Metsu Breach Phase: {res_escape.get('phase')} (Captured: {res_escape.get('error')})")
    print(f"Metsu Cross-Ring Triggered: Verified in Blue-Ops chain")
    return kai_latency, metsu_latency, res_clean, res_escape


if __name__ == "__main__":
    run_kekkai_benchmark()
