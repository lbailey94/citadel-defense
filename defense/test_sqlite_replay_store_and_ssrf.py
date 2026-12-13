"""Durable SQLite PoWGate replay custody and IPv6-embedded SSRF literals."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

import defense.violet_pow_gate as pow_gate
from citadel_shield.middleware import validate_ssrf_url
from defense.violet_pow_gate import PoWGate, SQLiteReplayStore


CLIENT_IP = "198.51.100.77"
SECRET = b"pytest-pow-secret-key-32bytes!!"


def _solved_challenge(gate: PoWGate, difficulty: int = 1):
    challenge = gate.generate_challenge(CLIENT_IP, difficulty=difficulty)
    nonce, _, _ = PoWGate.solve(challenge)
    assert nonce is not None
    return challenge, nonce


def test_in_memory_powgate_stays_default_without_path():
    gate = PoWGate(secret=SECRET)
    try:
        assert gate.replay_db_path is None
        assert gate._replay_store is None
        assert gate._db_conn is None
        challenge, nonce = _solved_challenge(gate)
        assert gate.verify_solution(challenge, nonce, CLIENT_IP, check_replay=True) == (True, "verified")
        assert gate.verify_solution(challenge, nonce, CLIENT_IP, check_replay=True) == (
            False,
            "challenge_already_consumed",
        )
    finally:
        gate.close()

    restarted = PoWGate(secret=SECRET)
    try:
        # A new gate without a path keeps an isolated in-memory cache.
        assert restarted.verify_solution(challenge, nonce, CLIENT_IP, check_replay=True) == (True, "verified")
    finally:
        restarted.close()


def test_sqlite_replay_rejection_survives_process_restart(tmp_path: Path):
    db_path = tmp_path / "nested" / "pow_replay.sqlite"
    gate1 = PoWGate(secret=SECRET, replay_db_path=db_path)
    try:
        assert isinstance(gate1._replay_store, SQLiteReplayStore)
        mode = gate1._db_conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() == "wal"
        sync = gate1._db_conn.execute("PRAGMA synchronous").fetchone()[0]
        assert sync == 2  # FULL
        challenge, nonce = _solved_challenge(gate1)
        assert gate1.verify_solution(challenge, nonce, CLIENT_IP, check_replay=True) == (True, "verified")
    finally:
        gate1.close()

    gate2 = PoWGate(secret=SECRET, replay_db_path=db_path)
    try:
        assert gate2.verify_solution(challenge, nonce, CLIENT_IP, check_replay=True) == (
            False,
            "challenge_already_consumed",
        )
        # A mathematically valid replay must not be recorded as a new claim.
        assert gate2.verify_solution(challenge, nonce, CLIENT_IP, check_replay=False) == (True, "verified")
        count = gate2._db_conn.execute("SELECT COUNT(*) FROM pow_consumed").fetchone()[0]
        assert count == 1
    finally:
        gate2.close()


def test_sqlite_concurrent_workers_cannot_double_spend(tmp_path: Path):
    db_path = tmp_path / "concurrent_replay.sqlite"
    seed = PoWGate(secret=SECRET, replay_db_path=db_path)
    try:
        challenge, nonce = _solved_challenge(seed)
    finally:
        seed.close()

    rendezvous = threading.Barrier(8)

    def redeem(_idx: int):
        worker = PoWGate(secret=SECRET, replay_db_path=db_path)
        try:
            rendezvous.wait(timeout=10)
            return worker.verify_solution(challenge, nonce, CLIENT_IP, check_replay=True)
        finally:
            worker.close()

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(redeem, range(8)))

    assert results.count((True, "verified")) == 1
    assert results.count((False, "challenge_already_consumed")) == 7


def test_sqlite_ttl_prune_drops_expired_custody(tmp_path: Path):
    db_path = tmp_path / "ttl_replay.sqlite"
    now = int(time.time())
    gate = PoWGate(secret=SECRET, ttl_seconds=30, replay_db_path=db_path)
    try:
        with patch.object(pow_gate.time, "time", return_value=now):
            challenge, nonce = _solved_challenge(gate)
            assert gate.verify_solution(challenge, nonce, CLIENT_IP, check_replay=True) == (True, "verified")
        with patch.object(pow_gate.time, "time", return_value=now + gate.ttl + 31):
            fresh, fresh_nonce = _solved_challenge(gate)
            assert gate.verify_solution(fresh, fresh_nonce, CLIENT_IP, check_replay=True) == (True, "verified")
            count = gate._db_conn.execute("SELECT COUNT(*) FROM pow_consumed").fetchone()[0]
            assert count == 1
            assert gate.verify_solution(challenge, nonce, CLIENT_IP, check_replay=True)[0] is False
    finally:
        gate.close()


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://1.1.1.1/dns-query", True),
        ("http://134744072/", True),  # decimal 8.8.8.8
        ("http://0x08080808/", True),
        ("http://[2606:4700:4700::1111]/", True),
        ("http://[64:ff9b::8.8.8.8]/", True),  # NAT64 embedding a global IPv4
        ("http://[::ffff:127.0.0.1]/", False),
        ("http://[::ffff:127.0.0.1]/latest/meta-data/", False),
        ("http://[::ffff:169.254.169.254]/", False),
        ("http://[::ffff:169.254.169.254]/latest/meta-data/", False),
        ("http://[64:ff9b::10.0.0.1]/", False),
        ("http://[64:ff9b::10.0.0.1]/latest/meta-data/", False),
        ("http://[64:ff9b::127.0.0.1]/", False),
        ("http://[64:ff9b::169.254.169.254]/latest/meta-data/", False),
        ("http://2130706433/", False),  # decimal 127.0.0.1
        ("http://0x7f000001/", False),
        ("http://017700000001/", False),  # octal dword 127.0.0.1
        ("http://0177.0.0.1/", False),
        ("http://0x7f.0.0.1/", False),
        ("http://0x7f.0x0.0x0.0x1/", False),
        ("http://127.1/", False),  # inet_aton short form
        ("http://10.1/", False),
        ("http://2852039166/", False),  # decimal 169.254.169.254
        ("https://api.whitemagic.dev/v1/health", True),
    ],
)
def test_ipv6_embedded_and_obfuscated_ipv4_ssrf(url: str, expected: bool):
    ok, reason = validate_ssrf_url(url)
    assert ok is expected, f"url={url} got ok={ok} reason={reason}"
    if not expected:
        assert reason == "blocked_non_global_ip"
