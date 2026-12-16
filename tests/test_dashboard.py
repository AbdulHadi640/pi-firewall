"""tests/test_dashboard.py -- dashboard stats on synthetic frames (no DB, no UI)."""
import pandas as pd

from dashboard import compute_stats, verified_leaks


def _requests():
    return pd.DataFrame([
        {"final_status": "allowed", "output_verified": 0, "output_leaked": 0},
        {"final_status": "blocked_input", "output_verified": 0, "output_leaked": 0},
        {"final_status": "blocked_output", "output_verified": 1, "output_leaked": 1},
        {"final_status": "firewall_off", "output_verified": 1, "output_leaked": 1},
    ])


def _events():
    return pd.DataFrame([
        {"action": "allow", "reason": "low_risk", "canary_leaked": 0},
        {"action": "block", "reason": "high_risk", "canary_leaked": 0},
        {"action": "block", "reason": "canary_leak", "canary_leaked": 1},
    ])


def test_compute_stats_counts_statuses_and_leaks():
    stats = compute_stats(_events(), _requests())
    assert stats["requests"] == 4
    assert stats["allowed"] == 1
    assert stats["blocked_input"] == 1
    assert stats["blocked_output"] == 1
    assert stats["firewall_off"] == 1
    assert stats["verified_leaks"] == 2
    assert stats["leaks"] == 2


def test_compute_stats_on_empty_frames():
    stats = compute_stats(pd.DataFrame(), pd.DataFrame())
    assert stats["requests"] == 0 and stats["verified_leaks"] == 0


def test_verified_leaks_finds_canary_events():
    leaks = verified_leaks(_events(), _requests())
    assert len(leaks) == 3  # 1 event + 2 requests with output_verified == 1
    assert (leaks["canary_leaked"].fillna(0).astype(int) == 1).any()
