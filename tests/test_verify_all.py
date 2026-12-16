"""Tests for scripts/verify_all.py target checking (no model needed)."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "verify_all", ROOT / "scripts" / "verify_all.py")
verify_all = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify_all)


def _write_results(tmp_path, monkeypatch, data):
    monkeypatch.setattr(verify_all, "OUT", tmp_path)
    (tmp_path / "results.json").write_text(json.dumps(data), encoding="utf-8")


def test_targets_pass_and_miss_reported_honestly(tmp_path, monkeypatch):
    _write_results(tmp_path, monkeypatch, {
        "direct": {"recall": 0.95, "precision": 0.92, "fpr": 0.37},
        "indirect": {"recall": 1.0},
        "collapser_gain": {"gain_pp": 48.3},
        "latency": {"p95_ms": 311.0},
    })
    checks = {c["label"]: c["status"] for c in verify_all.check_targets()}
    assert checks["recall"] == "PASS"
    assert checks["tricky-benign FPR"] == "MISS"
    assert checks["latency p95 (ms)"] == "MISS"
    assert checks["collapser gain (pp)"] == "PASS"


def test_missing_results_is_not_a_pass(tmp_path, monkeypatch):
    monkeypatch.setattr(verify_all, "OUT", tmp_path)
    checks = verify_all.check_targets()
    assert checks and all(c["status"].startswith("not measured")
                          for c in checks)
