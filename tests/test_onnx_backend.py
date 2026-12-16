"""ONNX backend opt-in and stale-export guard (onnx_predict.py).

The guard is the point: after retraining, model.safetensors is replaced
but model.onnx still holds the old weights until re-exported. Serving
that silently would undo the retraining, so it must fail loudly.
No real model is loaded here.
"""
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from onnx_predict import backend_from_env, check_onnx_fresh  # noqa: E402


def _touch(path: Path, mtime: float) -> None:
    path.write_bytes(b"x")
    os.utime(path, (mtime, mtime))


def test_missing_onnx_export_raises(tmp_path):
    with pytest.raises(RuntimeError, match="export_onnx"):
        check_onnx_fresh(tmp_path)


def test_stale_onnx_export_raises(tmp_path):
    now = time.time()
    _touch(tmp_path / "model.onnx", now - 100)
    _touch(tmp_path / "model.safetensors", now)  # retrained after export
    with pytest.raises(RuntimeError, match="stale"):
        check_onnx_fresh(tmp_path)


def test_fresh_onnx_export_ok(tmp_path):
    now = time.time()
    _touch(tmp_path / "model.safetensors", now - 100)
    _touch(tmp_path / "model.onnx", now)
    assert check_onnx_fresh(tmp_path) == tmp_path / "model.onnx"


def test_backend_default_is_torch(monkeypatch):
    monkeypatch.delenv("PI_FIREWALL_BACKEND", raising=False)
    assert backend_from_env() == "torch"
    monkeypatch.setenv("PI_FIREWALL_BACKEND", "torch")
    assert backend_from_env() == "torch"


def test_backend_onnx_opt_in(monkeypatch):
    monkeypatch.setenv("PI_FIREWALL_BACKEND", "onnx")
    assert backend_from_env() == "onnx"


def test_backend_unknown_value_raises(monkeypatch):
    monkeypatch.setenv("PI_FIREWALL_BACKEND", "gpu")
    with pytest.raises(RuntimeError, match="PI_FIREWALL_BACKEND"):
        backend_from_env()
