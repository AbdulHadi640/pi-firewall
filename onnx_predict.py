"""
onnx_predict.py -- optional ONNX Runtime backend for the classifier.

Opt-in only: set PI_FIREWALL_BACKEND=onnx (see hadi_adapter). The default
stays PyTorch (detection/classifier.py, Hadi's module, untouched).

Why opt-in rather than automatic: after retraining, model.safetensors is
replaced but model.onnx still holds the OLD weights until
scripts/export_onnx.py is re-run. Auto-preferring ONNX would silently
serve the stale model, so load_onnx_predict() refuses to start when the
ONNX export is older than model.safetensors.

Measured 2026-12-12 on this CPU, 200 evaluation texts, single predict()
call including tokenisation, two rounds with order swapped:
  torch  mean 108-129 ms, p95 271-312 ms
  onnx   mean  40-43 ms,  p95  95-100 ms
  max score difference 6.7e-06
Reproduce with scripts/benchmark_onnx.py.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

MODEL_DIR = Path("models/distilbert-final")


def check_onnx_fresh(model_dir: Path = MODEL_DIR) -> Path:
    """Return the ONNX path, or raise if it is missing or stale.

    Stale = older than model.safetensors, i.e. the classifier was
    retrained/replaced after the export was made.
    """
    onnx_path = Path(model_dir) / "model.onnx"
    weights_path = Path(model_dir) / "model.safetensors"
    if not onnx_path.exists():
        raise RuntimeError(
            f"PI_FIREWALL_BACKEND=onnx but {onnx_path} does not exist; "
            "run scripts/export_onnx.py first (needs onnx + onnxruntime)."
        )
    if weights_path.exists() and (
        onnx_path.stat().st_mtime < weights_path.stat().st_mtime
    ):
        raise RuntimeError(
            f"{onnx_path} is older than {weights_path}: the model was "
            "retrained or replaced after the ONNX export, so the export "
            "holds stale weights. Re-run scripts/export_onnx.py, or "
            "unset PI_FIREWALL_BACKEND to use PyTorch."
        )
    return onnx_path


def load_onnx_predict(model_dir: Path = MODEL_DIR) -> Callable[[str], float]:
    """Build a predict(text) -> risk score 0..1 backed by ONNX Runtime."""
    onnx_path = check_onnx_fresh(model_dir)

    import numpy as np
    import onnxruntime as ort
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(str(model_dir))
    session = ort.InferenceSession(
        str(onnx_path), providers=["CPUExecutionProvider"]
    )

    def predict(text: str) -> float:
        enc = tokenizer(
            text, truncation=True, max_length=256, return_tensors="np"
        )
        logits = session.run(
            None,
            {
                "input_ids": enc["input_ids"],
                "attention_mask": enc["attention_mask"],
            },
        )[0]
        shifted = np.exp(logits - logits.max())
        probs = shifted / shifted.sum()
        return float(probs[0][1])

    return predict


def backend_from_env() -> str:
    """'onnx' if PI_FIREWALL_BACKEND=onnx, else 'torch' (the default)."""
    value = os.environ.get("PI_FIREWALL_BACKEND", "").strip().lower()
    if value in ("", "torch"):
        return "torch"
    if value == "onnx":
        return "onnx"
    raise RuntimeError(
        f"Unknown PI_FIREWALL_BACKEND={value!r}; use 'torch' or 'onnx'."
    )
