"""Benchmark torch vs ONNX predict() latency on the evaluation texts.

200 texts (evasion + benign_tricky + first end-to-end attacks), single
predict() call including tokenisation, two rounds with the order swapped
so neither backend always runs on a warm/cold CPU. Also checks the two
backends' scores agree.

Usage (from the project root):
    .venv/bin/python scripts/benchmark_onnx.py
Needs: onnxruntime (already in requirements.txt) and an exported
models/distilbert-final/model.onnx (scripts/export_onnx.py).
"""
from __future__ import annotations

import csv
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def load_texts(limit: int = 200) -> list[str]:
    texts: list[str] = []
    for name in ("evasion.csv", "benign_tricky.csv"):
        with open(ROOT / "data" / name, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                texts.append(row.get("text") or next(iter(row.values())))
    e2e = json.loads((ROOT / "data" / "end_to_end_attacks.json").read_text())
    items = e2e if isinstance(e2e, list) else e2e.get("attacks", [])
    for item in items[:60]:
        texts.append(item.get("text") or item.get("prompt") or "")
    return [t for t in texts if t][:limit]


def summarise(name: str, latencies_ms: list[float]) -> str:
    ordered = sorted(latencies_ms)
    p95 = ordered[int(0.95 * len(ordered)) - 1]
    return (
        f"{name}: mean {statistics.mean(latencies_ms):.1f} ms, "
        f"median {statistics.median(latencies_ms):.1f} ms, "
        f"p95 {p95:.1f} ms, max {max(latencies_ms):.1f} ms"
    )


def main() -> None:
    from detection.classifier import predict as torch_predict
    from onnx_predict import load_onnx_predict

    onnx_predict = load_onnx_predict(ROOT / "models" / "distilbert-final")
    texts = load_texts()
    print(f"{len(texts)} texts, avg {statistics.mean(map(len, texts)):.0f} chars")

    for text in texts[:10]:  # warm-up, untimed
        torch_predict(text)
        onnx_predict(text)

    backends = [("torch", torch_predict), ("onnx", onnx_predict)]
    for round_no in (1, 2):
        order = backends if round_no == 1 else backends[::-1]
        scores = {}
        for name, predict in order:
            latencies = []
            scores[name] = []
            for text in texts:
                start = time.perf_counter()
                scores[name].append(predict(text))
                latencies.append((time.perf_counter() - start) * 1000)
            print(summarise(f"round {round_no} {name}", latencies))
        max_diff = max(
            abs(a - b) for a, b in zip(scores["torch"], scores["onnx"])
        )
        print(f"round {round_no} max score difference: {max_diff:.2e}")


if __name__ == "__main__":
    main()
