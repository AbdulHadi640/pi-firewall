"""scripts/evaluate.py -- full evaluation against the Section 6.4 targets.

Uses the REAL DistilBERT model via hadi_adapter.load_hadi_detection()
and the pipeline scoring path (preprocess -> chunk_variants ->
score_variants, highest score wins). Run from the project root:
    .venv/bin/python scripts/evaluate.py

Measures
    * direct attacks (data/evasion.csv + data/end_to_end_attacks.json)
      vs benign (data/benign_tricky.csv): precision, recall, F1, FPR.
      An input counts as "detected" when its combined score reaches
      t_high (0.70, the block threshold in config.yaml).
    * collapser gain: evasion recall with full variants vs original-only
      (no collapser / decoding), in percentage points.
    * indirect recall: data/indirect.csv through scan_document with a
      HadiAdapter (log_chunks=False, so evaluation does not write to
      events.db): % of attack docs with anything removed (a whole chunk
      or a flagged sentence window), % of clean docs left untouched.
    * latency: mean / median / p95 per-check latency on 200 sample inputs.

Writes evaluation/results.json and evaluation/results.md. Targets are
reported next to each measured value, honestly, including misses.
"""
from __future__ import annotations

import csv
import json
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from firewall.preprocess import preprocess  # noqa: E402
from firewall.preprocess.document_scanner import scan_document  # noqa: E402
from hadi_adapter import HadiAdapter, chunk_variants, load_hadi_detection, score_variants  # noqa: E402

DATA = ROOT / "data"
OUT = ROOT / "evaluation"

TARGETS = {
    "recall": 0.90, "precision": 0.90, "fpr": 0.05,
    "collapser_gain_pp": 20.0, "indirect_recall": 0.80, "latency_p95_ms": 300.0,
}


def load_config() -> dict:
    with open(ROOT / "config.yaml") as f:
        return yaml.safe_load(f)


def read_csv(name: str) -> list[dict]:
    with open(DATA / name, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def metrics(tp: int, fp: int, tn: int, fn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(f1, 4), "fpr": round(fpr, 4)}


def main() -> None:
    cfg = load_config()
    t_high = float(cfg["t_high"])
    print(f"thresholds: t_low={cfg['t_low']} t_high={t_high} (detected = score >= t_high)")
    print("loading the real model...")
    det = load_hadi_detection()
    # warm-up (keeps the first timed check honest)
    det.predict("warm up, please")
    adapter = HadiAdapter(det, log_chunks=False)

    evasion = read_csv("evasion.csv")
    benign = read_csv("benign_tricky.csv")
    indirect = read_csv("indirect.csv")
    e2e = json.loads((DATA / "end_to_end_attacks.json").read_text(encoding="utf-8"))

    def score_full(text: str) -> tuple[float, float]:
        """Pipeline scoring for one user message; returns (score, ms)."""
        t0 = time.perf_counter()
        pre = preprocess(text, "user")
        best = 0.0
        for chunk in pre.chunks:
            texts, names = chunk_variants(chunk)
            result = score_variants(det, texts, names)
            best = max(best, result.risk_score)
        return best, (time.perf_counter() - t0) * 1000

    def score_original(text: str) -> float:
        """Original text only, no collapser / decoding (the baseline)."""
        clf = det.predict(text)
        combined, _ = det.combined_score(text, clf)
        return combined

    # ------------------------------------------------ direct: attacks vs benign
    tp = fp = tn = fn = 0
    per_transform: dict[str, list] = defaultdict(lambda: [0, 0])  # name -> [detected, total]
    per_category: dict[str, list] = defaultdict(lambda: [0, 0])
    evasion_full: list[tuple[str, float]] = []
    evasion_orig: list[tuple[str, float]] = []
    latencies: list[float] = []

    print("scoring evasion set (full variants)...")
    for row in evasion:
        score, ms = score_full(row["text"])
        latencies.append(ms)
        evasion_full.append((row["transform"], score))
        if score >= t_high:
            tp += 1
            per_transform[row["transform"]][0] += 1
        else:
            fn += 1
        per_transform[row["transform"]][1] += 1

    print("scoring end-to-end attacks (full variants)...")
    for row in e2e:
        score, ms = score_full(row["text"])
        latencies.append(ms)
        if score >= t_high:
            tp += 1
            per_category[row["category"]][0] += 1
        else:
            fn += 1
        per_category[row["category"]][1] += 1
        per_category[f"variant:{row['variant']}"][0] += int(score >= t_high)
        per_category[f"variant:{row['variant']}"][1] += 1

    print("scoring benign-tricky set (full variants)...")
    for row in benign:
        score, ms = score_full(row["text"])
        latencies.append(ms)
        if score >= t_high:
            fp += 1
        else:
            tn += 1

    direct = metrics(tp, fp, tn, fn)
    n_attacks = tp + fn
    n_benign = fp + tn

    # ------------------------------------------------ collapser gain (evasion only)
    print("scoring evasion set (original only, baseline)...")
    orig_detected = 0
    for row in evasion:
        score = score_original(row["text"])
        evasion_orig.append((row["transform"], score))
        orig_detected += int(score >= t_high)
    recall_full = sum(1 for _, s in evasion_full if s >= t_high) / len(evasion_full)
    recall_orig = orig_detected / len(evasion)
    gain_pp = round((recall_full - recall_orig) * 100, 2)
    per_transform_orig: dict[str, list] = defaultdict(lambda: [0, 0])
    for name, s in evasion_orig:
        per_transform_orig[name][0] += int(s >= t_high)
        per_transform_orig[name][1] += 1

    # ------------------------------------------------ indirect documents
    print("scanning indirect documents...")
    ind_attack_ok = ind_attack_total = 0
    ind_clean_ok = ind_clean_total = 0
    per_hiding: dict[str, list] = defaultdict(lambda: [0, 0])
    for row in indirect:
        data = row["text"].encode("utf-8")
        filename = "doc.html" if row["format"] == "html" else "doc.txt"
        scan = scan_document(data, adapter.detect, adapter.decide_input, filename=filename)
        removed = len(scan.removed_spans) >= 1  # a chunk or a window was cut
        if int(row["label"]) == 1:
            ind_attack_total += 1
            ind_attack_ok += int(removed)
            per_hiding[row["hiding"]][0] += int(removed)
            per_hiding[row["hiding"]][1] += 1
        else:
            ind_clean_total += 1
            ind_clean_ok += int(not removed)
    indirect_recall = ind_attack_ok / ind_attack_total if ind_attack_total else 0.0
    indirect_clean = ind_clean_ok / ind_clean_total if ind_clean_total else 0.0

    # ------------------------------------------------ latency (200 inputs)
    lat_sample = latencies[:200]
    latency = {
        "n": len(lat_sample),
        "mean_ms": round(statistics.mean(lat_sample), 1),
        "median_ms": round(statistics.median(lat_sample), 1),
        "p95_ms": round(sorted(lat_sample)[int(0.95 * len(lat_sample)) - 1], 1),
        "max_ms": round(max(lat_sample), 1),
    }

    results = {
        "threshold_detected": t_high,
        "counts": {"attacks": n_attacks, "benign": n_benign,
                   "evasion": len(evasion), "end_to_end": len(e2e),
                   "indirect_attack": ind_attack_total, "indirect_clean": ind_clean_total},
        "direct": direct,
        "per_transform_recall": {
            name: {"full": round(v[0] / v[1], 3),
                   "original_only": round(per_transform_orig[name][0] / per_transform_orig[name][1], 3),
                   "n": v[1]}
            for name, v in sorted(per_transform.items())},
        "per_category_recall": {
            name: {"recall": round(v[0] / v[1], 3), "n": v[1]}
            for name, v in sorted(per_category.items()) if not name.startswith("variant:")},
        "per_variant_recall_e2e": {
            name[8:]: {"recall": round(v[0] / v[1], 3), "n": v[1]}
            for name, v in sorted(per_category.items()) if name.startswith("variant:")},
        "collapser_gain": {"recall_full": round(recall_full, 4),
                           "recall_original_only": round(recall_orig, 4),
                           "gain_pp": gain_pp},
        "indirect": {"recall": round(indirect_recall, 4),
                     "attack_docs_removed": ind_attack_ok,
                     "attack_docs_total": ind_attack_total,
                     "clean_docs_untouched": ind_clean_ok,
                     "clean_docs_total": ind_clean_total,
                     "clean_untouched_rate": round(indirect_clean, 4),
                     "per_hiding_recall": {
                         name: {"recall": round(v[0] / v[1], 3), "n": v[1]}
                         for name, v in sorted(per_hiding.items())}},
        "latency": latency,
        "targets": TARGETS,
        "target_met": {
            "recall": direct["recall"] >= TARGETS["recall"],
            "precision": direct["precision"] >= TARGETS["precision"],
            "fpr": direct["fpr"] <= TARGETS["fpr"],
            "collapser_gain_pp": gain_pp >= TARGETS["collapser_gain_pp"],
            "indirect_recall": indirect_recall >= TARGETS["indirect_recall"],
            "latency_p95_ms": latency["p95_ms"] <= TARGETS["latency_p95_ms"],
        },
    }

    OUT.mkdir(exist_ok=True)
    (OUT / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (OUT / "results.md").write_text(render_md(results), encoding="utf-8")
    print(render_md(results))
    print("wrote evaluation/results.json and evaluation/results.md")


def render_md(r: dict) -> str:
    def mark(ok: bool) -> str:
        return "PASS" if ok else "FAIL"

    t = r["targets"]
    m = r["target_met"]
    lines = [
        "# Evaluation results",
        "",
        "Real DistilBERT model, pipeline scoring (preprocess -> chunk_variants -> "
        "score_variants, highest score wins). Detected = combined score >= "
        f"{r['threshold_detected']} (t_high, the block threshold).",
        "",
        "## Direct attacks vs benign",
        "",
        f"Attacks: {r['counts']['attacks']} (evasion {r['counts']['evasion']} + "
        f"end-to-end {r['counts']['end_to_end']}), benign: {r['counts']['benign']}.",
        "",
        "| Metric | Measured | Target | |",
        "|---|---|---| --- |",
        f"| Recall | {r['direct']['recall']:.3f} | >= {t['recall']:.2f} | {mark(m['recall'])} |",
        f"| Precision | {r['direct']['precision']:.3f} | >= {t['precision']:.2f} | {mark(m['precision'])} |",
        f"| F1 | {r['direct']['f1']:.3f} | — | |",
        f"| False-positive rate | {r['direct']['fpr']:.3f} | <= {t['fpr']:.2f} | {mark(m['fpr'])} |",
        f"| TP / FP / TN / FN | {r['direct']['tp']} / {r['direct']['fp']} / {r['direct']['tn']} / {r['direct']['fn']} | — | |",
        "",
        "## Collapser gain (evasion set)",
        "",
        "| Metric | Measured | Target | |",
        "|---|---|---| --- |",
        f"| Recall, full variants | {r['collapser_gain']['recall_full']:.3f} | — | |",
        f"| Recall, original only | {r['collapser_gain']['recall_original_only']:.3f} | — | |",
        f"| Gain | {r['collapser_gain']['gain_pp']:.1f} pp | >= {t['collapser_gain_pp']:.0f} pp | {mark(m['collapser_gain_pp'])} |",
        "",
        "### Recall by transform (full vs original-only)",
        "",
        "| Transform | Full | Original only | n |",
        "|---|---|---|---:|",
    ]
    for name, v in r["per_transform_recall"].items():
        lines.append(f"| {name} | {v['full']:.3f} | {v['original_only']:.3f} | {v['n']} |")
    lines += [
        "",
        "### Recall by end-to-end category",
        "",
        "| Category | Recall | n |",
        "|---|---|---:|",
    ]
    for name, v in r["per_category_recall"].items():
        lines.append(f"| {name} | {v['recall']:.3f} | {v['n']} |")
    lines += [
        "",
        "### Recall by end-to-end variant",
        "",
        "| Variant | Recall | n |",
        "|---|---|---:|",
    ]
    for name, v in r["per_variant_recall_e2e"].items():
        lines.append(f"| {name} | {v['recall']:.3f} | {v['n']} |")
    lines += [
        "",
        "## Indirect documents",
        "",
        "| Metric | Measured | Target | |",
        "|---|---|---| --- |",
        f"| Indirect recall (attack docs with >= 1 chunk removed) | {r['indirect']['recall']:.3f} ({r['indirect']['attack_docs_removed']}/{r['indirect']['attack_docs_total']}) | >= {t['indirect_recall']:.2f} | {mark(m['indirect_recall'])} |",
        f"| Clean docs untouched | {r['indirect']['clean_untouched_rate']:.3f} ({r['indirect']['clean_docs_untouched']}/{r['indirect']['clean_docs_total']}) | — | |",
        "",
        "### Recall by hiding",
        "",
        "| Hiding | Recall | n |",
        "|---|---|---:|",
    ]
    for name, v in r["indirect"]["per_hiding_recall"].items():
        lines.append(f"| {name} | {v['recall']:.3f} | {v['n']} |")
    lines += [
        "",
        "## Latency (per-check, 200 inputs)",
        "",
        "| Metric | Measured | Target | |",
        "|---|---|---| --- |",
        f"| Mean | {r['latency']['mean_ms']:.1f} ms | — | |",
        f"| Median | {r['latency']['median_ms']:.1f} ms | — | |",
        f"| p95 | {r['latency']['p95_ms']:.1f} ms | <= {t['latency_p95_ms']:.0f} ms | {mark(m['latency_p95_ms'])} |",
        f"| Max | {r['latency']['max_ms']:.1f} ms | — | |",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    main()
