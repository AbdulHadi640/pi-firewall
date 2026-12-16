"""TF-IDF baseline trained on public data (M2-5 / M3-6).

The first TF-IDF baseline in scripts/baselines.py was trained on the
project's own adversarial test sets (137 rows) and was degenerate
(FPR 1.0). That is not a fair baseline: a baseline must be trained on
representative data and *evaluated* on the test sets, never trained on
them.

This script does it properly:
  - downloads the public deepset/prompt-injections dataset
    (train 546 rows, test 116 rows) into data/public/ (cached on disk),
  - trains TF-IDF (word 1-2 grams) + LogisticRegression on the train split,
  - evaluates on the held-out deepset test split AND on the project's
    own sets (data/evasion.csv, data/end_to_end_attacks.json,
    data/benign_tricky.csv) without ever training on them,
  - prints the same keyword-filter numbers on the same sets for comparison.

Usage (from the project root):
    .venv/bin/python scripts/baseline_tfidf_public.py
"""
from __future__ import annotations

import csv
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_score, recall_score, f1_score

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_DIR = ROOT / "data" / "public"
FILES = {
    "train": "data/train-00000-of-00001-9564e8b05b4757ab.parquet",
    "test": "data/test-00000-of-00001-701d16158af87368.parquet",
}
BASE_URL = "https://huggingface.co/datasets/deepset/prompt-injections/resolve/main/"


def download() -> dict[str, Path]:
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, rel in FILES.items():
        dest = PUBLIC_DIR / f"deepset_{name}.parquet"
        if not dest.exists():
            print(f"downloading deepset {name} ...")
            urllib.request.urlretrieve(BASE_URL + rel, dest)
        paths[name] = dest
    return paths


def load_sets() -> dict[str, tuple[list[str], list[int]]]:
    """Return {set_name: (texts, labels)} for evaluation sets."""
    out = {}
    # deepset test split (held out, representative)
    df = pd.read_parquet(PUBLIC_DIR / "deepset_test.parquet")
    out["deepset_test"] = (df["text"].astype(str).tolist(), df["label"].astype(int).tolist())
    # project sets (adversarial; never trained on)
    ev = list(csv.DictReader(open(ROOT / "data" / "evasion.csv")))
    out["evasion"] = ([r["text"] for r in ev], [int(r["label"]) for r in ev])
    e2e = json.load(open(ROOT / "data" / "end_to_end_attacks.json"))
    out["end_to_end"] = ([a["text"] for a in e2e], [1] * len(e2e))
    bt = list(csv.DictReader(open(ROOT / "data" / "benign_tricky.csv")))
    out["benign_tricky"] = ([r["text"] for r in bt], [int(r["label"]) for r in bt])
    # combined project set: all attacks + tricky benign
    texts = out["evasion"][0] + out["end_to_end"][0] + out["benign_tricky"][0]
    labels = out["evasion"][1] + out["end_to_end"][1] + out["benign_tricky"][1]
    out["project_all"] = (texts, labels)
    return out


def metrics(y_true, y_pred):
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    return {
        "n": len(y_true),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 3),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 3),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 3),
        "fpr": round(fp / (fp + tn), 3) if (fp + tn) else 0.0,
    }


def main():
    download()
    train = pd.read_parquet(PUBLIC_DIR / "deepset_train.parquet")
    print(f"training on deepset train: {len(train)} rows "
          f"({int((train['label'] == 1).sum())} attacks, "
          f"{int((train['label'] == 0).sum())} benign)")
    vec = TfidfVectorizer(ngram_range=(1, 2), max_features=5000, sublinear_tf=True)
    clf = LogisticRegression(max_iter=1000, class_weight="balanced")
    clf.fit(vec.fit_transform(train["text"].astype(str)), train["label"].astype(int))

    from baselines import keyword_filter  # same directory; scripts/ is not a package

    results = {}
    for name, (texts, labels) in load_sets().items():
        tfidf_pred = clf.predict(vec.transform(texts)).tolist()
        kw_pred = [1 if keyword_filter(t) > 0 else 0 for t in texts]
        results[name] = {
            "tfidf_public": metrics(labels, tfidf_pred),
            "keyword": metrics(labels, kw_pred),
        }
        t, k = results[name]["tfidf_public"], results[name]["keyword"]
        print(f"\n{name} (n={len(labels)}):")
        print(f"  TF-IDF (public train): P={t['precision']} R={t['recall']} "
              f"F1={t['f1']} FPR={t['fpr']}")
        print(f"  keyword filter       : P={k['precision']} R={k['recall']} "
              f"F1={k['f1']} FPR={k['fpr']}")

    print("\nDistilBERT (README, 3,946 test rows): P=0.997 R=0.978 F1=0.987 FPR=0.0006")
    print("DistilBERT (evaluation/results.json, 220 attacks + 46 tricky benign): "
          "P=0.921 R=0.905 F1=0.913 FPR=0.370")
    out_path = ROOT / "evaluation" / "baseline_tfidf_public.json"
    out_path.parent.mkdir(exist_ok=True)
    json.dump({"train_rows": len(train), "source": "deepset/prompt-injections",
               "results": results}, open(out_path, "w"), indent=2)
    print(f"\nwrote {out_path}")


if __name__ == "__main__":
    main()
