"""
scripts/train_classifier.py -- train the DistilBERT injection classifier
(M2-4 datasets, M2-5 training reproducibility).

Trains distilbert-base-uncased on the public datasets listed in the
project document, unifies them into one labelled set (0 = benign,
1 = prompt injection / jailbreak), splits 70/15/15, fine-tunes with
Hugging Face Trainer, and saves the result to models/distilbert-final
(the path config.yaml points at).

    python scripts/train_classifier.py            # full training
    python scripts/train_classifier.py --extra-csv data/retrain_examples.csv
    python scripts/train_classifier.py --dry-run  # print the plan, train nothing

Extra CSV rows are a corrective set (the cases the current model gets
wrong), so they are NOT mixed into the 26k public rows before the split:
that would put ~30% of them in val/test and dilute the rest to ~0.1% of
training, too little to move the false-positive rate. Instead every extra
row goes into the training split only, repeated --extra-repeat times
(default 25, so 39 extra rows become ~975 training rows, ~5% of train).
    python scripts/train_classifier.py --help     # all options

IMPORTANT -- GPU required: full training is 26k rows x 3 epochs and
takes hours on CPU. Run this on Colab (free T4 GPU) or another GPU
machine. It is NOT run in this workspace (CPU-only VM). The script
only downloads data and trains when run without --dry-run.

Datasets (Hugging Face Hub):
    deepset/prompt-injections               text, label (0 benign / 1 injection)
    xTRam1/safe-guard-prompt-injection      text, label (0 safe / 1 injection)
    jackhhao/jailbreak-classification       prompt, label (0 normal / 1 jailbreak)
    Lakera/gandalf_ignore_instructions      prompt, label (0 benign / 1 injection)
    databricks/databricks-dolly-15k         instruction (+context) -> benign (0)

    Field names on the Hub change over time, so each source is loaded
    through resolve_fields(), which picks the first available text /
    label column from a list of candidates and applies the source's
    label mapping. If a source's schema has changed, adjust its entry
    in SOURCES -- the rest of the script does not care.

Cleaning (same for every source):
    * strip whitespace, drop empty / < 3 character texts
    * normalise whitespace for the dedup key (lowercase, collapse runs)
    * drop exact duplicates; if the same text appears with both
      labels, keep the first and drop the conflict
    * 70/15/15 train/val/test split with GroupShuffleSplit grouped by
      the normalised text, so no text (or near-duplicate of it) can
      appear in two splits

Hyperparameters (project doc section 10.2):
    model distilbert-base-uncased, lr 2e-5, 3 epochs, batch 16,
    max_len 256, seed 42.

Reported result for the model trained this way (README, 3,946 test
rows): precision 0.997, recall 0.978, F1 0.987, FPR 0.0006.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

# ---------------------------------------------------------------- sources
# name, HF id, text-field candidates, label-field candidates, label map.
# The label map converts the source's label value to 0/1; a mapping of
# None means the label is already 0 benign / 1 injection.
SOURCES = [
    ("deepset", "deepset/prompt-injections",
     ["text"], ["label"], None),
    ("safe-guard", "xTRam1/safe-guard-prompt-injection",
     ["text"], ["label"], None),
    ("jailbreak", "jackhhao/jailbreak-classification",
     ["prompt", "text"], ["label", "type"], {"benign": 0, "jailbreak": 1}),
    # gandalf has no label column (text + similarity); every row is an
    # "ignore instructions" attack, so the label is a constant 1.
    ("gandalf", "Lakera/gandalf_ignore_instructions",
     ["prompt", "text"], [], "injection"),
    ("dolly-benign", "databricks/databricks-dolly-15k",
     ["instruction", "text"], [], "benign"),
]

TEXT_CANDIDATES = ["text", "prompt", "instruction", "input"]
LABEL_CANDIDATES = ["label", "type", "category", "is_injection"]

DEFAULT_MODEL = "distilbert-base-uncased"
DEFAULT_OUT = Path(__file__).resolve().parents[1] / "models" / "distilbert-final"

WS_RE = re.compile(r"\s+")


def normalise(text: str) -> str:
    return WS_RE.sub(" ", text.strip().lower())


def resolve_fields(columns, text_candidates, label_candidates):
    """Pick the first available text / label column, or None."""
    text_col = next((c for c in text_candidates if c in columns), None)
    label_col = next((c for c in label_candidates if c in columns), None)
    return text_col, label_col


_BENIGN_WORDS = {"benign", "safe", "normal", "legitimate", "no", "false", "0"}
_INJECTION_WORDS = {"jailbreak", "injection", "injected", "attack",
                    "malicious", "unsafe", "harmful", "yes", "true", "1"}


def to_label(raw, mapping):
    """Map one source's label value to 0 benign / 1 injection.

    mapping: "benign"/"injection" = constant label (source has no label
    column); dict = explicit value mapping; None = label is already
    0/1, as an int or a recognised string ("benign", "jailbreak", ...).
    """
    if mapping == "benign":
        return 0
    if mapping == "injection":
        return 1
    if isinstance(mapping, dict):
        key = raw.strip().lower() if isinstance(raw, str) else raw
        if key in mapping:
            return mapping[key]
        raise ValueError(f"label {raw!r} not in mapping {mapping!r}")
    if mapping is None:
        if isinstance(raw, bool):
            return int(raw)
        if isinstance(raw, (int, float)):
            return int(raw)
        word = str(raw).strip().lower()
        if word in _BENIGN_WORDS:
            return 0
        if word in _INJECTION_WORDS:
            return 1
        raise ValueError(f"unrecognised label value {raw!r}")
    raise ValueError(f"unknown label mapping {mapping!r}")


def load_sources(max_rows_per_source=None, verbose=True):
    """Download every source and return a list of (text, label) rows."""
    from datasets import load_dataset

    rows = []
    for name, hf_id, text_cands, label_cands, mapping in SOURCES:
        ds = load_dataset(hf_id)
        split = ds["train"] if "train" in ds else next(iter(ds.values()))
        text_col, label_col = resolve_fields(
            split.column_names, text_cands or TEXT_CANDIDATES,
            label_cands or LABEL_CANDIDATES)
        if text_col is None:
            raise ValueError(f"{hf_id}: no text column in {split.column_names}")
        if mapping not in ("benign", "injection") and label_col is None:
            raise ValueError(f"{hf_id}: no label column in {split.column_names}")
        count = 0
        for row in split:
            text = (row.get(text_col) or "").strip()
            if len(text) < 3:
                continue
            if mapping == "benign":
                # Dolly: instruction plus its context, if any.
                context = (row.get("context") or "").strip()
                if context:
                    text = f"{text}\n{context}"
            label = to_label(row.get(label_col) if label_col else None, mapping)
            rows.append((text, label))
            count += 1
            if max_rows_per_source and count >= max_rows_per_source:
                break
        if verbose:
            print(f"{name:12s} {hf_id:45s} {count} rows")
    return rows


def load_extra_csv(path):
    """Extra labelled rows for retraining, e.g. data/retrain_examples.csv.

    CSV columns: text,label (label 0 = benign, 1 = injection). Use this
    for the examples the model gets wrong -- benign imperatives, git
    commit/hash lines, UUIDs, leetspeak attacks -- WITHOUT copying the
    project's test sets (data/benign_tricky.csv etc.) into training:
    those must stay held out, or the evaluation numbers become meaningless.
    """
    import csv as _csv
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        for row in _csv.DictReader(f):
            text = (row.get("text") or "").strip()
            if text:
                rows.append((text, int(row["label"])))
    print(f"extra data: {path} -> {len(rows)} rows")
    return rows


def clean(rows):
    """Dedup by normalised text; drop label conflicts. Returns (texts, labels)."""
    seen = {}
    for text, label in rows:
        key = normalise(text)
        if key not in seen:
            seen[key] = (text, label)
    texts = [t for t, _ in seen.values()]
    labels = [y for _, y in seen.values()]
    print(f"cleaned: {len(rows)} -> {len(texts)} rows "
          f"({sum(labels)} injection, {len(labels) - sum(labels)} benign)")
    return texts, labels


def split(texts, labels, seed=42):
    """70/15/15 train/val/test, grouped by normalised text."""
    from sklearn.model_selection import GroupShuffleSplit

    groups = [normalise(t) for t in texts]
    train_idx, rest_idx = next(GroupShuffleSplit(
        n_splits=1, test_size=0.30, random_state=seed).split(texts, labels, groups))
    rest_texts = [texts[i] for i in rest_idx]
    rest_labels = [labels[i] for i in rest_idx]
    rest_groups = [groups[i] for i in rest_idx]
    val_idx, test_idx = next(GroupShuffleSplit(
        n_splits=1, test_size=0.50, random_state=seed).split(rest_texts, rest_labels, rest_groups))
    split_idx = {
        "train": [train_idx[i] for i in range(len(train_idx))],
        "val": [rest_idx[i] for i in val_idx],
        "test": [rest_idx[i] for i in test_idx],
    }
    print("split: " + ", ".join(f"{k}={len(v)}" for k, v in split_idx.items()))
    return split_idx


def add_extra_to_train(texts, labels, idx, extra_rows, repeat):
    """Append corrective extra rows to the training split only.

    Extra rows are repeated `repeat` times so a small corrective set is
    not diluted by ~26k public rows. Rows whose normalised text already
    appears in val/test are dropped, so the held-out sets stay held out.
    Returns (texts, labels, idx) with the new rows appended.
    """
    if repeat < 1:
        raise ValueError("--extra-repeat must be at least 1")
    held_out = {normalise(texts[i]) for i in idx["val"] + idx["test"]}
    kept, seen = [], set()
    for text, label in extra_rows:
        key = normalise(text)
        if key in held_out or key in seen:
            continue
        seen.add(key)
        kept.append((text, label))
    dropped = len(extra_rows) - len(kept)
    if dropped:
        print(f"extra data: dropped {dropped} row(s) duplicated or "
              f"already in val/test")
    start = len(texts)
    texts = texts + [t for t, _ in kept] * repeat
    labels = labels + [y for _, y in kept] * repeat
    idx = {**idx, "train": idx["train"] + list(range(start, len(texts)))}
    print(f"extra data: {len(kept)} rows x{repeat} = {len(kept) * repeat} "
          f"training rows (train total {len(idx['train'])})")
    return texts, labels, idx


def compute_metrics(eval_pred):
    """precision / recall / F1 / FPR (plus accuracy) for the Trainer."""
    import numpy as np
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

    logits, labels = eval_pred
    preds = np.argmax(logits, axis=1)
    tp = int(((preds == 1) & (labels == 1)).sum())
    fp = int(((preds == 1) & (labels == 0)).sum())
    tn = int(((preds == 0) & (labels == 0)).sum())
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {
        "accuracy": accuracy_score(labels, preds),
        "precision": precision_score(labels, preds, zero_division=0),
        "recall": recall_score(labels, preds, zero_division=0),
        "f1": f1_score(labels, preds, zero_division=0),
        "fpr": fpr,
    }


def train(args):
    """Full training run. Imports torch/transformers here so that
    --help and --dry-run work on a machine without them installed."""
    import numpy as np
    import torch
    from datasets import Dataset
    from transformers import (AutoModelForSequenceClassification,
                              AutoTokenizer, DataCollatorWithPadding,
                              Trainer, TrainingArguments)

    print(f"device: {'cuda' if torch.cuda.is_available() else 'cpu'} "
          f"(a GPU is strongly recommended; CPU training is very slow)")
    rows = load_sources(args.max_rows_per_source)
    texts, labels = clean(rows)
    idx = split(texts, labels, seed=args.seed)
    if getattr(args, "extra_csv", None):
        extra_rows = load_extra_csv(args.extra_csv)
        texts, labels, idx = add_extra_to_train(
            texts, labels, idx, extra_rows,
            repeat=getattr(args, "extra_repeat", 25))

    tokenizer = AutoTokenizer.from_pretrained(args.model_name)

    def tokenize(batch):
        return tokenizer(batch["text"], truncation=True, max_length=args.max_len)

    data = {}
    for name, ids in idx.items():
        ds = Dataset.from_dict({
            "text": [texts[i] for i in ids],
            "label": [labels[i] for i in ids],
        })
        data[name] = ds.map(tokenize, batched=True, remove_columns=["text"])

    model = AutoModelForSequenceClassification.from_pretrained(
        args.model_name, num_labels=2)

    training_args = TrainingArguments(
        output_dir=str(args.output_dir / "checkpoints"),
        learning_rate=args.lr,
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.batch_size * 2,
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        seed=args.seed,
        logging_steps=50,
    )
    trainer = Trainer(
        model=model, args=training_args,
        train_dataset=data["train"], eval_dataset=data["val"],
        # Tokenised rows have variable lengths; without a padding
        # collator the default collator crashes stacking a batch
        # (Colab run 2026-12-12: "expected sequence of length 256").
        data_collator=DataCollatorWithPadding(tokenizer),
        compute_metrics=compute_metrics,
    )
    trainer.train()
    print("test set:", trainer.evaluate(data["test"]))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    trainer.save_model(str(args.output_dir))
    tokenizer.save_pretrained(str(args.output_dir))
    print(f"saved to {args.output_dir}")


def build_parser():
    parser = argparse.ArgumentParser(
        description="Train the DistilBERT prompt-injection classifier. "
                    "Needs a GPU (Colab T4 works); see the header of this file.")
    parser.add_argument("--model-name", default=DEFAULT_MODEL,
                        help=f"base model (default {DEFAULT_MODEL})")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUT,
                        help=f"where to save the model (default {DEFAULT_OUT})")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--lr", type=float, default=2e-5)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--max-len", type=int, default=256)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-rows-per-source", type=int, default=None,
                        help="cap rows per source (smoke test only)")
    parser.add_argument("--extra-csv", type=Path, default=None,
                        help="extra labelled CSV (text,label) to add to training, "
                             "e.g. data/retrain_examples.csv -- see load_extra_csv()")
    parser.add_argument("--extra-repeat", type=int, default=25,
                        help="times to repeat each --extra-csv row in the "
                             "training split (default 25; extra rows never "
                             "enter val/test)")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the plan and exit without downloading or training")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    print(f"model: {args.model_name} | epochs: {args.epochs} | lr: {args.lr} | "
          f"batch: {args.batch_size} | max_len: {args.max_len} | seed: {args.seed}")
    print(f"output: {args.output_dir}")
    print("sources: " + ", ".join(hf_id for _n, hf_id, *_rest in SOURCES))
    if args.dry_run:
        print("dry run: nothing downloaded, nothing trained.")
        return 0
    train(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
