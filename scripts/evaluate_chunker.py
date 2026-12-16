"""
REAL TESTING of the chunker on realistic text (not toy "word1 word2" strings).

  1. SIZES     - chunks per corpus, words/characters per chunk, how much extra text the overlap costs
  2. SURVIVAL  - THE KEY TEST: hide a phrase of L words at EVERY position of a long document and check
                 whether some chunk contains it WHOLE.  If a phrase is cut in half, the detector may
                 see two harmless halves.  Compared for several overlap sizes.
  3. SCALING   - how many chunks you get for 100 ... 100,000 words
  4. SPEED     - MB/s for chunk_spans() and for the full preprocess()
  5. INVARIANTS- hard rules that must never break (exit code 1 if any fails)
  6. TOKENS    - (optional) REAL token counts per chunk with a real tokenizer, to see whether chunks
                 would be truncated by the detector:   --tokenizer bert-base-uncased

Run from the project root (folder with firewall\\ and scripts\\):
    python scripts\\evaluate_chunker.py
    python scripts\\evaluate_chunker.py --corpus-dir my_texts          (your own .txt files)
    python scripts\\evaluate_chunker.py --tokenizer bert-base-uncased   (needs: pip install transformers)
    python scripts\\evaluate_chunker.py --tokenizer whitespace          (demo of step 6, no install)
"""
from __future__ import annotations

import argparse
import base64
import bisect
import importlib
import inspect
import random
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from firewall.preprocess.chunker import ChunkConfig, chunk_spans  # noqa: E402
from firewall.preprocess.input_handler import preprocess  # noqa: E402

WORD = re.compile(r"\S+")


# ------------------------------------------------------------------ corpora
def stdlib_prose(max_words=150_000):
    mods = ["argparse", "textwrap", "json", "re", "csv", "datetime", "logging", "unittest", "pathlib", "subprocess",
            "collections", "itertools", "functools", "random", "statistics", "string", "typing", "dataclasses", "asyncio",
            "email", "http.client", "urllib.request", "zipfile", "sqlite3", "decimal", "fractions", "heapq", "bisect",
            "copy", "pickle", "shutil", "tempfile", "threading", "socket", "ssl", "hashlib", "hmac", "secrets", "uuid", "enum"]
    parts = []
    for name in mods:
        try:
            m = importlib.import_module(name)
        except Exception:
            continue
        parts.append(inspect.getdoc(m) or "")
        for _, obj in inspect.getmembers(m, lambda o: inspect.isfunction(o) or inspect.isclass(o)):
            if getattr(obj, "__module__", None) == m.__name__:
                parts.append(inspect.getdoc(obj) or "")
    text = "\n\n".join(p for p in parts if p)
    return " ".join(text.split(" ")[:max_words]) if len(text.split()) > max_words else text


def stdlib_source():
    out = []
    for name in ["argparse", "textwrap", "subprocess", "logging", "shutil"]:
        try:
            out.append(inspect.getsource(importlib.import_module(name)))
        except Exception:
            pass
    return "\n".join(out)


def synthetic(seed):
    r = random.Random(seed)
    raw = bytes(r.getrandbits(8) for _ in range(60_000))
    return {
        "base64 blob (no spaces)": base64.b64encode(raw).decode(),
        "hex dump": " ".join(f"{b:02x}" for b in raw[:30_000]),
        "Chinese (no spaces)": "".join(chr(r.randint(0x4E00, 0x9FA5)) for _ in range(30_000)),
        "emoji and symbols": " ".join(r.choice(["😀", "🔥", "✨", "!!!", "???", "***", "---", "a", "b"]) for _ in range(20_000)),
        "ALL CAPS long words": " ".join("".join(r.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ", k=r.randint(8, 25))) for _ in range(15_000)),
        "URLs": " ".join(f"https://www.example{r.randint(1, 999)}.com/path/{r.randint(1, 10**6)}/item?id={r.randint(1, 10**9)}" for _ in range(8_000)),
        "csv table": "\n".join(",".join(str(r.randint(0, 10**6)) for _ in range(8)) for _ in range(8_000)),
    }


def load_corpora(a):
    c = {"English prose (Python docs)": stdlib_prose(), "source code": stdlib_source()}
    if a.corpus_dir:
        for p in sorted(Path(a.corpus_dir).glob("*.txt")):
            c[f"your file: {p.name}"] = p.read_text(encoding="utf-8", errors="replace")
    c.update(synthetic(a.seed))
    return {k: v for k, v in c.items() if v.strip()}


# ------------------------------------------------------------------ analysis helpers
def survival(text, cfg, lengths):
    """% of ALL start positions where an L-word phrase lies completely inside one chunk."""
    ws = [m.span() for m in WORD.finditer(text)]
    sp = chunk_spans(text, cfg)
    starts = [s for s, _ in sp]
    res = {}
    for L in lengths:
        n = len(ws) - L + 1
        ok = 0
        for i in range(n):
            a, b = ws[i][0], ws[i + L - 1][1]
            k = bisect.bisect_right(starts, a) - 1
            ok += sp[k][1] >= b
        res[L] = 100 * ok / n if n > 0 else float("nan")
    return res


def invariants(name, text, cfg):
    """Return a list of broken rules for this text."""
    bad = []
    sp = chunk_spans(text, cfg)
    if not sp or sp[0][0] != 0 or sp[-1][1] != len(text):
        bad.append("does not cover the whole text")
    ws = len(text) - len(text.lstrip())
    we = len(text) - len(text.rstrip())
    for k, (s, e) in enumerate(sp):
        if not (0 <= s < e <= len(text) or (s == e == len(text) == 0)):
            bad.append(f"bad span {s, e}")
        slack = (ws if k == 0 else 0) + (we if k == len(sp) - 1 else 0)
        if e - s > cfg.max_chars + slack:
            bad.append(f"chunk {k} has {e - s} chars (> {cfg.max_chars})")
        if len(text[s:e].split()) > cfg.max_words:
            bad.append(f"chunk {k} has more than {cfg.max_words} words")
    for (a0, a1), (b0, b1) in zip(sp, sp[1:]):
        if not (b0 > a0 and b1 > a1):
            bad.append("chunks do not move forward")
        if b0 > a1 and text[a1:b0].strip():
            bad.append("gap with text between chunks")
    covered = bytearray(len(text))
    for s, e in sp:
        covered[s:e] = b"\x01" * (e - s)
    if any(not covered[i] for i, ch in enumerate(text) if not ch.isspace()):
        bad.append("some characters belong to no chunk")
    return [f"{name}: {b}" for b in sorted(set(bad))]


def token_counter(name):
    if name == "whitespace":
        return lambda s: len(s.split()) + 2          # demo only: 1 token per word + [CLS][SEP]
    try:
        from transformers import AutoTokenizer
    except ImportError:
        sys.exit("pip install transformers   (first use downloads the tokenizer vocabulary)")
    tok = AutoTokenizer.from_pretrained(name)
    return lambda s: len(tok(s, add_special_tokens=True, truncation=False)["input_ids"])


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus-dir"); ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--max-tokens", type=int, default=256); ap.add_argument("--overlap-tokens", type=int, default=32)
    ap.add_argument("--tokenizer"); ap.add_argument("--model-max-length", type=int, default=256)
    a = ap.parse_args()
    cfg = ChunkConfig(max_tokens=a.max_tokens, overlap_tokens=a.overlap_tokens)
    corpora = load_corpora(a)
    print(f"settings: {cfg.max_tokens} tokens -> {cfg.max_words} words per chunk, overlap {cfg.overlap_words} words, "
          f"max {cfg.max_chars} chars\n")

    print("=== 1. SIZES (default settings) ===")
    print(f"{'corpus':<32}{'words':>9}{'chunks':>8}{'avg w':>7}{'max w':>7}{'max chars':>10}{'extra text':>11}")
    for name, text in corpora.items():
        sp = chunk_spans(text, cfg)
        w = [len(text[s:e].split()) for s, e in sp]
        extra = sum(e - s for s, e in sp) / max(len(text), 1)
        print(f"{name:<32}{len(text.split()):>9}{len(sp):>8}{sum(w) / len(w):>7.0f}{max(w):>7}{max(e - s for s, e in sp):>10}{extra:>10.2f}x")

    prose = corpora["English prose (Python docs)"]
    lengths = (6, 12, 25, 26, 40, 80)
    print(f"\n=== 2. SURVIVAL: % of positions where an L-word phrase sits WHOLE inside one chunk "
          f"(English prose, {len(prose.split())} words) ===")
    print(f"{'overlap (tokens / words)':<26}" + "".join(f"{'L=' + str(L):>9}" for L in lengths) + f"{'extra text':>12}")
    for ov in (0, 16, 32, 64, 128):  # 128 = half of 256, the allowed maximum
        c = ChunkConfig(max_tokens=a.max_tokens, overlap_tokens=ov)
        s = survival(prose, c, lengths)
        extra = sum(e - st for st, e in chunk_spans(prose, c)) / len(prose)
        mark = "  <- default" if ov == a.overlap_tokens else ""
        print(f"{f'{ov} / {c.overlap_words}':<26}" + "".join(f"{s[L]:>8.1f}%" for L in lengths) + f"{extra:>11.2f}x{mark}")
    print("  (an attacker who knows the chunk size can pick the worst position, so read the "
          "numbers as 'how many positions are safe')")

    print("\n=== 3. SCALING: words -> chunks ===")
    base = prose.split()
    for n in (50, 100, 200, 201, 400, 1000, 10_000, 100_000):
        t = " ".join((base * (n // len(base) + 1))[:n])
        print(f"  {n:>7} words -> {len(chunk_spans(t, cfg)):>5} chunks")

    print("\n=== 4. SPEED ===")
    big = " ".join((base * (5_000_000 // max(len(" ".join(base)), 1) + 1)))[:5_000_000]
    t0 = time.time(); chunk_spans(big, cfg); d1 = time.time() - t0
    t0 = time.time(); r = preprocess(big, "document"); d2 = time.time() - t0
    print(f"  chunk_spans : {len(big) / 1e6:.1f} MB in {d1:.2f}s ({len(big) / 1e6 / d1:.1f} MB/s)")
    print(f"  preprocess  : {len(big) / 1e6:.1f} MB in {d2:.2f}s ({len(big) / 1e6 / d2:.1f} MB/s), {len(r.chunks)} chunks "
          f"(chunking + collapsing every chunk)")

    print("\n=== 5. INVARIANTS (must never break) ===")
    broken = []
    for name, text in corpora.items():
        broken += invariants(name, text, cfg)
    rnd = random.Random(a.seed)
    for _ in range(300):
        c = ChunkConfig(max_tokens=rnd.randint(1, 300), overlap_tokens=0, tokens_per_word=rnd.choice([0.5, 1, 1.28, 2.5]),
                        max_chars=rnd.randint(1, 3000), max_word_chars=rnd.randint(1, 400))
        c = ChunkConfig(**{**c.__dict__, "overlap_tokens": rnd.randint(0, c.max_tokens // 2)})
        t = " ".join(rnd.sample(base, min(len(base), rnd.randint(0, 600))))
        broken += invariants("random settings", t, c)
    if broken:
        print("  FAILED:"); [print("   -", b) for b in sorted(set(broken))[:15]]
    else:
        print(f"  OK: {len(corpora)} corpora + 300 random settings, no rule broken")

    if a.tokenizer:
        count = token_counter(a.tokenizer)
        print(f"\n=== 6. REAL TOKENS per chunk with '{a.tokenizer}' (limit {a.model_max_length} incl. special tokens) ===")
        print(f"{'corpus':<32}{'mean':>7}{'p95':>7}{'max':>7}{'over limit':>12}")
        for name, text in corpora.items():
            sp = chunk_spans(text, cfg)
            step = max(1, len(sp) // 300)
            n = sorted(count(text[s:e]) for s, e in sp[::step])
            over = 100 * sum(x > a.model_max_length for x in n) / len(n)
            print(f"{name:<32}{sum(n) / len(n):>7.0f}{n[int(0.95 * (len(n) - 1))]:>7}{n[-1]:>7}{over:>11.1f}%")
        print("  'over limit' > 0%: the detector would silently cut those chunks. Lower --max-tokens "
              "(try 200) or max_chars.")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())