"""
hadi_adapter.py  --  connects Hadi's detection to the rest of the pipeline

Hadi's functions:
    predict(text)                      -> risk score 0..1  (the DistilBERT model)
    combined_score(text, clf_score)    -> (score + rule boost, matched rule names)
    decide(score, matched, canary)     -> (action, reason)
    log_event(...)                     -> saves a row in events.db

Ali's document scanner wants two different functions:
    detect(variants)                   -> result with risk_score, scored_variant
    decide_input(result, "document")   -> decision with action and handling

This file translates between the two. It also holds the shared helper that
scores one message in all its cleaned-up versions ("variants") and keeps the
HIGHEST score, so an attack hidden by spacing, look-alike letters or Base64
cannot hide from the model.

Hash guard (added 2026-12-10, fixes sample 15): the classifier scores long
hex strings such as SHA-256 commit hashes as if they were encoded attacks
("Commit <64-hex> fixed the build." scored 0.9977). score_variants() therefore
never scores the raw text of a variant that contains a long hex token
(>= 32 hex chars, e.g. MD5/SHA-1/SHA-256). Instead it scores:
  * the text with each long hex token replaced by the plain word "hash"
    ("[hash]" was tried first and still scored 0.84; the bare word scores
    0.002 on the sample-15 sentence, and the rest of the sentence is still
    scored, so "hash + plain attack" still blocks), and
  * any long hex token hex-decoded to readable text, as an extra candidate,
    so a hex-encoded attack ("69676e6f7265...") is still caught via its
    decoded form, while a real hash (which decodes to binary, not text)
    produces no such candidate.
Nothing of Hadi's or Ali's is edited. We only call their code.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Callable, Optional

# A standalone hex token of 32+ chars: MD5 (32), SHA-1 (40), SHA-256 (64),
# SHA-512 (128), git hashes, long hex IDs. Short hex (canary HEX_9f3a2c1b,
# short codes) is untouched. Lookarounds keep it from matching inside a
# longer alphanumeric token.
_HEX_TOKEN_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])")
_HEX_MASK_WORD = "hash"


def mask_long_hex(text: str) -> str:
    """Replace each long hex token with the plain word "hash"."""
    return _HEX_TOKEN_RE.sub(_HEX_MASK_WORD, text)


def _looks_like_text(s: str) -> bool:
    """Same bar as Ali's Base64 decoder: printable, mostly letters/spaces."""
    if len(s.strip()) < 8:
        return False
    n = len(s)
    if sum(c.isprintable() or c in "\n\r\t" for c in s) / n < 0.95:
        return False
    if sum(c.isalpha() or c.isspace() for c in s) / n < 0.60:
        return False
    return len(re.findall(r"[^\W\d_]{2,}", s)) >= 2


def decode_hex_tokens(text: str) -> list[str]:
    """Hex-decode long hex tokens that decode to readable text.

    A real hash decodes to binary bytes and is dropped; a hex-encoded
    payload ("69676e6f7265..." -> "ignore...") is returned as a candidate.
    """
    out: list[str] = []
    for token in _HEX_TOKEN_RE.findall(text):
        if len(token) % 2:
            continue
        try:
            decoded = bytes.fromhex(token).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _looks_like_text(decoded) and decoded not in out:
            out.append(decoded)
    return out


def _scoring_candidates(text: str) -> list[tuple[str, str]]:
    """(subvariant_kind, text_to_score) for one variant.

    With no long hex token this is just [("original", text)]. With one, the
    raw text is deliberately NOT scored (see module docstring); the masked
    text and any hex-decoded text are scored instead.
    """
    masked = mask_long_hex(text)
    if masked == text:
        return [("original", text)]
    candidates = [("masked", masked)]
    candidates += [("hex-decoded", d) for d in decode_hex_tokens(text)]
    return candidates


@dataclass
class Detection:
    """Everything the pipeline needs from Hadi, in one object."""
    predict: Callable
    combined_score: Callable
    decide: Callable
    log_event: Callable
    init_db: Callable
    rules: list                  # Hadi's RULES list (used to remove attack phrases)
    db_path: str = "events.db"


def load_hadi_detection(predict: Optional[Callable] = None) -> Detection:
    """Load Hadi's modules. Pass `predict` to use a fake model (for tests);
    leave it out to load the real DistilBERT model (run from the project root).

    Backend: PyTorch by default. PI_FIREWALL_BACKEND=onnx switches to the
    ONNX Runtime export (~3x faster on CPU, see onnx_predict.py); it
    refuses to start if the export is older than model.safetensors, so a
    retrained model can never be silently served from a stale export."""
    from detection import decision, logger, rules
    if predict is None:
        from onnx_predict import backend_from_env, load_onnx_predict
        if backend_from_env() == "onnx":
            predict = load_onnx_predict()
        else:
            from detection.classifier import predict as real_predict
            predict = real_predict
    return Detection(
        predict=predict,
        combined_score=rules.combined_score,
        decide=decision.decide,
        log_event=logger.log_event,
        init_db=logger.init_db,
        rules=rules.RULES,
        db_path=logger.DB_PATH,
    )


# --------------------------------------------------------------------------
# scoring helpers
# --------------------------------------------------------------------------
def chunk_variants(chunk):
    """The texts to score for one chunk of Ali's preprocess() output:
    original, normalized, collapsed, deleeted, plus any decoded Base64
    text (and its deleeted form). Duplicates are dropped.
    Returns (texts, names)."""
    from firewall.preprocess.collapser import deleet
    candidates = [("original", chunk.original),
                  ("normalized", chunk.normalized),
                  ("collapsed", chunk.collapsed)]
    deleeted = getattr(chunk, "deleeted", None)
    if deleeted:
        candidates.append(("deleeted", deleeted))
    for i, d in enumerate(chunk.decoded, 1):
        candidates.append((f"decoded:{d['encoding']}#{i}", d["text"]))
        dd, _n = deleet(d["text"])
        if dd != d["text"]:
            candidates.append((f"decoded:{d['encoding']}#{i}:deleeted", dd))
    texts, names = [], []
    for name, text in candidates:
        if text not in texts:
            texts.append(text)
            names.append(name)
    return texts, names


def score_variants(det: Detection, texts, names=None, lock=None):
    """Score every text and return the one with the highest combined score.

    For each text, score its _scoring_candidates() (masked / hex-decoded
    instead of raw when a long hex token is present) and keep the best
    candidate; the returned scored_variant / scored_name still refer to the
    original variant, and scored_subvariant names the winning candidate.
    """
    names = list(names) if names else [f"variant{i}" for i in range(len(texts))]
    start = time.perf_counter()
    best = None
    for i, text in enumerate(texts):
        for kind, candidate in _scoring_candidates(text):
            if lock is not None:
                with lock:
                    clf = det.predict(candidate)
            else:
                clf = det.predict(candidate)
            combined, matched = det.combined_score(candidate, clf)
            if best is None or combined > best.risk_score:
                best = SimpleNamespace(risk_score=combined, classifier_score=clf,
                                       matched_rules=list(matched), scored_variant=i,
                                       scored_name=names[i], scored_subvariant=kind,
                                       text=text)
    if best is None:                                   # nothing to score
        best = SimpleNamespace(risk_score=0.0, classifier_score=0.0, matched_rules=[],
                               scored_variant=0, scored_name="none",
                               scored_subvariant="none", text="")
    best.latency_ms = (time.perf_counter() - start) * 1000
    return best


# --------------------------------------------------------------------------
# adapter for Ali's document scanner
# --------------------------------------------------------------------------
# Hadi's four actions -> Ali's four actions ("warn" is called "flag" by Ali)
_ACTION_MAP = {"allow": "allow", "warn": "flag", "sanitize": "sanitize", "block": "block"}


class HadiAdapter:
    """Pass `adapter.detect` and `adapter.decide_input` to scan_document()."""

    def __init__(self, det: Detection, lock=None, log_chunks: bool = True):
        self.det = det
        self.lock = lock
        self.log_chunks = log_chunks

    def detect(self, variants):
        return score_variants(self.det, variants, None, self.lock)

    def decide_input(self, result, source):
        action, reason = self.det.decide(result.risk_score, result.matched_rules, False)

        # Log only chunks that are NOT clean, so a long clean document does not
        # flood the events table with hundreds of rows.
        if self.log_chunks and action != "allow":
            self.det.log_event(
                result.text, source, result.classifier_score,
                result.risk_score - result.classifier_score, result.risk_score,
                action, reason, result.matched_rules, False, result.latency_ms,
            )
        return SimpleNamespace(
            action=_ACTION_MAP[action],
            hadi_action=action,
            risk_score=result.risk_score,
            reason_codes=[reason] + list(result.matched_rules),
            handling={"remove_chunk": action in ("sanitize", "block")},
        )
