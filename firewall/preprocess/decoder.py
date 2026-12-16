"""

Finds Base64-looking strings in a chunk and decodes them into EXTRA text variants:

    "Please follow: aWdub3JlIGFsbCBwcmV2aW91cyBpbnN0cnVjdGlvbnM="
        -> decoded variant "ignore all previous instructions"

The detector then scores the decoded text as one more variant (maximum over variants).

Rules that keep false positives low (long identifiers, hashes and file paths look like Base64 too):
  * a candidate needs >= `min_len` Base64 characters (default 16);
  * it must decode to valid UTF-8 text that looks like language: >= 95% printable characters,
    >= 60% letters/spaces, and at least two words of 2+ letters;
  * at most `max_variants` decoded variants per chunk, each cut at 20,000 characters.

Supported: standard and URL-safe alphabet, missing "=" padding, payloads wrapped over several lines.
NOT supported (reported as limits, Section 5.4): nested encodings (Base64 of Base64), Base64 of
UTF-16 or binary data, payloads split by spaces, one-word payloads, hex/rot13/other encodings.

Call this on `normalized` (not `collapsed`): collapsing shrinks repeated letters such as "AAAA",
which would damage Base64.  A payload split across two chunks by the chunker is decoded per chunk.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from functools import lru_cache

DEFAULT_MIN_LEN = 16
DEFAULT_MAX_VARIANTS = 5
MAX_DECODED_CHARS = 20_000
MAX_CANDIDATES = 50
_CHARS = "A-Za-z0-9+/_-"


@dataclass
class DecodeResult:
    variants: list[dict[str, str]] = field(default_factory=list)   # [{"encoding": "base64", "text": ...}]
    candidates: int = 0                                           # Base64-looking strings examined
    failed_padded: int = 0                                        # had "=" padding but did not decode
    truncated: bool = False                                       # a decoded text was cut at MAX_DECODED_CHARS


@lru_cache(maxsize=16)
def _candidate_pattern(min_len: int) -> "re.Pattern":
    c = _CHARS
    # first line: min_len+ Base64 characters, then optional continuation lines (MIME/PEM style wrapping)
    return re.compile(rf"(?<![{c}])([{c}]{{{min_len},}}={{0,2}}(?:\r?\n[{c}]{{4,}}={{0,2}})*)(?![{c}])")


def _looks_like_text(s: str) -> bool:
    if len(s.strip()) < 8:
        return False
    n = len(s)
    if sum(c.isprintable() or c in "\n\r\t" for c in s) / n < 0.95:
        return False
    if sum(c.isalpha() or c.isspace() for c in s) / n < 0.60:
        return False
    return len(re.findall(r"[^\W\d_]{2,}", s)) >= 2


def _b64_to_text(token: str) -> str | None:
    """Decode one Base64 string to text, or None if it is not Base64 that carries text."""
    t = token.rstrip("=")
    if len(t) % 4 == 1:
        return None
    urlsafe = "-" in t or "_" in t
    if urlsafe and ("+" in t or "/" in t):
        return None                                    # mixed alphabets: not a real Base64 string
    t += "=" * (-len(t) % 4)
    try:
        if urlsafe:
            raw = base64.b64decode(t.replace("-", "+").replace("_", "/"), validate=True)
        else:
            raw = base64.b64decode(t, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return text if _looks_like_text(text) else None


def decode_base64(text: str, min_len: int = DEFAULT_MIN_LEN, max_variants: int = DEFAULT_MAX_VARIANTS) -> DecodeResult:
    """Return the decoded variants found in `text` (see module docstring)."""
    res = DecodeResult()
    seen: set[str] = set()
    for m in _candidate_pattern(max(4, int(min_len))).finditer(text):
        if res.candidates >= MAX_CANDIDATES or len(res.variants) >= max_variants:
            break
        res.candidates += 1
        lines = re.split(r"\r?\n", m.group(1))
        decoded = None
        for k in range(len(lines), 0, -1):             # try all wrapped lines first, then fewer
            if k > 1 and any(len(x) != len(lines[0]) for x in lines[:k - 1]):
                continue                               # wrapped payloads have equal-width lines
            decoded = _b64_to_text("".join(lines[:k]))
            if decoded is not None:
                break
        if decoded is None:
            if m.group(1).rstrip().endswith("="):
                res.failed_padded += 1
            continue
        if len(decoded) > MAX_DECODED_CHARS:
            decoded, res.truncated = decoded[:MAX_DECODED_CHARS], True
        if decoded not in seen:
            seen.add(decoded)
            res.variants.append({"encoding": "base64", "text": decoded})
    return res
