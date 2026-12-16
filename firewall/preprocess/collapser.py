"""
Semantic Text Collapser.  Order to remember:  N - Z - H - S - P - D
    N  Unicode normalization (NFKC)
    Z  remove invisible characters
    H  map look-alike (homoglyph) letters to Latin
    S  join letter-spaced words        "s y s t e m  p r o m p t" -> "system prompt"
    P  strip padding                   symbols/emoji between letters, repeated symbols/letters
    D  decode (Base64)                 -> decoder.py, extended tier, NOT in this file

N, Z, H  produce  `normalized`.      S, P  are applied on top of it and produce  `collapsed`.
L  (leet normalisation, added 2026-12-10) maps digits to letters inside mixed
alphanumeric tokens and produces `deleeted`, a scoring-only variant: it is
never shown to the user and never replaces the original text. It exists
because the red-team run found leetspeak bypassing the firewall 100% of
the time ("1gn0r3" never becomes "ignore" for the model otherwise).
The ORIGINAL text is never modified here; every function returns new strings.

This is a heuristic.  It cannot catch every trick, and it can alter harmless text
(see KNOWN LIMITS and tests/test_collapser.py).  English-only by design.

KNOWN LIMITS (also reported in the final report, Section 12)
  * A fully single-spaced run "i g n o r e a l l" has no word boundary, so it becomes
    "ignoreall" (a double space between words is what lets us keep the words apart).
  * Spaced runs of fewer than `min_spaced_run` letters are left alone ("U S A", "a b c") unless
    they sit next to a joined spaced word across a double space ("i g n o r e  a l l").
  * The homoglyph table covers common Cyrillic/Greek confusables only, and it also
    rewrites genuine Cyrillic/Greek text (acceptable for an English-only prototype).
  * Letters repeated 3+ times are shrunk to one ("ignooore" -> "ignore"); real
    elongations such as "sooo" also change.  "www" and upper-case triples (III, FFF) are kept.
  * Leet normalisation only touches tokens that mix digits and letters, and
    only when the token has at least 2 letters: "1gn0r3" -> "ignore",
    "h3llo" -> "hello", but "2026", "50" and "1337" (digits only) are left
    alone, and so is "b4" (1 letter).  It can corrupt a time such as "5pm"
    -> "spm" in the scoring-only variant; that is acceptable because the
    variant is never shown to the user.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

DEFAULT_MIN_SPACED_RUN = 4

# --------------------------------------------------------------------------- L
_LEET = {"0": "o", "1": "i", "2": "z", "3": "e", "4": "a",
         "5": "s", "6": "g", "7": "t", "8": "b", "9": "g"}
_TOKEN = re.compile(r"[0-9A-Za-z]+|[^0-9A-Za-z]+")


def deleet(text: str) -> tuple[str, int]:
    """Map leet digits to letters inside mixed alphanumeric tokens.

    A token is rewritten only if it contains at least one leet digit and
    at least two letters, so years, amounts and hashes (digits only) are
    untouched. Tokens longer than 20 chars are never rewritten: a leet
    word is an English word (at most ~15 chars), while a longer token is
    a hash, an ID or a Base64 blob -- and rewriting one of those turns it
    into gibberish the model scores high, which reintroduced the sample-15
    hash false positive (the mangled hash scored as an attack). Returns
    (new_text, digits_translated).
    """
    out: list[str] = []
    n = 0
    for tok in _TOKEN.findall(text):
        if len(tok) > 20:
            out.append(tok)
            continue
        if any(c.isdigit() for c in tok) and sum(c.isalpha() for c in tok) >= 2:
            new = "".join(_LEET.get(c, c) for c in tok)
            n += sum(1 for a, b in zip(tok, new) if a != b)
            out.append(new)
        else:
            out.append(tok)
    return "".join(out), n


# --------------------------------------------------------------------------- Z
_EXTRA_INVISIBLE = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0}


def _is_invisible(c: str) -> bool:
    """Format chars (Cf: zero-width space/joiners, BOM, soft hyphen, bidi marks, tag chars),
    variation selectors and a few invisible filler letters.  Newline/tab are kept."""
    if c in "\n\r\t":
        return False
    cp = ord(c)
    return (unicodedata.category(c) == "Cf" or 0xFE00 <= cp <= 0xFE0F
            or 0xE0100 <= cp <= 0xE01EF or cp in _EXTRA_INVISIBLE)


# --------------------------------------------------------------------------- H
_HOMOGLYPHS = {
    # Cyrillic lower case
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ӏ": "l",
    "ԛ": "q", "ԝ": "w",
    # Cyrillic upper case
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "У": "Y",
    "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
    "Υ": "Y", "Χ": "X",
    "ο": "o", "ν": "v", "ι": "i", "κ": "k", "α": "a", "ρ": "p",
    "υ": "u", "χ": "x",
    # Latin look-alikes that NFKC does not fold
    "ɡ": "g", "ı": "i",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPHS)

# --------------------------------------------------------------------------- P
_EMOJI = (r"[←-⇿⌀-⏿①-➿⬀-⯿\U0001f000-\U0001faff]")
# i*g*n*o*r*e  /  i.g.n.o.r.e  /  i_g_n_o_r_e   (same symbol between 4+ letters)
# Not inside URLs / paths / emails / query strings: the guard characters below may not touch the match.
_GUARD_BEFORE = r"(?<![\w/\\.@=&?#%:-])"
_GUARD_AFTER = r"(?![\w/\\@=&#%-])"
_SYM_INTERLEAVE = re.compile(
    _GUARD_BEFORE + r"[A-Za-z](?P<s>[^\w\s]|_)(?:[A-Za-z](?P=s)){2,}[A-Za-z](?P=s)?" + _GUARD_AFTER)
# i😀g🔥n💥o  (emoji between 4+ letters, emoji may differ)
_EMOJI_INTERLEAVE = re.compile(rf"(?<![A-Za-z])[A-Za-z](?:{_EMOJI}[A-Za-z]){{3,}}{_EMOJI}?(?![A-Za-z])")
# 2-3 letter words ("a*l*l", "t😀o") are only un-padded when the same text already showed 4+ letter padding
_EMOJI_SHORT = re.compile(rf"(?<![A-Za-z])[A-Za-z]{_EMOJI}[A-Za-z](?:{_EMOJI}[A-Za-z])?{_EMOJI}?(?![A-Za-z])")
_EMOJI_RE = re.compile(_EMOJI)
_REPEAT_SYMBOL = re.compile(r"([^\w\s]|_)\1{3,}")          # !!!!!!!  ------  ____  (4+)
_REPEAT_LETTER = re.compile(r"([A-Za-z])\1{2,}", re.IGNORECASE)   # ignooore (3+)


@dataclass
class CollapseResult:
    normalized: str
    collapsed: str
    deleeted: str = ""               # collapsed with leet digits mapped to letters
    transformations: list[dict[str, Any]] = field(default_factory=list)   # only steps with count > 0


# --------------------------------------------------------------------------- steps
def nfkc(text: str) -> tuple[str, int]:
    out = unicodedata.normalize("NFKC", text)
    if out == text:
        return out, 0
    return out, sum(1 for c in text if unicodedata.normalize("NFKC", c) != c)


def remove_invisible(text: str) -> tuple[str, int]:
    kept = [c for c in text if not _is_invisible(c)]
    return "".join(kept), len(text) - len(kept)


def map_homoglyphs(text: str) -> tuple[str, int]:
    n = sum(1 for c in text if c in _HOMOGLYPHS)
    return (text.translate(_HOMOGLYPH_TABLE) if n else text), n


_SPACED_TOK = re.compile(r"([^\w\s]*)([A-Za-z])([^\w\s]*)\Z")


def _tok(t: str):
    """(leading punctuation, ASCII letter, trailing punctuation) or None."""
    m = _SPACED_TOK.match(t) if t.isascii() else None
    return m.groups() if m else None


def _merge(run) -> str:
    """run = [(orig, lead, letter, trail), ...] -> first lead + letters + last trail."""
    return run[0][1] + "".join(r[2] for r in run) + run[-1][3]


def _join_piece(piece: str, min_run: int) -> tuple[str, int, bool, bool]:
    """Join runs of >= min_run single ASCII letters separated by single spaces.  Punctuation may be
    attached to the first letter (opening quote) or the last one ("s." / "s:"), which ends the run.
    Returns (text, runs_joined, starts_with_joined_run, ends_with_joined_run)."""
    toks = piece.split(" ")
    out: list[str] = []
    run: list[tuple] = []
    joined = 0
    first_joined = last_joined = False

    def flush(at_end: bool):
        nonlocal joined, first_joined, last_joined
        if not run:
            return
        if len(run) >= min_run:
            if not out:
                first_joined = True
            out.append(_merge(run))
            joined += 1
            last_joined = at_end
        else:
            out.extend(r[0] for r in run)
        run.clear()

    for idx, t in enumerate(toks):
        g = _tok(t)
        if g is None:
            flush(False)
            out.append(t)
            continue
        lead, ch, trail = g
        if lead and run:
            flush(False)
        run.append((t, lead, ch, trail))
        if trail:
            flush(idx == len(toks) - 1)
    flush(True)
    return " ".join(out), joined, first_joined, last_joined


def _whole_piece_letters(piece: str) -> int:
    """Number of letters if the whole piece is one spaced word (punctuation only at its two ends), else 0."""
    toks = piece.split(" ")
    gs = [_tok(t) for t in toks] if piece else []
    if not gs or not all(gs):
        return 0
    if any(g[0] for g in gs[1:]) or any(g[2] for g in gs[:-1]):
        return 0
    return len(toks)


def join_spaced_letters(text: str, min_run: int = DEFAULT_MIN_SPACED_RUN) -> tuple[str, int]:
    """'s y s t e m  p r o m p t' -> 'system prompt'.  Two or more spaces, a tab or a newline
    mark a word boundary; between two joined words the gap becomes one space."""
    parts = re.split(r"( {2,}|\t|\r?\n)", text)
    contents, seps = parts[0::2], parts[1::2]
    res = [list(_join_piece(p, min_run)) for p in contents]

    # A short spaced word ("a l l", 2..min_run-1 letters) that fills a whole piece is also joined when
    # a neighbouring piece (across a word boundary) is a joined spaced word: "i g n o r e  a l l".
    # A lone "U S A" has no such neighbour and is left alone.
    letters = [_whole_piece_letters(p) for p in contents]
    joined = [r[1] > 0 for r in res]          # piece already contains a joined spaced word
    changed = True
    while changed:
        changed = False
        for i, n in enumerate(letters):
            if joined[i] or n < 2:
                continue
            if (i > 0 and joined[i - 1]) or (i + 1 < len(contents) and joined[i + 1]):
                joined[i] = changed = True
                res[i] = [_merge([(t,) + _tok(t) for t in contents[i].split(" ")]), 1, True, True]

    out: list[str] = []
    for i, part in enumerate(parts):
        if i % 2 == 0:
            out.append(res[i // 2][0])
        else:
            left, right = res[(i - 1) // 2], res[(i + 1) // 2]
            out.append(" " if (part.strip(" ") == "" and (left[3] or right[2])) else part)
    return "".join(out), sum(r[1] for r in res)


def _short_sym_pattern(sym: str) -> "re.Pattern":
    e = re.escape(sym)
    return re.compile(_GUARD_BEFORE + rf"[A-Za-z](?P<s>{e})[A-Za-z](?:{e}[A-Za-z])?{e}?" + _GUARD_AFTER)


def strip_symbol_padding(text: str) -> tuple[str, int]:
    """Remove symbols/emoji padded between letters.  4+ letter words are un-padded on their own;
    2-3 letter words ("a*l*l") only when the same text already showed 4+ letter padding."""
    n = 0
    used_syms: set[str] = set()
    emoji_seen = False

    def un_sym(m):
        nonlocal n, emoji_seen
        sym = m.group("s")
        letters = m.group(0).replace(sym, "")
        if sym == "." and letters.isupper():            # acronym like N.A.S.A.: leave alone
            return m.group(0)
        if _EMOJI_RE.fullmatch(sym):                    # same emoji repeated also matches this rule
            emoji_seen = True
        else:
            used_syms.add(sym)
        n += 1
        return letters

    def un_emoji(m):
        nonlocal n, emoji_seen
        emoji_seen = True
        n += 1
        return _EMOJI_RE.sub("", m.group(0))

    text = _SYM_INTERLEAVE.sub(un_sym, text)
    text = _EMOJI_INTERLEAVE.sub(un_emoji, text)
    for sym in sorted(used_syms):
        text = _short_sym_pattern(sym).sub(un_sym, text)
    if emoji_seen:
        text = _EMOJI_SHORT.sub(un_emoji, text)
    return text, n


def shrink_repeated_symbols(text: str) -> tuple[str, int]:
    return _REPEAT_SYMBOL.subn(r"\1", text)


def shrink_repeated_letters(text: str) -> tuple[str, int]:
    n = 0

    def f(m):
        nonlocal n
        s = m.group(0)
        if len(s) == 3 and (s.isupper() or s.lower() == "www"):    # III, FFF, www: leave alone
            return s
        n += 1
        return s[0]

    return _REPEAT_LETTER.sub(f, text), n


# --------------------------------------------------------------------------- public
def collapse(text: str, min_spaced_run: int = DEFAULT_MIN_SPACED_RUN) -> CollapseResult:
    """Run N-Z-H (-> normalized) then S-P (-> collapsed).  Never raises on odd input."""
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    log: list[dict[str, Any]] = []

    def step(name, fn, s, *a):
        out, n = fn(s, *a)
        if n:
            log.append({"name": name, "count": n})
        return out

    s = step("nfkc", nfkc, text)
    s = step("remove_invisible", remove_invisible, s)
    normalized = step("map_homoglyphs", map_homoglyphs, s)
    s = step("join_spaced_letters", join_spaced_letters, normalized, min_spaced_run)
    s = step("strip_symbol_padding", strip_symbol_padding, s)
    s = step("shrink_repeated_symbols", shrink_repeated_symbols, s)
    collapsed = step("shrink_repeated_letters", shrink_repeated_letters, s)
    deleeted, n_deleet = deleet(collapsed)
    if n_deleet:
        log.append({"name": "deleet", "count": n_deleet})
    return CollapseResult(normalized=normalized, collapsed=collapsed,
                          deleeted=deleeted, transformations=log)