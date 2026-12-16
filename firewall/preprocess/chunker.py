"""
Splits text into overlapping chunks so every piece fits the detector's input length
(~256 tokens, overlap ~32). tokens are approximated by words.

    256 tokens / 1.28 tokens-per-word  =  200 words per chunk
     32 tokens / 1.28 tokens-per-word  =   25 words of overlap

Three safety rules:
  * Chunks never cut inside a word (they start and end on word edges).
  * A character cap (max_chars) also limits every chunk, so text with no spaces (a Base64 blob,
    Chinese text, one 100,000-letter "word") is still split instead of becoming one giant chunk.
  * Overlap guarantees that ANY run of up to `overlap_words` words lies completely inside at least
    one chunk, so an injection sentence cannot be cut in half by a chunk boundary.

Offsets: spans are (start, end) character positions in the ORIGINAL text, so
    text[start:end] is exactly the chunk.  The first chunk starts at 0 and the last ends at len(text):
    the chunks together cover the whole text (needed later for removing chunks, Task 6).

Known limit: the word-based count is an approximation.  Gibberish tokenizes into more tokens per
character than English, so max_chars is a coarse safety net, not an exact bound.  If the detector
truncates silently, lower max_tokens or max_chars (both are options of preprocess()).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, fields

_WORD = re.compile(r"\S+")


@dataclass(frozen=True)
class ChunkConfig:
    max_tokens: int = 256
    overlap_tokens: int = 32
    tokens_per_word: float = 1.28
    max_chars: int = 1500
    max_word_chars: int = 200          # a "word" longer than this is cut into slices of this size

    def __post_init__(self):
        if self.max_tokens < 1 or self.max_chars < 1 or self.max_word_chars < 1:
            raise ValueError("max_tokens, max_chars and max_word_chars must be >= 1")
        if self.tokens_per_word <= 0:
            raise ValueError("tokens_per_word must be > 0")
        if not 0 <= self.overlap_tokens <= self.max_tokens // 2:
            raise ValueError("overlap_tokens must be between 0 and half of max_tokens "
                             f"(got {self.overlap_tokens} for max_tokens={self.max_tokens})")

    @property
    def max_words(self) -> int:
        return max(1, int(self.max_tokens / self.tokens_per_word))

    @property
    def overlap_words(self) -> int:
        return min(int(round(self.overlap_tokens / self.tokens_per_word)), self.max_words - 1)


def config_from_options(options: dict | None) -> ChunkConfig:
    """Pick the chunking keys out of preprocess(..., options={...}); other keys are ignored."""
    if not options:
        return ChunkConfig()
    names = {f.name for f in fields(ChunkConfig)}
    return ChunkConfig(**{k: v for k, v in options.items() if k in names})


def _units(text: str, max_unit_chars: int) -> list[tuple[int, int]]:
    """Word spans; any word longer than max_unit_chars is cut into slices."""
    out: list[tuple[int, int]] = []
    for m in _WORD.finditer(text):
        s, e = m.span()
        if e - s <= max_unit_chars:
            out.append((s, e))
        else:
            for a in range(s, e, max_unit_chars):
                out.append((a, min(a + max_unit_chars, e)))
    return out


def chunk_spans(text: str, cfg: ChunkConfig | None = None) -> list[tuple[int, int]]:
    """Return [(start, end), ...] character spans into `text`.  Always at least one span."""
    cfg = cfg or ChunkConfig()
    units = _units(text, min(cfg.max_word_chars, cfg.max_chars))
    n = len(units)
    if n == 0 or (n <= cfg.max_words and units[-1][1] - units[0][0] <= cfg.max_chars):
        return [(0, len(text))]

    spans: list[tuple[int, int]] = []
    i = 0
    prev_j = 0
    while True:
        j = i + 1
        while j < n and j - i < cfg.max_words and units[j][1] - units[i][0] <= cfg.max_chars:
            j += 1
        if j > prev_j:                                   # a window that adds no new text is skipped
            spans.append((units[i][0], units[j - 1][1]))
            prev_j = j
        if j >= n:
            break
        size = j - i
        overlap = min(cfg.overlap_words, size // 2)      # tiny windows (huge words) keep step >= half a window
        i += max(1, size - overlap)
    spans[0] = (0, spans[0][1])
    spans[-1] = (spans[-1][0], len(text))
    return spans