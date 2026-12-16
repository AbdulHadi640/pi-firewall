"""

preprocess(text, source, options=None) -> PreprocessResult  

Task 1: normalized / collapsed / transformations come from the collapser.
Task 2: text is split into overlapping chunks (chunker.py); each chunk is collapsed on its own.
Task 6: Base64 payloads are decoded into `decoded` (decoder.py); documents (TXT, PDF, HTML) are read
        with preprocess_document() / preprocess_file() (extractors.py).

options (all optional):
    min_spaced_run   int    shortest letter-spaced word to join (default 4)
    max_tokens, overlap_tokens, tokens_per_word, max_chars, max_word_chars   chunk size settings
    decode_base64    bool   decode Base64 payloads into extra variants (default True)
    base64_min_len   int    shortest Base64 string to try (default 16)
    base64_max_variants int most decoded variants per chunk (default 5)
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Literal, Optional

from .chunker import chunk_spans, config_from_options
from .collapser import DEFAULT_MIN_SPACED_RUN, collapse
from .decoder import DEFAULT_MAX_VARIANTS, DEFAULT_MIN_LEN, decode_base64
from .extractors import (DocumentError, EncryptedFileError, ExtractionError, NoTextLayerError,  # noqa: F401
                         UnsupportedFormatError, extract_text)

Source = Literal["user", "document"]
VALID_SOURCES = ("user", "document")


@dataclass
class Chunk:
    chunk_id: int
    start: int                      # char offset into original_text
    end: int                        # char offset into original_text
    original: str
    normalized: str                 # NFKC, invisible chars removed, homoglyphs mapped
    collapsed: str                  # spacing / padding / repeated symbols collapsed
    deleeted: str = ""              # collapsed with leet digits mapped to letters (scoring only)
    decoded: list[dict[str, str]] = field(default_factory=list)          # [{"encoding": "base64", "text": "..."}]
    transformations: list[dict[str, Any]] = field(default_factory=list)  # [{"name": "...", "count": 0}]
    warnings: list[str] = field(default_factory=list)


@dataclass
class PreprocessResult:
    request_id: str
    source: Source
    original_text: str
    chunks: list[Chunk]

    def to_dict(self) -> dict:
        return asdict(self)


def preprocess(
    text: str,
    source: Source,
    options: Optional[dict] = None,
    request_id: Optional[str] = None,
) -> PreprocessResult:
    if source not in VALID_SOURCES:
        raise ValueError(f"source must be one of {VALID_SOURCES}, got {source!r}")
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    opts = options or {}
    min_run = opts.get("min_spaced_run", DEFAULT_MIN_SPACED_RUN)
    cfg = config_from_options(opts)

    chunks: list[Chunk] = []
    for k, (start, end) in enumerate(chunk_spans(text, cfg)):
        piece = text[start:end]
        res = collapse(piece, min_spaced_run=min_run)
        transformations, warnings, decoded = list(res.transformations), [], []
        if opts.get("decode_base64", True):
            dec = decode_base64(res.normalized, opts.get("base64_min_len", DEFAULT_MIN_LEN),
                                opts.get("base64_max_variants", DEFAULT_MAX_VARIANTS))   # from `normalized`, not `collapsed`
            decoded = dec.variants
            if decoded:
                transformations.append({"name": "base64_decode", "count": len(decoded)})
            if dec.failed_padded:
                warnings.append("base64 decoding failed")
            if dec.truncated:
                warnings.append("decoded text truncated")
        chunks.append(Chunk(
            chunk_id=k,
            start=start,
            end=end,
            original=piece,
            normalized=res.normalized,
            collapsed=res.collapsed,
            deleeted=res.deleeted,
            decoded=decoded,
            transformations=transformations,
            warnings=warnings,
        ))
    if not text.strip():
        chunks[0].warnings.append("empty text")
    return PreprocessResult(
        request_id=request_id or uuid.uuid4().hex,
        source=source,
        original_text=text,
        chunks=chunks,
    )


def preprocess_document(data, filename: Optional[str] = None, options: Optional[dict] = None,
                        request_id: Optional[str] = None) -> PreprocessResult:
    """Extract text from a document (TXT, PDF or HTML; bytes or str) and preprocess it as a document.
    Raises a DocumentError subclass for unsupported, encrypted, scanned or corrupt files."""
    ex = extract_text(data, filename)
    res = preprocess(ex.text, "document", options, request_id)
    res.chunks[0].warnings.extend(ex.notes)
    return res


def preprocess_file(path, options: Optional[dict] = None, request_id: Optional[str] = None) -> PreprocessResult:
    """Read a .txt, .pdf or .html file and preprocess it as a document."""
    p = Path(path)
    return preprocess_document(p.read_bytes(), filename=p.name, options=options, request_id=request_id)
