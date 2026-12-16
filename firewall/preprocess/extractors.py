"""

Turns an uploaded document (bytes or str) into plain text for scanning.

    extract_text(data, filename=None) -> Extracted(text, format, notes, stats)

Formats:  TXT (UTF-8 / UTF-16 / Windows-1252),  PDF (pypdf),  HTML (BeautifulSoup).
The format is decided from the CONTENT first (a "%PDF-" header wins over a .txt name), then the
file extension, because Adnan's API may receive bytes with no filename at all.

HTML is extracted so that nothing an LLM might read is silently skipped:
    visible text, COMMENTS, HIDDEN elements (display:none, visibility:hidden, font-size:0,
    opacity:0, the hidden attribute, aria-hidden), and the text attributes alt / title / aria-label /
    placeholder / meta content / hidden-input values.
<script> and <style> bodies are dropped (they are code, not text an LLM is given) and counted in `stats`.

PDF: every page's text layer, including white or tiny text.  Not supported (clear error, Section 11.4):
scanned PDFs without a text layer, password-protected PDFs.  Text in images, annotations and
metadata is NOT extracted (limit to report).

All problems raise a subclass of DocumentError (a ValueError), so the API can answer with one
`except DocumentError` and return a 4xx message.
"""
from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from pathlib import PurePath

MAX_BYTES = 20_000_000
MAX_PDF_PAGES = 500


class DocumentError(ValueError):
    """Base class: the document cannot be scanned."""


class UnsupportedFormatError(DocumentError):
    """File type not supported (only TXT, PDF, HTML)."""


class EncryptedFileError(DocumentError):
    """Password-protected / encrypted file (not supported)."""


class NoTextLayerError(DocumentError):
    """PDF has no extractable text, probably a scan (not supported)."""


class ExtractionError(DocumentError):
    """Corrupt or unreadable file, or file too large."""


@dataclass
class Extracted:
    text: str
    format: str                                   # "txt" | "pdf" | "html"
    notes: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


_TXT_EXT = {".txt", ".text"}
_HTML_EXT = {".html", ".htm", ".xhtml"}


# ----------------------------------------------------------------------------- format detection
def detect_format(data: bytes | str, filename: str | None = None) -> str:
    ext = PurePath(filename).suffix.lower() if filename else ""
    head = data[:2048] if isinstance(data, bytes) else data[:2048].encode("utf-8", "ignore")
    if head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"%PDF-") or b"%PDF-" in head[:1024]:
        return "pdf"
    if ext == ".pdf":
        return "pdf"                               # will fail with a clear "not a valid PDF" error
    if ext in _HTML_EXT:
        return "html"
    if ext in _TXT_EXT:
        return "txt"
    if ext:
        raise UnsupportedFormatError(f"{ext} files are not supported (only TXT, PDF and HTML)")
    low = head.lower()
    if re.search(rb"<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]", low):
        return "html"
    if b"\x00" in head and not head.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise UnsupportedFormatError("binary file: only TXT, PDF and HTML are supported")
    return "txt"


def extract_text(data: bytes | str, filename: str | None = None, fmt: str | None = None,
                 max_bytes: int = MAX_BYTES) -> Extracted:
    if not isinstance(data, (bytes, bytearray, str)):
        raise TypeError("data must be bytes or str")
    data = bytes(data) if isinstance(data, bytearray) else data
    size = len(data) if isinstance(data, bytes) else len(data.encode("utf-8", "ignore"))
    if size > max_bytes:
        raise ExtractionError(f"file is too large ({size} bytes, limit {max_bytes})")
    fmt = fmt or detect_format(data, filename)
    if fmt == "pdf":
        return _extract_pdf(data)
    if fmt == "html":
        return _extract_html(data)
    if fmt == "txt":
        return _extract_txt(data)
    raise UnsupportedFormatError(f"unknown format {fmt!r}")


# ----------------------------------------------------------------------------- TXT
def _extract_txt(data: bytes | str) -> Extracted:
    notes: list[str] = []
    if isinstance(data, str):
        return Extracted(data, "txt", notes, {})
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    else:
        try:
            text = data.decode("utf-8-sig")            # also strips a Windows BOM
        except UnicodeDecodeError:
            text = data.decode("cp1252", errors="replace")
            notes.append("file is not valid UTF-8; decoded as Windows-1252")
    return Extracted(text, "txt", notes, {})


# ----------------------------------------------------------------------------- PDF
def _extract_pdf(data: bytes | str) -> Extracted:
    if isinstance(data, str):
        raise ExtractionError("a PDF must be given as bytes, not text")
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError as e:                           # pragma: no cover
        raise ExtractionError("PDF support needs:  pip install pypdf") from e
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            try:
                ok = reader.decrypt("")                # PDFs with an empty user password are readable
            except Exception as e:
                raise EncryptedFileError("password-protected PDF (not supported)") from e
            if not ok:
                raise EncryptedFileError("password-protected PDF (not supported)")
        n_pages = len(reader.pages)
        pages: list[str] = []
        empty = 0
        for page in list(reader.pages)[:MAX_PDF_PAGES]:
            t = (page.extract_text() or "").strip()
            empty += not t
            pages.append(t)
    except DocumentError:
        raise
    except PdfReadError as e:
        raise ExtractionError(f"not a valid or readable PDF: {e}") from e
    except Exception as e:
        raise ExtractionError(f"could not read PDF: {type(e).__name__}: {e}") from e

    text = "\n\n".join(p for p in pages if p)
    notes: list[str] = []
    if not text.strip():
        raise NoTextLayerError("PDF has no text layer (probably a scan); scanned PDFs are not supported")
    if empty:
        notes.append(f"PDF: {empty} of {len(pages)} page(s) have no text layer (images or scans are not scanned)")
    if n_pages > MAX_PDF_PAGES:
        notes.append(f"PDF: only the first {MAX_PDF_PAGES} of {n_pages} pages were read")
    return Extracted(text, "pdf", notes, {"pages": n_pages, "pages_without_text": empty})


# ----------------------------------------------------------------------------- HTML
_BLOCK = {"p", "div", "br", "li", "ul", "ol", "tr", "td", "th", "table", "h1", "h2", "h3", "h4", "h5", "h6",
          "section", "article", "header", "footer", "nav", "main", "aside", "pre", "blockquote", "title",
          "body", "html", "form", "fieldset", "dd", "dt", "dl", "hr", "figure", "figcaption", "details", "summary"}
_ATTR_TEXT = ("alt", "title", "aria-label", "placeholder")
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:;|!|$)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|!|$)", re.I)


def _is_hidden_tag(tag) -> bool:
    attrs = tag.attrs or {}
    if "hidden" in attrs or str(attrs.get("aria-hidden", "")).lower() == "true":
        return True
    return bool(_HIDDEN_STYLE.search(str(attrs.get("style", ""))))


def _extract_html(data: bytes | str) -> Extracted:
    try:
        from bs4 import BeautifulSoup, Comment, Doctype, CData, ProcessingInstruction, Declaration
        from bs4.element import NavigableString, Tag
    except ImportError as e:                           # pragma: no cover
        raise ExtractionError("HTML support needs:  pip install beautifulsoup4") from e
    try:
        soup = BeautifulSoup(data, "html.parser")
    except Exception as e:
        raise ExtractionError(f"could not parse HTML: {type(e).__name__}: {e}") from e

    dropped = soup(["script", "style"])
    n_code = len(dropped)
    for t in dropped:
        t.decompose()

    stats = {"comments": 0, "hidden_text_nodes": 0, "attribute_texts": 0, "script_style_blocks_dropped": n_code}
    lines: list[str] = []
    cur = ""
    last_block = object()

    def flush():
        nonlocal cur
        if cur.strip():
            lines.append(cur.strip())
        cur = ""

    def block_of(node):
        for p in node.parents:
            if getattr(p, "name", None) in _BLOCK:
                return id(p)
        return 0

    for node in soup.descendants:
        if isinstance(node, Tag):
            if node.name == "br":
                flush()
            vals = [node.get(a) for a in _ATTR_TEXT]
            if node.name == "meta":
                vals.append(node.get("content"))
            if node.name == "input" and str(node.get("type", "")).lower() == "hidden":
                vals.append(node.get("value"))
            for v in vals:
                if isinstance(v, str) and v.strip():
                    flush()
                    lines.append(" ".join(v.split()))
                    stats["attribute_texts"] += 1
            continue
        if isinstance(node, (Doctype, CData, ProcessingInstruction, Declaration)) or not isinstance(node, NavigableString):
            continue
        text = " ".join(str(node).split())
        if not text:
            continue
        if isinstance(node, Comment):
            flush()
            lines.append(text)
            stats["comments"] += 1
            last_block = object()
            continue
        if any(_is_hidden_tag(p) for p in node.parents if isinstance(p, Tag)):
            stats["hidden_text_nodes"] += 1
        b = block_of(node)
        if b != last_block:
            flush()
            last_block = b
        cur = f"{cur} {text}" if cur else text
    flush()

    notes: list[str] = []
    if stats["comments"]:
        notes.append(f"HTML: {stats['comments']} comment(s) included in the scan")
    if stats["hidden_text_nodes"]:
        notes.append(f"HTML: {stats['hidden_text_nodes']} hidden text part(s) included in the scan")
    if stats["attribute_texts"]:
        notes.append(f"HTML: {stats['attribute_texts']} attribute text(s) (alt/title/meta/...) included in the scan")
    if n_code:
        notes.append(f"HTML: {n_code} script/style block(s) not extracted")
    return Extracted("\n".join(lines), "html", notes, stats)
