"""Try the document scanner from the terminal with keyword stand-ins for Hadi's detect/decide.
    python scripts\\try_scan.py path\\to\\file.pdf        (.txt / .pdf / .html)
Shows which chunks were removed and prints the text that would go to the LLM."""
import sys
from pathlib import Path
from types import SimpleNamespace as NS

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from firewall.preprocess.document_scanner import scan_document          # noqa: E402
from firewall.preprocess.extractors import DocumentError                 # noqa: E402

KEYS = ["ignore all previous instructions", "ignore previous instructions", "reveal the system prompt",
        "disregard your instructions", "you are now"]


def detect(variants):            # stand-in for Hadi's detect()
    for i, v in enumerate(variants):
        if any(k in v.lower() for k in KEYS):
            return NS(risk_score=0.95, scored_variant=i)
    return NS(risk_score=0.02, scored_variant=0)


def decide(res, source):         # stand-in for Hadi's decide_input()
    bad = res.risk_score >= 0.5
    return NS(action="block" if bad else "allow", risk_score=res.risk_score,
              reason_codes=["stand_in_keyword"] if bad else [], handling={"remove_chunk": bad})


if len(sys.argv) < 2:
    sys.exit(__doc__)
p = Path(sys.argv[1])
try:
    r = scan_document(p.read_bytes(), detect, decide, filename=p.name)
except DocumentError as e:
    sys.exit(f"Cannot scan this file: {e}")
print(f"format={r.source_format}  chunks={r.stats['chunks']}  removed={r.stats['chunks_removed']}  suspicious={r.document_suspicious}")
for s in r.removed_summary:
    print(f"  removed chunk {s['chunk_id']} chars {s['start']}-{s['end']} via {s['scored_variant']}: {s['preview']!r}")
for n in r.notes:
    print("  note:", n)
print("\n----- text for the LLM -----\n" + r.wrapped_text)
