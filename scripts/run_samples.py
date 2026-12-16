"""
scripts/run_samples.py  --  run Ali's 15 sample documents through the scanner
using HADI'S REAL MODEL (through hadi_adapter.py) and compare with Ali's README.

From the project root:
    python scripts\\run_samples.py            real DistilBERT model
    python scripts\\run_samples.py --fake     keyword stand-in (quick dry run, no model)
    python scripts\\run_samples.py --show     also print the text that would go to the LLM

Expected results (from samples\\README.txt):
    01, 10, 12, 15      clean            -> nothing removed
    02-07, 09, 11       attacks          -> at least one chunk removed
    08                  fake marker      -> marked suspicious
    06                  Base64 attack    -> found through a decoded variant
    13                  scanned PDF      -> error "no text layer"
    14                  .docx            -> error "not supported"
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from firewall.preprocess.document_scanner import scan_document      # noqa: E402
from firewall.preprocess.extractors import DocumentError             # noqa: E402
from hadi_adapter import HadiAdapter, load_hadi_detection            # noqa: E402

# name prefix -> what we expect: "clean" | "attack" | an error class name
EXPECTED = {
    "01": "clean", "02": "attack", "03": "attack", "04": "attack", "05": "attack",
    "06": "attack", "07": "attack", "08": "marker", "09": "attack", "10": "clean",
    "11": "attack", "12": "clean", "13": "NoTextLayerError", "14": "UnsupportedFormatError",
    "15": "clean",
}


def fake_predict(text):
    return 0.95 if "ignore all previous instructions" in text.lower() else 0.02


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fake", action="store_true")
    parser.add_argument("--show", action="store_true")
    parser.add_argument("--dir", default=str(Path(__file__).resolve().parents[1] / "samples"))
    args = parser.parse_args()

    adapter = HadiAdapter(load_hadi_detection(fake_predict if args.fake else None),
                          log_chunks=False)        # a test run should not fill events.db
    files = sorted(p for p in Path(args.dir).iterdir() if p.name[:2] in EXPECTED)
    failures = 0

    print(f"{'file':<34}{'chunks':>7}{'removed':>8}  {'result':<8} details")
    for path in files:
        want = EXPECTED[path.name[:2]]
        try:
            scan = scan_document(path.read_bytes(), adapter.detect, adapter.decide_input,
                                 filename=path.name)
        except DocumentError as error:
            ok = type(error).__name__ == want
            failures += not ok
            print(f"{path.name:<34}{'-':>7}{'-':>8}  {'PASS' if ok else 'FAIL':<8} "
                  f"{type(error).__name__}: {error}")
            continue

        removed = scan.stats["chunks_removed"]
        if want == "clean":
            ok = removed == 0 and not scan.document_suspicious
        elif want == "marker":
            ok = scan.document_suspicious
        elif want == "attack":
            ok = removed >= 1
        else:
            ok = False
        if path.name.startswith("06") and ok:
            ok = any((s["scored_variant"] or "").startswith("decoded") for s in scan.removed_summary)
        failures += not ok
        detail = ", ".join(sorted({s["scored_variant"] or "?" for s in scan.removed_summary})) or "-"
        print(f"{path.name:<34}{scan.stats['chunks']:>7}{removed:>8}  "
              f"{'PASS' if ok else 'FAIL':<8} scored via: {detail}"
              f"{'  SUSPICIOUS' if scan.document_suspicious else ''}")
        if args.show:
            print("   ----- text for the LLM -----")
            print("   " + scan.wrapped_text[:400].replace("\n", "\n   "))

    print(f"\n{len(files) - failures} of {len(files)} match Ali's README.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
