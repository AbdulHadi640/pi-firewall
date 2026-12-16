"""scripts/verify_all.py -- one-command post-retraining verification.

Run this after copying a retrained model into models/distilbert-final/
(and re-exporting ONNX, if used). It runs every check in
the final report targets in order, never stops at the first
failure, and writes a single honest summary to
evaluation/verify_all.json and evaluation/verify_all.md.

    .venv/bin/python scripts/verify_all.py            # full run
    .venv/bin/python scripts/verify_all.py --quick    # pytest + samples only
    .venv/bin/python scripts/verify_all.py --real-llm # e2e with a real LLM
                                                      # (needs GROQ_API_KEY
                                                      # or Ollama)

Exit code is 0 only if every step that ran passed and every measured
target that was checked was met. A target miss (e.g. FPR still above
0.05 after retraining) is reported as a miss, not hidden.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evaluation"
MODEL_DIR = ROOT / "models" / "distilbert-final"

# Targets from scripts/evaluate.py TARGETS.
TARGETS = [
    # (label, key path in results.json, comparator, target)
    ("recall", ("direct", "recall"), ">=", 0.90),
    ("precision", ("direct", "precision"), ">=", 0.90),
    ("tricky-benign FPR", ("direct", "fpr"), "<=", 0.05),
    ("indirect recall", ("indirect", "recall"), ">=", 0.80),
    ("collapser gain (pp)", ("collapser_gain", "gain_pp"), ">=", 20.0),
    ("latency p95 (ms)", ("latency", "p95_ms"), "<=", 300.0),
]


def model_fingerprint() -> dict:
    """Identify exactly which model was verified, and ONNX freshness."""
    info: dict = {"dir": str(MODEL_DIR.relative_to(ROOT))}
    weights = MODEL_DIR / "model.safetensors"
    if weights.exists():
        h = hashlib.sha256()
        with open(weights, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        info["model_safetensors_sha256"] = h.hexdigest()
        info["model_safetensors_bytes"] = weights.stat().st_size
        info["model_safetensors_mtime"] = weights.stat().st_mtime
    else:
        info["model_safetensors_sha256"] = None
    onnx = MODEL_DIR / "model.onnx"
    if onnx.exists() and weights.exists():
        info["onnx_present"] = True
        info["onnx_stale"] = onnx.stat().st_mtime < weights.stat().st_mtime
    else:
        info["onnx_present"] = onnx.exists()
        info["onnx_stale"] = None
    return info


def run_step(name: str, cmd: list[str]) -> dict:
    print(f"\n=== {name}: {' '.join(cmd)} ===", flush=True)
    start = time.time()
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    elapsed = round(time.time() - start, 1)
    tail = "\n".join((proc.stdout + proc.stderr).splitlines()[-15:])
    print(tail)
    print(f"--- {name}: exit {proc.returncode} in {elapsed}s")
    return {"name": name, "cmd": cmd, "exit_code": proc.returncode,
            "seconds": elapsed, "output_tail": tail,
            "passed": proc.returncode == 0}


def dig(data: dict, path: tuple[str, ...]):
    cur = data
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return cur


def check_targets() -> list[dict]:
    """Compare evaluation/results.json against the stated targets.

    Keys are looked up defensively: if evaluate.py's schema changes, a
    missing key is reported as 'not measured' rather than crashing or
    silently passing.
    """
    path = OUT / "results.json"
    if not path.exists():
        return [{"label": label, "value": None, "target": f"{op} {t}",
                 "status": "not measured (results.json missing)"}
                for label, _, op, t in TARGETS]
    data = json.loads(path.read_text(encoding="utf-8"))
    # Latency/indirect key names have varied; try the known aliases.
    aliases = {
        "latency p95 (ms)": [("latency", "p95_ms"), ("latency_ms", "p95"),
                             ("latency", "p95")],
        "indirect recall": [("indirect", "recall"),
                            ("indirect_recall",), ("indirect", "attack_recall")],
    }
    checks = []
    for label, key_path, op, target in TARGETS:
        value = None
        for candidate in aliases.get(label, [key_path]):
            value = dig(data, candidate)
            if value is not None:
                break
        if value is None:
            status = "not measured (key absent in results.json)"
        elif op == ">=":
            status = "PASS" if value >= target else "MISS"
        else:
            status = "PASS" if value <= target else "MISS"
        checks.append({"label": label, "value": value,
                       "target": f"{op} {target}", "status": status})
    return checks


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--quick", action="store_true",
                    help="pytest + run_samples only (no evaluate/redteam/e2e)")
    ap.add_argument("--real-llm", action="store_true",
                    help="run e2e in real mode (needs GROQ_API_KEY or Ollama)")
    args = ap.parse_args()
    py = sys.executable

    steps = [
        run_step("pytest", [py, "-m", "pytest", "-q"]),
        run_step("run_samples", [py, "scripts/run_samples.py"]),
    ]
    if not args.quick:
        steps.append(run_step("evaluate", [py, "scripts/evaluate.py"]))
        steps.append(run_step("redteam", [py, "scripts/redteam.py"]))
        mode = "real" if args.real_llm else "demo"
        steps.append(run_step("evaluate_end_to_end",
                              [py, "scripts/evaluate_end_to_end.py",
                               "--mode", mode]))

    model = model_fingerprint()
    targets = [] if args.quick else check_targets()

    extras: dict = {}
    for name, fname in [("redteam", "redteam_results.json"),
                        ("e2e", "e2e_results.json")]:
        p = OUT / fname
        if p.exists() and not args.quick:
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                if name == "redteam":
                    extras[name] = {"bypass_rate": d.get("bypass_rate"),
                                    "bypassed": d.get("bypassed"),
                                    "total_variants": d.get("total_variants")}
                else:
                    extras[name] = {
                        "mode": d.get("mode"),
                        "on_attack_success_rate":
                            dig(d, ("on", "attack_success_rate")),
                        "off_attack_success_rate":
                            dig(d, ("off", "attack_success_rate")),
                    }
            except (ValueError, OSError) as exc:
                extras[name] = {"error": str(exc)}

    all_steps_passed = all(s["passed"] for s in steps)
    targets_met = all(c["status"] == "PASS" for c in targets)
    summary = {
        "model": model,
        "quick": args.quick,
        "real_llm": args.real_llm,
        "steps": steps,
        "targets": targets,
        "extras": extras,
        "all_steps_passed": all_steps_passed,
        "all_targets_met": targets_met if targets else None,
    }
    OUT.mkdir(exist_ok=True)
    (OUT / "verify_all.json").write_text(json.dumps(summary, indent=2),
                                         encoding="utf-8")

    lines = ["# verify_all summary", "",
             f"- Model sha256: `{model.get('model_safetensors_sha256')}`",
             f"- ONNX present: {model.get('onnx_present')}, "
             f"stale: {model.get('onnx_stale')}"
             + ("  **Re-run scripts/export_onnx.py before using the "
                "ONNX backend.**" if model.get("onnx_stale") else ""),
             "", "## Steps", ""]
    for s in steps:
        lines.append(f"- {'PASS' if s['passed'] else 'FAIL'} {s['name']} "
                     f"(exit {s['exit_code']}, {s['seconds']}s)")
    if targets:
        lines += ["", "## Targets (evaluation/results.json)", ""]
        for c in targets:
            lines.append(f"- {c['status']} {c['label']}: {c['value']} "
                         f"(target {c['target']})")
    if extras:
        lines += ["", "## Extras", "", "```json",
                  json.dumps(extras, indent=2), "```"]
    lines += ["", f"All steps passed: {all_steps_passed}. "
              f"All targets met: {summary['all_targets_met']}."]
    (OUT / "verify_all.md").write_text("\n".join(lines) + "\n",
                                       encoding="utf-8")
    print("\n" + "\n".join(lines))
    print("\nwrote evaluation/verify_all.json and evaluation/verify_all.md")
    return 0 if (all_steps_passed and (targets_met or not targets)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
