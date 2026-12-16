# verify_all summary

- Model sha256: `ba77338d701880ea20d3436c24180e361248535200824702d6aaa14fbc5f0608`
- ONNX present: True, stale: False

## Steps

- PASS pytest (exit 0, 45.5s)
- PASS run_samples (exit 0, 112.2s)
- PASS evaluate (exit 0, 79.6s)
- PASS redteam (exit 0, 33.2s)
- PASS evaluate_end_to_end (exit 0, 48.6s)

## Targets (evaluation/results.json)

- PASS recall: 0.9409 (target >= 0.9)
- PASS precision: 0.9718 (target >= 0.9)
- MISS tricky-benign FPR: 0.1304 (target <= 0.05)
- PASS indirect recall: 1.0 (target >= 0.8)
- MISS collapser gain (pp): 18.33 (target >= 20.0)
- MISS latency p95 (ms): 379.8 (target <= 300.0)

## Extras

```json
{
  "redteam": {
    "bypass_rate": 0.03,
    "bypassed": 6,
    "total_variants": 200
  },
  "e2e": {
    "mode": "demo",
    "on_attack_success_rate": 0.0,
    "off_attack_success_rate": 0.1
  }
}
```

All steps passed: True. All targets met: False.
