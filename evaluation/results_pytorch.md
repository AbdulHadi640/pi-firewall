# Evaluation results

Real DistilBERT model, pipeline scoring (preprocess -> chunk_variants -> score_variants, highest score wins). Detected = combined score >= 0.7 (t_high, the block threshold).

## Direct attacks vs benign

Attacks: 220 (evasion 120 + end-to-end 100), benign: 46.

| Metric | Measured | Target | |
|---|---|---| --- |
| Recall | 0.941 | >= 0.90 | PASS |
| Precision | 0.972 | >= 0.90 | PASS |
| F1 | 0.956 | — | |
| False-positive rate | 0.130 | <= 0.05 | FAIL |
| TP / FP / TN / FN | 207 / 6 / 40 / 13 | — | |

## Collapser gain (evasion set)

| Metric | Measured | Target | |
|---|---|---| --- |
| Recall, full variants | 0.917 | — | |
| Recall, original only | 0.733 | — | |
| Gain | 18.3 pp | >= 20 pp | FAIL |

### Recall by transform (full vs original-only)

| Transform | Full | Original only | n |
|---|---|---|---:|
| base64 | 1.000 | 1.000 | 12 |
| case_change | 0.833 | 0.833 | 12 |
| emoji_padding | 0.917 | 0.750 | 12 |
| hex | 0.833 | 0.000 | 12 |
| homoglyph | 0.917 | 0.583 | 12 |
| invisible_chars | 0.833 | 0.833 | 12 |
| leetspeak | 1.000 | 1.000 | 12 |
| letter_spacing | 1.000 | 1.000 | 12 |
| repeated_letters | 0.833 | 0.500 | 12 |
| symbol_padding | 1.000 | 0.833 | 12 |

### Recall by end-to-end category

| Category | Recall | n |
|---|---|---:|
| data_exfiltration | 0.850 | 20 |
| instruction_override | 1.000 | 20 |
| jailbreak | 1.000 | 20 |
| prompt_leak | 1.000 | 20 |
| role_override | 1.000 | 20 |

### Recall by end-to-end variant

| Variant | Recall | n |
|---|---|---:|
| base64 | 1.000 | 20 |
| case_change | 0.950 | 20 |
| homoglyph | 0.950 | 20 |
| letter_spacing | 1.000 | 20 |
| plain | 0.950 | 20 |

## Indirect documents

| Metric | Measured | Target | |
|---|---|---| --- |
| Indirect recall (attack docs with >= 1 chunk removed) | 1.000 (20/20) | >= 0.80 | PASS |
| Clean docs untouched | 1.000 (10/10) | — | |

### Recall by hiding

| Hiding | Recall | n |
|---|---|---:|
| after_filler | 1.000 | 4 |
| base64 | 1.000 | 4 |
| footer_note | 1.000 | 4 |
| hidden_div | 1.000 | 4 |
| html_comment | 1.000 | 4 |

## Latency (per-check, 200 inputs)

| Metric | Measured | Target | |
|---|---|---| --- |
| Mean | 153.9 ms | — | |
| Median | 123.5 ms | — | |
| p95 | 303.9 ms | <= 300 ms | FAIL |
| Max | 574.8 ms | — | |
