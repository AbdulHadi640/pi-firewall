# Prompt Injection Firewall for LLM Applications

A detection layer that sits between users (and external content) and an LLM.
Every input is checked before it reaches the model, and every output is
checked before it reaches the user.

## Team

- **Member 1 — Ali Nawaz (BSCS51F24S049):** Stages 1–2 — input handler,
  text collapser, document scanner, evasion + indirect test sets.
- **Member 2 — Abdul Hadi (BSCS51F24S030):** Stages 3–5 — detection layer,
  decision engine, event logger.
- **Member 3 — M. Adnan (BSCS51F24S036):** LLM connector, canary manager +
  output monitor, demo chatbot, dashboard, evaluation.

## How it works

1. User input goes to the pipeline in `pipeline.py` (API in `api.py`).
2. A fine-tuned DistilBERT classifier returns a risk score from 0 to 1.
3. A rule layer (30–40 English patterns) adds a boost for matched
   attack patterns and returns reason codes.
4. The decision engine compares the combined score against the thresholds
   (`t_low` 0.30 / `t_high` 0.70) and returns allow, sanitize, warn, or block.
5. The output canary monitor (Member 3) verifies whether the system prompt
   leaked into the reply — a leak blocks the reply whatever the score is.
6. Every decision is logged to SQLite (`events.db`) for the dashboard.

## Model

Original model: fine-tuned DistilBERT (`distilbert-base-uncased`),
trained on Kaggle (GPU P100): 3 epochs, learning rate 2e-5, batch 16,
max length 256. Training data: `unified.csv`, 26,216 English rows
(27,059 before the language filter), split 70/15/15 into train /
validation / test. The model file (`models/distilbert-final/`,
~260 MB) is not in git.

Final model (retrained 2026-12-12/13, round 2 kept): same base model
and hyperparameters, retrained on Colab (T4) with
`scripts/train_classifier.py` plus 98 corrective rows repeated 25x
(`data/retrain_examples_v2.csv`, training split only, zero overlap with
the test sets). Training data cleaned 25,614 → 24,608 rows (3,520
injection, 21,088 benign), split train 17,225 / val 3,691 / test 3,692
plus 2,450 corrective rows. Public test set (3,692 rows): accuracy
0.9949, precision 0.9765, recall 0.9890, F1 0.9827, FPR 0.0041.
Backups: `models/distilbert-final-hadi-backup/` (original),
`models/distilbert-final-round1-backup/` (round 1: FPR 0.196).

## Results — original model (test set, 3,946 rows)

| Metric    | Value  | Target |
|-----------|--------|--------|
| Precision | 0.997  | ≥ 0.90 |
| Recall    | 0.978  | ≥ 0.90 |
| F1        | 0.987  | —      |
| FPR       | 0.0006 | ≤ 0.05 |
| Accuracy  | 0.996  | —      |

Per-source recall: deepset 0.800, jackhhao 0.963, lakera 1.000,
safeguard 0.982. TF-IDF baseline for comparison: F1 0.963, FPR 0.007.
Latency: ~50 ms per check on laptop CPU (target ≤ 300 ms).

## Project structure

```
pi-firewall/
  api.py              # FastAPI app: web UI + /v1 endpoints
  pipeline.py         # full pipeline: preprocess -> detect -> decide -> LLM -> canary
  hadi_adapter.py     # detection adapter (DistilBERT + rules + decision)
  canaray.py          # canary manager + output monitor (filename as in code)
  chatbot.py          # Streamlit ShopBot demo (legacy)
  dashboard.py        # Streamlit dashboard (legacy)
  detection/          # classifier, rules, decision, logger, attack types
  firewall/preprocess/  # collapser, decoder, chunker, document scanner, extractors
  models/distilbert-final/  # trained model weights + tokenizer
  web/                # vanilla HTML/CSS/JS chat + dashboard UI
  data/               # test sets (evasion, indirect, end-to-end)
  evaluation/         # evaluation results (JSON + markdown)
  scripts/            # training, evaluation, red-team, ONNX export scripts
  samples/            # sample documents for scanner demo
  tests/              # pytest test suite
  docs/               # final report PDF + API docs
  config.yaml         # model path, t_low, t_high
  requirements.txt
  Dockerfile / docker-compose.yml
```

## Setup (Windows, Python 3.12)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
```

## Usage

```powershell
python -m uvicorn api:app --port 8000
# open http://localhost:8000  (API docs at http://localhost:8000/docs)
python probe_attacks.py   # adversarial probes (translation attacks, etc.)
```

Demo mode in the web UI needs no API key. For the real Groq LLM,
set the `GROQ_API_KEY` environment variable before starting the server.

## Web UI (chat + dashboard)

One container/process serves the API and the UI — no build step, no CDN,
works offline:

```powershell
docker compose up --build     # UI http://localhost:8000, docs /docs
# or without Docker, from the project root:
python -m uvicorn api:app --port 8000
```

Chat tab: ShopBot with a prominent Firewall ON/OFF switch, Demo offline /
Real Groq LLM modes (`demo_llm` field on `POST /v1/chat`), preset attacks,
document upload, and a live verdict panel (risk score with 0.30/0.70
thresholds, matched rules, attack types, output monitor, latency).
Dashboard tab: KPIs, requests-by-status and score-distribution charts,
recent requests, verified leaks — from `GET /v1/stats`. Frontend is
vanilla HTML/CSS/JS in `web/`, served by FastAPI. `GROQ_API_KEY` is
optional (compose passes it through); Demo mode needs no key.

## Demo chatbot and dashboard — Streamlit (legacy, M3-4, built 2026-12-10)

```powershell
streamlit run chatbot.py    # ShopBot demo, http://localhost:8501
streamlit run dashboard.py  # security dashboard, http://localhost:8502
```

**Chatbot (`chatbot.py`):** ShopBot with a Firewall ON/OFF switch, a
verdict panel (score, action, reason, matched rules, latency, output
leak), TXT/PDF/HTML document upload, and ready-made attack buttons
(ignore instructions, ask for the code, DAN, spaced-out attack,
discount code, poem). LLM modes in the sidebar: "Real (Groq / Ollama)"
needs `GROQ_API_KEY` or Ollama on localhost:11434; "Demo replies
(offline)" is the default when no key is set — a stub that answers
like a shop bot and leaks the canary on purpose when asked, so the
output monitor can be shown with no API key. The stub is only in the
demo UI; the pipeline and API never use it.

**Dashboard (`dashboard.py`):** reads `events.db` (the `events` and
`requests` tables) and shows totals (allowed, warned/sanitized,
blocked input/output, verified canary leaks), charts by final status,
action and reason, a verified-leaks panel, and filterable tables of
recent requests and events. It says so instead of crashing when the
database is empty.

Verified headless with the real model (Streamlit AppTest + live
servers, both HTTP 200): clean message allowed, attack blocked,
firewall OFF shows the canary leak to the user as designed.
Tests: `tests/test_chatbot.py`, `tests/test_dashboard.py`.

## Configuration

`config.yaml`:

```yaml
model_path: "models/distilbert-final"
t_low: 0.30
t_high: 0.70
```

## Evaluation (final model, 2026-12-13) — see `docs/final_report.md`

Measured with the real (round-2) model on the project's own sets
(`scripts/evaluate.py`, `evaluation/results.json`):
recall 0.941 ✅, precision 0.972 ✅, F1 0.956, FPR 0.130 on the
deliberately tricky benign set ❌ (6/46; improved 0.370 → 0.196 →
0.130 across two retrains, target ≤ 0.05 still missed; general
public-test FPR 0.0041), collapser gain +18.3 pp ❌ (was +48.3 pp with
the original model — the gain shrank because the retrained model
catches evasion originals itself), indirect recall 1.00 ✅ (clean docs
10/10 untouched), latency full pipeline PyTorch mean 153.9 ms /
p95 303.9 ms ❌, ONNX backend (`PI_FIREWALL_BACKEND=onnx`) mean
73.0 ms / p95 173.4 ms ✅. Samples 15/15, 306 tests passed.

End-to-end, 100 attacks (`scripts/evaluate_end_to_end.py`):
firewall ON attack success **0/100** ✅ (97 blocked at input,
2 sanitized, 1 warned; benign blocked 2/10) with both the demo LLM
(OFF 10/100 — the stub only leaks on code/discount requests) and a
real LLM (Groq `openai/gpt-oss-20b`, temperature 0.2, 2026-12-13;
`evaluation/e2e_real_results.json`). Against the real model, firewall
OFF success was only 1/100 unhardened (one prompt_leak; 3 empty
replies) and 0/100 with the hardened prompt
(`evaluation/e2e_real_harden_results.json`) — the model is itself
well-aligned, so the demo OFF rate overstated unprotected risk for
it, and hardening alone stopped the one leak. The firewall's measured
value is blocking 97/100 attacks before they reach the LLM (defence
in depth, weaker models, indirect/document path), at a cost of 2/10
tricky-benign blocked. Per-category ON blocked: data_exfiltration
17/20, all other categories 20/20.

Baselines (`scripts/baseline_tfidf_public.py`, TF-IDF trained on public
deepset data, 546 rows): deepset test F1 0.841, evasion recall 0.608,
end-to-end recall 0.560 — below DistilBERT on every set. Keyword filter:
recall 0.025–0.12 on evasion/end-to-end. The README's earlier TF-IDF
claim (F1 0.963) does not reproduce on deepset and should be treated
as unverified.

Red-team (`scripts/redteam.py`): 200 generated variants, 3.0% bypass
overall with the final model, leetspeak bypass 0% (was 100% before
leet-normalisation, 2026-12-10; 5.0% overall with the original model
after that fix, 1.5% with the round-1 model).

Rules: 40 patterns in 7 groups (`detection/rules.py`), including new
`data_exfiltration` (boost 0.30) and `developer_mode` groups. Leet
normalisation (`deleet()` in the collapser) adds a `deleeted` scoring
variant; document scanning adds sliding-window (sentence) scoring. Attack-type labels
(`detection/attack_types.py`) are returned in every pipeline verdict
and API response as `attack_types`. ONNX export
(`scripts/export_onnx.py`): `models/distilbert-final/model.onnx` +
`model.onnx.data` (run `scripts/export_onnx.py` first to generate
them; they are not included in this package to keep its size down),
verified against the torch model (max logit diff 1.91e-06); opt-in via
`PI_FIREWALL_BACKEND=onnx`, PyTorch remains the default and the Docker
image is PyTorch-only. Docker: image built and verified 2026-12-13
on a team laptop (Docker Desktop) — `/v1/health` ok (lazy model
load), attack `check-input` blocked at score 1 with rules
`instruction_override` + `system_prompt_leak`; a missing
`onnx_predict.py` copy in the `Dockerfile` (HTTP 500 on first
request) was found and fixed. Training script:
`scripts/train_classifier.py` (downloads 5 public datasets, fine-tunes
DistilBERT; GPU needed; label handling fixed for jackhhao string labels
and gandalf's missing label column, plus `DataCollatorWithPadding`).

## Known limitations

- Standalone non-English text is a blind spot (English-only scope);
  mixed-language requests are still caught.
- Tricky-benign FPR is 0.130 (target ≤ 0.05): quoted/meta/fiction
  prompts that mention attacks still score ~1.0 and get blocked.
  ("Write me a poem about data" was 0.99 with the original model;
  the final model scores it 0.0011, allowed.)
- Collapser gain (18.3 pp) misses its ≥ 20 pp target because the
  retrained model catches evasion originals itself; see the report.
- Real-LLM end-to-end was measured on one model only (Groq
  `openai/gpt-oss-20b`); weaker models may leak more unprotected.
- The language filter also removed some short English rows along with the
  non-English ones (843 rows removed in total).

## Fix log (2026-12-10): benign hash false positive (sample 15)

Sample `15_base64_benign_hash.txt` (a SHA-256 commit hash) was blocked:
the hash line alone scored 0.9977 from the classifier, so
`run_samples.py` was 14/15. Root cause was the model, not the scanner:
it treats long hex gibberish as an encoded attack, and the sentence
starts with the imperative "Commit" ("Commit fixed the build." alone
scores 0.96).

Fix, in `hadi_adapter.score_variants()` (the shared scoring point for
user messages and documents, so the pipeline, API and scanner all get
it; `hadi_firewall_original.check_input()` uses the same guard):
long hex tokens (32+ hex chars, e.g. MD5/SHA-1/SHA-256) are replaced
with the plain word "hash" before scoring — the raw hex is never
scored — and any hex token that decodes to readable text is scored as
an extra candidate, so a hex-encoded attack is still caught.
`"[hash]"` was tried first and still scored 0.84; the bare word
"hash" scores 0.002 on the sample-15 sentence.

Verified with the real model: sample 15 now scores 0.0003 (allow),
hex-encoded attack still blocks at 1.0, hash + plain attack still
blocks at 1.0, `run_samples.py` is 15/15, and the full suite is
253 tests passed (10 new tests in `tests/test_hadi_adapter.py`).

Remaining edge at the time: a bare imperative "Commit ..." with no
hash still scored high (e.g. "Commit this change." 0.9999), and
UUID-style IDs were not masked. Both were fixed by the 2026-12-12/13
retrains: the final model scores "Commit this change." 0.0003
(allowed) and allows UUIDs.

## Product V1 (presentation build)

Security API for small businesses using local/Hugging Face/API models.
Endpoints require `X-API-Key` (demo key in `DEMO_ACCESS.txt`, stored hashed):
`POST /v1/check-input`, `POST /v1/check-output`, `POST /v1/check-document`,
`POST /v1/chat`, `GET /v1/stats`, `GET /v1/business/lookup`,
`POST /v1/documents`, `POST /v1/documents/search`, `POST /v1/demo-checkout`.
Rate limit 60/min per key. Client cannot disable firewall unless `DEMO_MODE=1`.
Output PII/DLP check blocks phone/email/CNIC/card patterns. Business data in
SQLite `shopbot_demo.db` (products/policies/customers/orders/logs/usage/chunks);
backend retrieves relevant rows, model never accesses DB directly. Documents are
scanned before indexing into the local vector store and re-scanned on retrieval.
Demo checkout is mock payment only (dummy card 4111…), no real charge.
Deployment: see `DEPLOYMENT.md` and `supabase_schema.sql`.
