# Deployment — Product V1

## What goes where
- **Code → GitHub.** `.gitignore` excludes `models/`, `*.safetensors`, `.env`, DB files.
  Model is 256 MB; GitHub rejects single files over 100 MB, so never commit it.
- **Model → Hugging Face Hub.** Create a model repo, upload `config.json`,
  `tokenizer.json`, `tokenizer_config.json`, `model.safetensors`.
- **Backend → Render or Railway (Docker).** Use this repo's Dockerfile.
  Set env vars below. Backend downloads model at startup from HF.
- **Frontend → Vercel.** Deploy `web/` as static site, or serve UI from FastAPI at `/`.
  If separate, point API calls to backend URL and enable CORS for that origin.
- **Database → Supabase PostgreSQL + pgvector.** Run `supabase_schema.sql`.
  Local demo uses SQLite `shopbot_demo.db`; production swaps connection to Supabase.

## Environment variables (never commit real values)
- `MODEL_HF_REPO` — e.g. `your-name/prompt-injection-firewall-distilbert`
- `HF_TOKEN` — only if HF repo is private
- `GROQ_API_KEY` — only for real-LLM chat; firewall checks work without it
- `DEMO_MODE=1` — enables firewall ON/OFF comparison demo. Leave unset in production.
- `RATE_LIMIT_PER_MIN=60`
- `BUSINESS_DB_PATH` — optional SQLite path for local/demo
- `DATABASE_URL` — Supabase Postgres connection string for production adapter

## Local run
```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
python -m uvicorn api:app --host 127.0.0.1 --port 8000
```
Open http://127.0.0.1:8000/ — demo API key in `DEMO_ACCESS.txt`.
Demo checkout is mock payment only (dummy card 4111…), no real charge, card never stored.

## Docker
```bash
docker build -t pi-firewall .
docker run -p 8000:8000 -e MODEL_HF_REPO=your-name/your-model pi-firewall
```
If `models/distilbert-final` exists locally it is copied only when present in build
context; `.dockerignore`/`.gitignore` keep it out of Git. For hosted deploys prefer
HF download at startup so the image stays light.

## Production hardening still required
Rotate demo key, real auth/signup, Redis rate limiting, RLS policies in Supabase,
privacy/data-retention policy, monitoring/alerts, real payment provider, backups.
