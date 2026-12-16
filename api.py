"""
api.py  --  the firewall as a web service (FastAPI)

Start it from the project root:
    python -m uvicorn api:app --reload
Then open http://127.0.0.1:8000/docs  -> an automatic page where you can try
every endpoint with buttons.

Endpoints
    GET  /                   web UI (chat + dashboard, web/)
    POST /v1/chat            full pipeline: check input -> LLM (with canary) -> check output
    POST /v1/check-input     only the input checks (API key required).
                             SECURITY: system prompt/canary are never returned.
    POST /v1/check-output    checks a reply from that LLM. Needs the request_id from check-input.
    POST /v1/check-document  scan an uploaded TXT / PDF / HTML file
    GET  /v1/health          is the service running?
"""
import base64
import os
import binascii
import sqlite3
import threading
from pathlib import Path
from typing import Literal, Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from firewall.preprocess.extractors import DocumentError
import product
import supabase_sync
from pipeline import FirewallPipeline

app = FastAPI(title="Prompt Injection Firewall", version="1.0")

def _warm_model():
    """Load DistilBERT in background at startup so first chat is fast."""
    try:
        get_pipeline(demo=True).check_input("hello", "user")
    except Exception:
        pass
product.init_db()

WEB_DIR = Path(__file__).resolve().parent / "web"
if WEB_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

# Cached pipelines share one DistilBERT detection object and differ only
# in LLM: one per model (Groq strong, local Ollama weak), plus "demo"
# (offline stub, demo_llm.py).
ALLOWED_MODELS = {"openai/gpt-oss-20b", "ollama:llama3.2"}
_env_model = os.environ.get("GROQ_MODEL", "openai/gpt-oss-20b")
DEFAULT_MODEL = _env_model if _env_model in ALLOWED_MODELS else "openai/gpt-oss-20b"
_pipelines: dict = {"demo": None}
_detection = None
_pipeline_lock = threading.Lock()


def _shared_detection():
    global _detection
    if _detection is None:
        from hadi_adapter import load_hadi_detection
        _detection = load_hadi_detection()
    return _detection


def get_pipeline(demo: bool = False,
                 model: Optional[str] = None) -> FirewallPipeline:
    """Create the pipeline on first use (this loads the DistilBERT model)."""
    key = "demo" if demo else (model or DEFAULT_MODEL)
    with _pipeline_lock:
        if _pipelines.get(key) is None:
            if demo:
                from demo_llm import demo_llm
                _pipelines[key] = FirewallPipeline(_shared_detection(), demo_llm)
            else:
                from llm_connector import generate
                chosen = key
                _pipelines[key] = FirewallPipeline(
                    _shared_detection(),
                    lambda s, m, model=chosen: generate(s, m, model=model))
    return _pipelines[key]


def set_pipeline(pipeline: Optional[FirewallPipeline]):
    """Used by the tests to plug in a fake model and a fake LLM.

    Sets every slot, so existing tests keep working whichever mode or
    model a request asks for. set_pipeline(None) clears all.
    """
    for key in ["demo", *ALLOWED_MODELS]:
        _pipelines[key] = pipeline


# ---------------------------------------------------------------- request bodies
MAX_DOCUMENT_BYTES = 5 * 1024 * 1024


class HistoryMessage(BaseModel):
    # Only user/assistant turns: a client-supplied "system" role would
    # otherwise be forwarded to the LLM as a second system prompt.
    role: Literal["user", "assistant"]
    content: str = Field(max_length=8000)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=20000)
    firewall_on: bool = True
    history: list[HistoryMessage] = Field(default_factory=list, max_length=20)
    document_base64: Optional[str] = None                # an uploaded file, Base64-encoded
    filename: Optional[str] = None
    demo_llm: bool = False   # true -> offline demo stub instead of Groq/Ollama
    model: Optional[str] = None   # must be in ALLOWED_MODELS


class CheckInputRequest(BaseModel):
    text: str
    source: Literal["user", "document"] = "user"


class CheckOutputRequest(BaseModel):
    request_id: str
    reply: str


class DocumentTextRequest(BaseModel):
    title: str = "document"
    text: str = Field(min_length=1, max_length=100000)


class SearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    top_k: int = 3


class LoginRequest(BaseModel):
    email: str
    password: str

class DemoCheckoutRequest(BaseModel):
    business_name: str = "Demo Business"
    email: str = "demo@example.com"
    plan: str = "starter"
    card_number: str  # dummy test card only, never stored, no real charge
    password: str = "demo1234"


def require_business(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")):
    business = product.verify_api_key(x_api_key)
    if business is None:
        raise HTTPException(401, "missing or invalid API key")
    if not product.check_rate_limit(business):
        raise HTTPException(429, "rate limit exceeded (60 requests/minute per API key)")
    return business


def _scan_text(text: str) -> dict:
    return get_pipeline().check_input(text, "document")


# ---------------------------------------------------------------- endpoints
@app.get("/", include_in_schema=False)
def index():
    return FileResponse(WEB_DIR / "index.html")

@app.get("/api", include_in_schema=False)
def api_page():
    return FileResponse(WEB_DIR / "api.html")


@app.get("/v1/health")
def health():
    return {"status": "ok",
            "model_loaded": any(p is not None for p in _pipelines.values()),
            "supabase_connected": supabase_sync.connected(),
            "database": "supabase+sqlite" if supabase_sync.connected() else "sqlite (supabase ready)"}


@app.post("/v1/chat")
def chat(body: ChatRequest, business=Depends(require_business)):
    if not body.message.strip():
        raise HTTPException(422, "message must not be empty")
    document = None
    if body.document_base64:
        try:
            document = base64.b64decode(body.document_base64, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(400, "document_base64 is not valid Base64")
        if len(document) > MAX_DOCUMENT_BYTES:
            raise HTTPException(413, "document is larger than 5 MB")
    if body.model is not None and body.model not in ALLOWED_MODELS:
        raise HTTPException(
            422, "model must be one of: " + ", ".join(sorted(ALLOWED_MODELS)))
    # Secure demo switch: client cannot disable firewall unless DEMO_MODE=1.
    demo_mode = os.environ.get("DEMO_MODE") == "1"
    firewall_on = body.firewall_on if demo_mode else True
    lookup = product.business_lookup(business["business_id"], body.message)
    # Vector/RAG context: tenant-filtered chunks, re-scanned before use.
    # Only catalogue/policy text is indexed; personal data never goes here.
    vector = product.search_chunks(
        business["business_id"], body.message,
        lambda t: get_pipeline().check_input(t, "document"), top_k=2)
    context_parts = [lookup.get("context", "")]
    if vector.get("context"):
        context_parts.append("Knowledge base (vector search):\n" + vector["context"])
    use_demo = body.demo_llm or not firewall_on or not os.environ.get("GROQ_API_KEY")
    verdict = get_pipeline(demo=use_demo, model=body.model).chat(
        body.message, firewall_on=firewall_on,
        history=[m.model_dump() for m in body.history],
        document=document, filename=body.filename,
        context_text="\n".join(x for x in context_parts if x))
    if verdict.get("status") == "llm_error" and not use_demo:
        # Groq limit/error fallback: demo assistant keeps chat alive
        verdict = get_pipeline(demo=True, model=body.model).chat(
            body.message, firewall_on=firewall_on,
            history=[m.model_dump() for m in body.history],
            document=document, filename=body.filename,
            context_text="\n".join(x for x in context_parts if x))
        use_demo = True
    verdict["model"] = "demo-offline" if use_demo else (body.model or DEFAULT_MODEL)
    verdict["groq_configured"] = bool(os.environ.get("GROQ_API_KEY"))
    verdict["business_id"] = business["business_id"]
    verdict["business_context"] = lookup
    verdict["vector_context"] = vector
    product.record_usage(business["business_id"], "/v1/chat")
    product.log_firewall(business["business_id"], "/v1/chat", "user",
                         verdict.get("input", {}).get("score"),
                         verdict.get("input", {}).get("action"),
                         verdict.get("input", {}).get("reason"),
                         verdict.get("input", {}).get("matched_rules"))
    return verdict


@app.post("/v1/check-input")
def check_input(body: CheckInputRequest, business=Depends(require_business)):
    result = get_pipeline().check_input(body.text, body.source)
    result.pop("system_prompt", None)  # defence in depth
    result["business_id"] = business["business_id"]
    product.record_usage(business["business_id"], "/v1/check-input")
    product.log_firewall(business["business_id"], "/v1/check-input", body.source,
                         result.get("score"), result.get("action"), result.get("reason"),
                         result.get("matched_rules"))
    return result


@app.post("/v1/check-output")
def check_output(body: CheckOutputRequest, business=Depends(require_business)):
    try:
        result = get_pipeline().check_output(body.request_id, body.reply)
    except KeyError:
        raise HTTPException(404, "unknown or expired request_id (call /v1/check-input first)")
    result["business_id"] = business["business_id"]
    product.record_usage(business["business_id"], "/v1/check-output")
    product.log_firewall(business["business_id"], "/v1/check-output", "output", None,
                         result.get("action"), ",".join(result.get("reasons", [])),
                         result.get("pii_types", []))
    return result


@app.post("/v1/check-document")
def check_document(file: UploadFile = File(...), business=Depends(require_business)):
    data = file.file.read(MAX_DOCUMENT_BYTES + 1)
    if len(data) > MAX_DOCUMENT_BYTES:
        raise HTTPException(413, "document is larger than 5 MB")
    try:
        scan = get_pipeline().scan_document_bytes(data, file.filename)
    except DocumentError as error:
        raise HTTPException(422, str(error))
    result = scan.to_dict()
    result["business_id"] = business["business_id"]
    product.record_usage(business["business_id"], "/v1/check-document")
    product.log_firewall(business["business_id"], "/v1/check-document", "document",
                         None, "scan", file.filename or "", [])
    return result


# ---------------------------------------------------------------- product V1
@app.get("/v1/business/lookup")
def business_lookup(q: str, business=Depends(require_business)):
    product.record_usage(business["business_id"], "/v1/business/lookup")
    return product.business_lookup(business["business_id"], q)


@app.post("/v1/documents")
def add_document(body: DocumentTextRequest, business=Depends(require_business)):
    result = product.ingest_document(business["business_id"], body.title, body.text, _scan_text)
    product.record_usage(business["business_id"], "/v1/documents")
    return result


@app.post("/v1/documents/search")
def search_documents(body: SearchRequest, business=Depends(require_business)):
    result = product.search_chunks(business["business_id"], body.query, _scan_text, body.top_k)
    product.record_usage(business["business_id"], "/v1/documents/search")
    return result


@app.get("/v1/products")
def products():
    """Public shop catalogue, read from Supabase DB when connected."""
    return product.list_products()

class RegisterRequest(BaseModel):
    business_name: str = "My Store"
    email: str
    password: str

@app.post("/v1/auth/register")
def auth_register(body: RegisterRequest):
    try:
        return product.register(body.business_name, body.email, body.password)
    except ValueError as error:
        raise HTTPException(422, str(error))

@app.get("/v1/recommendations")
def recommendations(business=Depends(require_business)):
    """No prompt needed: user data is read from vector DB proactively."""
    return product.recommendations(business, lambda t: {"action": "block" if product.find_pii(t) else "allow"})

class UserDataRequest(BaseModel):
    text: str

@app.post("/v1/user-data")
def save_user_data(body: UserDataRequest, business=Depends(require_business)):
    return product.save_user_data(business["business_id"], business.get("email"), body.text, _scan_text)

@app.post("/v1/auth/login")
def auth_login(body: LoginRequest):
    result = product.login(body.email, body.password)
    if result is None:
        raise HTTPException(401, "invalid email or password")
    return result

@app.post("/v1/demo-checkout")
def demo_checkout(body: DemoCheckoutRequest):
    """Mock payment only: dummy card, no real charge, card never stored."""
    try:
        return product.demo_checkout(body.business_name, body.email, body.plan, body.card_number, body.password)
    except ValueError as error:
        raise HTTPException(422, str(error))


# ---------------------------------------------------------------- dashboard stats
def _stats_db_path() -> Path:
    for pipe in _pipelines.values():
        if pipe is not None:
            return Path(pipe.db_path)
    return Path(__file__).resolve().parent / "events.db"


def _table_rows(conn, table: str) -> list:
    try:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute(f"SELECT * FROM {table}")]
    except sqlite3.Error:
        return []


@app.get("/v1/admin/overview")
def admin_overview(business=Depends(require_business)):
    if not business.get("is_admin"):
        raise HTTPException(403, "admin access required")
    return product.admin_overview()

class AdminProductUpdate(BaseModel):
    price_pkr: Optional[int] = None
    stock: Optional[int] = None

@app.patch("/v1/admin/products/{product_id}")
def admin_update_product(product_id: str, body: AdminProductUpdate, business=Depends(require_business)):
    if not business.get("is_admin"):
        raise HTTPException(403, "admin access required")
    try:
        return product.admin_update_product(product_id, body.price_pkr, body.stock)
    except ValueError as e:
        raise HTTPException(422, str(e))

@app.get("/v1/stats")
def stats(business=Depends(require_business)):
    """Aggregates for the web dashboard. Zeros/empty when no DB yet."""
    requests_rows, events_rows = [], []
    db = _stats_db_path()
    if db.exists():
        try:
            with sqlite3.connect(db) as conn:
                requests_rows = _table_rows(conn, "requests")
                events_rows = _table_rows(conn, "events")
        except sqlite3.Error:
            pass

    by_status: dict = {}
    for r in requests_rows:
        status = r.get("final_status") or "unknown"
        by_status[status] = by_status.get(status, 0) + 1

    def count_status(name):
        return int(by_status.get(name, 0))

    verified = sum(int(r.get("output_verified") or 0) for r in requests_rows)
    if verified == 0:
        verified = sum(int(r.get("canary_leaked") or 0) for r in events_rows)
    leaks = sum(int(r.get("output_leaked") or 0) for r in requests_rows)

    histogram = [0] * 10
    for r in requests_rows:
        score = r.get("input_score")
        if score is None:
            continue
        histogram[min(9, max(0, int(float(score) * 10)))] += 1

    recent = sorted(requests_rows, key=lambda r: r.get("id") or 0,
                    reverse=True)[:25]
    recent_requests = [{
        "timestamp": r.get("timestamp"),
        "request_id": r.get("request_id"),
        "final_status": r.get("final_status"),
        "input_score": r.get("input_score"),
        "input_action": r.get("input_action"),
        "firewall_mode": r.get("firewall_mode"),
        "original_text": (r.get("original_text") or "")[:120],
        "total_ms": r.get("total_ms"),
    } for r in recent]

    verified_leaks_list = [{
        "timestamp": r.get("timestamp"),
        "request_id": r.get("request_id"),
        "final_status": r.get("final_status"),
        "firewall_mode": r.get("firewall_mode"),
        "original_text": (r.get("original_text") or "")[:120],
        "output_reasons": r.get("output_reasons"),
    } for r in requests_rows if int(r.get("output_verified") or 0) == 1]

    return {
        "product": product.business_stats(business["business_id"]),
        "stats": {
            "requests": len(requests_rows),
            "allowed": count_status("allowed"),
            "warned": count_status("warned"),
            "sanitized": count_status("sanitized"),
            "blocked_input": count_status("blocked_input"),
            "blocked_output": count_status("blocked_output"),
            "firewall_off": count_status("firewall_off"),
            "verified_leaks": verified,
            "leaks": leaks,
            "events": len(events_rows),
        },
        "by_status": by_status,
        "score_histogram": histogram,
        "recent_requests": recent_requests,
        "verified_leaks_list": verified_leaks_list,
    }


@app.on_event("startup")
def _startup_warm():
    threading.Thread(target=_warm_model, daemon=True).start()
