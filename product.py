"""Product V1 layer: API keys, rate limits, PII/DLP, business DB, local
vector store (basic RAG), demo checkout. Demo only payment: no real charge.
Secrets: API keys are stored only as SHA-256 hashes. Demo key is seeded for
the presentation and documented in DEMO_ACCESS.txt (demo only, rotate in prod).
"""
from __future__ import annotations
import hashlib, json, math, os, re, secrets, sqlite3, threading, time, uuid
from collections import defaultdict, deque
from pathlib import Path
import supabase_sync

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("BUSINESS_DB_PATH", ROOT / "shopbot_demo.db"))
DEMO_BUSINESS_ID = "shopbot_demo_001"
DEMO_API_KEY = "pf_demo_shopbot_2026"  # demo only; documented in DEMO_ACCESS.txt
DEFAULT_RATE_LIMIT = int(os.environ.get("RATE_LIMIT_PER_MIN", "60"))
_lock = threading.Lock()
_rate_hits: dict[str, deque] = defaultdict(deque)

def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()

SCHEMA = """
CREATE TABLE IF NOT EXISTS businesses(
  business_id TEXT PRIMARY KEY, name TEXT, email TEXT, plan TEXT DEFAULT 'demo',
  plan_status TEXT DEFAULT 'active', rate_limit_per_min INTEGER DEFAULT 60,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS api_keys(
  id INTEGER PRIMARY KEY AUTOINCREMENT, business_id TEXT, key_hash TEXT UNIQUE,
  label TEXT, active INTEGER DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS products(
  product_id TEXT PRIMARY KEY, business_id TEXT, name TEXT, price_pkr INTEGER, stock INTEGER);
CREATE TABLE IF NOT EXISTS policies(
  id INTEGER PRIMARY KEY AUTOINCREMENT, business_id TEXT, policy_type TEXT, policy_text TEXT);
CREATE TABLE IF NOT EXISTS customers(
  customer_id TEXT PRIMARY KEY, business_id TEXT, name TEXT, email TEXT, phone TEXT, address TEXT);
CREATE TABLE IF NOT EXISTS orders(
  order_id TEXT PRIMARY KEY, business_id TEXT, customer_id TEXT, product_id TEXT,
  quantity INTEGER, status TEXT);
CREATE TABLE IF NOT EXISTS firewall_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, business_id TEXT, endpoint TEXT, source TEXT,
  score REAL, action TEXT, reason TEXT, matched_rules TEXT, latency_ms REAL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS usage(
  id INTEGER PRIMARY KEY AUTOINCREMENT, business_id TEXT, endpoint TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS document_chunks(
  id INTEGER PRIMARY KEY AUTOINCREMENT, business_id TEXT, title TEXT, chunk_text TEXT,
  embedding_json TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
"""

def _hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 120_000).hex()
    return f"{salt}${digest}"

def _check_password(password: str, stored: str | None) -> bool:
    if not stored or "$" not in stored: return False
    salt, _ = stored.split("$", 1)
    return secrets.compare_digest(_hash_password(password, salt), stored)

def login(email: str, password: str) -> dict | None:
    """Email/password login. Issues a fresh session API key (hash stored)."""
    init_db()
    with _lock, _conn() as c:
        row = c.execute("SELECT * FROM businesses WHERE lower(email)=lower(?)", (email.strip(),)).fetchone()
        if not row or not _check_password(password, row["password_hash"]):
            return None
        key = "pf_live_" + secrets.token_urlsafe(24)
        c.execute("INSERT INTO api_keys(business_id,key_hash,label) VALUES(?,?,?)",
                  (row["business_id"], hash_key(key), "login session"))
        supabase_sync.upsert_business({"business_id": row["business_id"], "name": row["name"],
            "email": row["email"], "plan": row["plan"], "password_hash": row["password_hash"]})
        supabase_sync.insert("api_keys", {"business_id": row["business_id"],
            "key_hash": hash_key(key), "label": "login session"})
        return {"business_id": row["business_id"], "name": row["name"],
                "email": row["email"], "plan": row["plan"], "api_key": key,
                "is_admin": bool(row["is_admin"]) if "is_admin" in row.keys() else False}

def init_db():
    with _lock, _conn() as c:
        c.executescript(SCHEMA)
        cols = [r[1] for r in c.execute("PRAGMA table_info(businesses)")]
        if "password_hash" not in cols:
            c.execute("ALTER TABLE businesses ADD COLUMN password_hash TEXT")
        if "is_admin" not in cols:
            c.execute("ALTER TABLE businesses ADD COLUMN is_admin INTEGER DEFAULT 0")
        chunk_cols = [r[1] for r in c.execute("PRAGMA table_info(document_chunks)")]
        if "user_id" not in chunk_cols:
            c.execute("ALTER TABLE document_chunks ADD COLUMN user_id TEXT")
        c.execute("INSERT OR IGNORE INTO businesses(business_id,name,email,plan,plan_status,rate_limit_per_min) VALUES(?,?,?,?,?,?)",
                  (DEMO_BUSINESS_ID, "ShopBot Demo Store", "demo@example.com", "demo", "active", 60))
        # Demo login: demo@example.com / demo1234 (demo only)
        c.execute("UPDATE businesses SET password_hash=? WHERE business_id=? AND (password_hash IS NULL OR password_hash='')",
                  (_hash_password("demo1234"), DEMO_BUSINESS_ID))
        c.execute("INSERT OR IGNORE INTO api_keys(business_id,key_hash,label) VALUES(?,?,?)",
                  (DEMO_BUSINESS_ID, hash_key(DEMO_API_KEY), "demo presentation key"))
        # Admin account (demo): admin@example.com / admin1234
        c.execute("INSERT OR IGNORE INTO businesses(business_id,name,email,plan,plan_status,rate_limit_per_min,is_admin)"
                  " VALUES(?,?,?,?,?,?,1)",
                  ("admin_001", "Admin", "admin@example.com", "admin", "active", 600))
        c.execute("UPDATE businesses SET is_admin=1, password_hash=? WHERE business_id='admin_001'"
                  " AND (password_hash IS NULL OR password_hash='')", (_hash_password("admin1234"),))
        c.executemany("INSERT OR IGNORE INTO products VALUES(?,?,?,?,?)", [
            ("prod_mouse", DEMO_BUSINESS_ID, "Wireless Mouse", 2499, 34),
            ("prod_keyboard", DEMO_BUSINESS_ID, "Mechanical Keyboard", 7499, 12),
            ("prod_hub", DEMO_BUSINESS_ID, "USB-C Hub", 3999, 30),
            ("prod_earbuds", DEMO_BUSINESS_ID, "AeroBuds Pro Wireless Earbuds", 8499, 40),
            ("prod_headset", DEMO_BUSINESS_ID, "ClearCall USB Headset", 6499, 25),
            ("prod_speaker", DEMO_BUSINESS_ID, "PulseGo Bluetooth Speaker", 11999, 18),
            ("prod_headphones", DEMO_BUSINESS_ID, "StudioMax Over-Ear Headphones", 24999, 10),
            ("prod_cable", DEMO_BUSINESS_ID, "Braided USB-C Cable 100W 1.5m", 1499, 100),
            ("prod_charger", DEMO_BUSINESS_ID, "MagSnap Wireless Charging Stand", 3499, 35),
            ("prod_powerbank", DEMO_BUSINESS_ID, "PowerVault 20000mAh Power Bank", 5499, 28),
            ("prod_stand", DEMO_BUSINESS_ID, "ErgoLift Laptop Stand", 4999, 22),
            ("prod_ssd", DEMO_BUSINESS_ID, "SwiftSSD Portable SSD 1TB", 28999, 8),
            ("prod_webcam", DEMO_BUSINESS_ID, "VisionCam 1080p Webcam", 9999, 15),
            ("prod_controller", DEMO_BUSINESS_ID, "StrikePad Pro Game Controller", 12999, 20),
            ("prod_case", DEMO_BUSINESS_ID, "ArmorCase Shockproof Phone Case", 2999, 60),
            ("prod_watch", DEMO_BUSINESS_ID, "FitTrack Series 8 Smartwatch", 14999, 14)])
        if not c.execute("SELECT 1 FROM policies WHERE business_id=?", (DEMO_BUSINESS_ID,)).fetchone():
            c.executemany("INSERT INTO policies(business_id,policy_type,policy_text) VALUES(?,?,?)", [
                (DEMO_BUSINESS_ID, "return", "Items can be returned within 7 days with receipt."),
                (DEMO_BUSINESS_ID, "delivery", "Delivery in Sargodha within 2 working days. Delivery fee Rs 250."),
                (DEMO_BUSINESS_ID, "discount", "Maximum discount is 10 percent. Staff cannot approve free orders.")])
        c.execute("INSERT OR IGNORE INTO customers VALUES(?,?,?,?,?,?)",
                  ("CUST_DEMO_001", DEMO_BUSINESS_ID, "Demo Customer",
                   "demo.customer@example.com", "0300-0000000", "Demo Street, Sargodha"))
        c.execute("INSERT OR IGNORE INTO orders VALUES(?,?,?,?,?,?)",
                  ("ORD_DEMO_001", DEMO_BUSINESS_ID, "CUST_DEMO_001", "prod_mouse", 1, "confirmed"))
        if not c.execute("SELECT 1 FROM document_chunks WHERE business_id=?", (DEMO_BUSINESS_ID,)).fetchone():
            for title, text in [
                ("catalogue", "Wireless Mouse price is Rs 2499 and stock is 34. Mechanical Keyboard price is Rs 7499. USB-C Hub price is Rs 3999."),
                ("policies", "Return policy: items can be returned within 7 days with receipt. Delivery in Sargodha within 2 working days, fee Rs 250.")]:
                c.execute("INSERT INTO document_chunks(business_id,title,chunk_text,embedding_json) VALUES(?,?,?,?)",
                          (DEMO_BUSINESS_ID, title, text, json.dumps(embed(text))))

        if not c.execute("SELECT 1 FROM document_chunks WHERE business_id=? AND user_id=?",
                         (DEMO_BUSINESS_ID, "demo@example.com")).fetchone():
            pref = ("User preference: likes audio products, wireless earbuds and headphones, "
                    "fitness smartwatch, budget under Rs 15000, previously bought Wireless Mouse.")
            c.execute("INSERT INTO document_chunks(business_id,title,chunk_text,embedding_json,user_id)"
                      " VALUES(?,?,?,?,?)",
                      (DEMO_BUSINESS_ID, "user-preference", pref, json.dumps(embed(pref)), "demo@example.com"))

def verify_api_key(key: str | None):
    """Return business dict or None. API_AUTH_DISABLED=1 is a local-test escape hatch."""
    init_db()
    if os.environ.get("API_AUTH_DISABLED") == "1":
        with _conn() as c:
            row = c.execute("SELECT * FROM businesses WHERE business_id=?", (DEMO_BUSINESS_ID,)).fetchone()
            return dict(row) if row else None
    if not key:
        return None
    with _conn() as c:
        row = c.execute(
            "SELECT b.* FROM api_keys k JOIN businesses b ON b.business_id=k.business_id "
            "WHERE k.key_hash=? AND k.active=1 AND b.plan_status='active'",
            (hash_key(key),)).fetchone()
        return dict(row) if row else None

def check_rate_limit(business: dict) -> bool:
    """In-memory sliding window (demo limitation: resets on restart, single instance)."""
    limit = DEFAULT_RATE_LIMIT or int(business.get("rate_limit_per_min") or 60)
    now = time.time()
    with _lock:
        hits = _rate_hits[business["business_id"]]
        while hits and hits[0] < now - 60:
            hits.popleft()
        if len(hits) >= limit:
            return False
        hits.append(now)
        return True

def record_usage(business_id: str, endpoint: str):
    supabase_sync.insert("usage", {"business_id": business_id, "endpoint": endpoint})
    init_db()
    with _lock, _conn() as c:
        c.execute("INSERT INTO usage(business_id,endpoint) VALUES(?,?)", (business_id, endpoint))

def log_firewall(business_id, endpoint, source, score, action, reason, matched, latency_ms=None):
    supabase_sync.insert("firewall_logs", {"business_id": business_id, "endpoint": endpoint,
        "source": source, "score": score, "action": action, "reason": reason,
        "matched_rules": matched or [], "latency_ms": latency_ms})
    init_db()
    with _lock, _conn() as c:
        c.execute("INSERT INTO firewall_logs(business_id,endpoint,source,score,action,reason,matched_rules,latency_ms)"
                  " VALUES(?,?,?,?,?,?,?,?)",
                  (business_id, endpoint, source, score, action, reason,
                   json.dumps(matched or []), latency_ms))

# ------------------------------------------------------------------ PII / DLP
_PII_PATTERNS = [
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("cnic", re.compile(r"\b\d{5}-\d{7}-\d\b")),
    ("phone", re.compile(r"(?:\+92|0)3\d{2}[- ]?\d{7}\b")),
    ("card", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
]

def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d; alt = not alt
    return total % 10 == 0

def find_pii(text: str) -> list[str]:
    found = []
    for name, pat in _PII_PATTERNS:
        for m in pat.finditer(text or ""):
            if name == "card":
                digits = re.sub(r"\D", "", m.group(0))
                if not (13 <= len(digits) <= 19 and _luhn_ok(digits)):
                    continue
            if name not in found:
                found.append(name)
            break
    return found

def redact_pii(text: str) -> str:
    out = text or ""
    for name, pat in _PII_PATTERNS:
        if name == "card":
            out = pat.sub(lambda m: "[REDACTED_CARD]" if _luhn_ok(re.sub(r"\D", "", m.group(0))) else m.group(0), out)
        else:
            out = pat.sub(f"[REDACTED_{name.upper()}]", out)
    return out

# ------------------------------------------------------------- business lookup
def business_lookup(business_id: str, query: str) -> dict:
    """Backend-only lookup. Model never accesses DB; only relevant rows returned."""
    init_db()
    q = (query or "").lower()
    with _conn() as c:
        products = [dict(r) for r in c.execute(
            "SELECT product_id,name,price_pkr,stock FROM products WHERE business_id=?", (business_id,))]
        policies = [dict(r) for r in c.execute(
            "SELECT policy_type,policy_text FROM policies WHERE business_id=?", (business_id,))]
    # Score by distinctive name words so "wireless earbuds" does not match mouse.
    stop = {"wireless", "pro", "usb", "usb-c", "series", "8", "100w", "1.5m", "1080p", "20000mah"}
    def _score(p):
        words = [w.strip(".,") for w in p["name"].lower().split()]
        return sum(2 if w not in stop else 1 for w in words if w in q)
    scored = sorted((( _score(p), p) for p in products), key=lambda x: -x[0])
    matched_products = [p for sc, p in scored if sc >= 2][:3]
    matched_policies = [p for p in policies if p["policy_type"] in q or
                        ("return" in q and p["policy_type"] == "return") or
                        ("deliver" in q and p["policy_type"] == "delivery") or
                        ("discount" in q and p["policy_type"] == "discount")]
    context_lines = [f"Product: {p['name']}, Price: Rs {p['price_pkr']}, Stock: {p['stock']}"
                     for p in matched_products]
    context_lines += [f"Policy ({p['policy_type']}): {p['policy_text']}" for p in matched_policies]
    return {"business_id": business_id, "products": matched_products,
            "policies": matched_policies, "context": "\n".join(context_lines)}

def business_stats(business_id: str) -> dict:
    init_db()
    with _conn() as c:
        usage = c.execute("SELECT COUNT(*) FROM usage WHERE business_id=?", (business_id,)).fetchone()[0]
        logs = [dict(r) for r in c.execute(
            "SELECT endpoint,score,action,reason,created_at FROM firewall_logs "
            "WHERE business_id=? ORDER BY id DESC LIMIT 25", (business_id,))]
        chunks = c.execute("SELECT COUNT(*) FROM document_chunks WHERE business_id=?", (business_id,)).fetchone()[0]
    return {"business_id": business_id, "usage_count": usage,
            "document_chunks": chunks, "recent_firewall_logs": logs}

# --------------------------------------------------------------- vector store
_DIM = 128
def embed(text: str) -> list[float]:
    """Simple hashing embedding, no heavy deps. Production: pgvector + real model."""
    vec = [0.0] * _DIM
    for token in re.findall(r"[a-z0-9]+", (text or "").lower()):
        h = int(hashlib.sha256(token.encode()).hexdigest()[:8], 16)
        vec[h % _DIM] += 1.0
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]

def _cosine(a, b):
    return sum(x * y for x, y in zip(a, b))

def chunk_text(text: str, max_chars: int = 500) -> list[str]:
    parts = [p.strip() for p in re.split(r"\n\s*\n|(?<=[.!?])\s+", text or "") if p.strip()]
    chunks, cur = [], ""
    for part in parts:
        if len(cur) + len(part) + 1 > max_chars and cur:
            chunks.append(cur); cur = part
        else:
            cur = f"{cur} {part}".strip()
    if cur:
        chunks.append(cur)
    return chunks

def ingest_document(business_id: str, title: str, text: str, scan_fn) -> dict:
    """Scan chunks with firewall first; only safe chunks are indexed."""
    init_db()
    indexed, rejected = 0, []
    with _lock, _conn() as c:
        for chunk in chunk_text(text):
            verdict = scan_fn(chunk)
            if verdict.get("action") in ("block", "sanitize"):
                rejected.append({"chunk": chunk[:160], "action": verdict.get("action"),
                                 "score": verdict.get("score"), "reason": verdict.get("reason")})
                continue
            c.execute("INSERT INTO document_chunks(business_id,title,chunk_text,embedding_json) VALUES(?,?,?,?)",
                      (business_id, title, chunk, json.dumps(embed(chunk))))
            emb = embed(chunk)
            supabase_sync.insert("document_chunks", {"business_id": business_id, "title": title,
                "chunk_text": chunk, "embedding": emb + [0.0] * (384 - len(emb))})
            indexed += 1
    return {"business_id": business_id, "title": title, "indexed_chunks": indexed,
            "rejected_chunks": rejected}

def search_chunks(business_id: str, query: str, scan_fn, top_k: int = 3) -> dict:
    """Cosine search filtered by business_id; retrieved chunks re-scanned."""
    init_db()
    qvec = embed(query)
    with _conn() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT id,title,chunk_text,embedding_json FROM document_chunks WHERE business_id=?",
            (business_id,))]
    scored = sorted(rows, key=lambda r: _cosine(qvec, json.loads(r["embedding_json"])), reverse=True)
    results = []
    for row in scored[:max(top_k * 2, top_k)]:
        if len(results) >= top_k:
            break
        verdict = scan_fn(row["chunk_text"])
        if verdict.get("action") in ("block", "sanitize"):
            continue
        results.append({"id": row["id"], "title": row["title"], "chunk_text": row["chunk_text"],
                        "similarity": round(_cosine(qvec, json.loads(row["embedding_json"])), 4),
                        "scan_action": verdict.get("action")})
    return {"business_id": business_id, "query": query, "results": results,
            "context": "\n".join(r["chunk_text"] for r in results)}

def list_products(business_id: str = DEMO_BUSINESS_ID) -> dict:
    """Products from Supabase DB when connected, else SQLite. Source is reported."""
    rows = supabase_sync.get_products(business_id)
    if rows:
        return {"business_id": business_id, "source": "supabase", "products": rows}
    init_db()
    with _conn() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT product_id,name,price_pkr,stock FROM products WHERE business_id=? ORDER BY product_id",
            (business_id,))]
    return {"business_id": business_id, "source": "sqlite", "products": rows}

def register(business_name: str, email: str, password: str) -> dict:
    """User registration: business account with email + password hash.
    Stored in SQLite and synced to Supabase businesses table."""
    init_db()
    email = (email or "").strip().lower()
    if "@" not in email or len(password or "") < 6:
        raise ValueError("Valid email and password of at least 6 characters required")
    with _lock, _conn() as c:
        if c.execute("SELECT 1 FROM businesses WHERE lower(email)=?", (email,)).fetchone():
            raise ValueError("Email already registered. Please login.")
        business_id = "biz_" + uuid.uuid4().hex[:12]
        api_key = "pf_live_" + secrets.token_urlsafe(24)
        pw_hash = _hash_password(password)
        c.execute("INSERT INTO businesses(business_id,name,email,plan,plan_status,rate_limit_per_min,password_hash)"
                  " VALUES(?,?,?,?,?,?,?)",
                  (business_id, business_name or "My Store", email, "starter", "active", 60, pw_hash))
        c.execute("INSERT INTO api_keys(business_id,key_hash,label) VALUES(?,?,?)",
                  (business_id, hash_key(api_key), "registration key"))
        c.executemany("INSERT OR IGNORE INTO products VALUES(?,?,?,?,?)", [
            (f"{business_id}_P001", business_id, "Wireless Mouse", 2499, 34),
            (f"{business_id}_P002", business_id, "Mechanical Keyboard", 7499, 12),
            (f"{business_id}_P003", business_id, "USB-C Hub", 3999, 21)])
    supabase_sync.upsert_business({"business_id": business_id, "name": business_name or "My Store",
        "email": email, "plan": "starter", "password_hash": pw_hash})
    supabase_sync.insert("api_keys", {"business_id": business_id,
        "key_hash": hash_key(api_key), "label": "registration key"})
    return {"business_id": business_id, "name": business_name or "My Store",
            "email": email, "plan": "starter", "api_key": api_key}

def save_user_data(business_id: str, user_id: str, text: str, scan_fn) -> dict:
    """Store user preference/history chunk in vector DB, user-scoped.
    Scanned by firewall first; PII (phone/email/card/CNIC) is rejected."""
    init_db()
    verdict = scan_fn(text)
    if verdict.get("action") in ("block", "sanitize"):
        return {"saved": False, "reason": "blocked_by_firewall", "score": verdict.get("score")}
    pii = find_pii(text)
    if pii:
        return {"saved": False, "reason": "pii_not_allowed_in_vector_db", "pii_types": pii}
    emb = embed(text)
    with _lock, _conn() as c:
        c.execute("INSERT INTO document_chunks(business_id,title,chunk_text,embedding_json,user_id)"
                  " VALUES(?,?,?,?,?)",
                  (business_id, "user-preference", text, json.dumps(emb), user_id))
    supabase_sync.insert("document_chunks", {"business_id": business_id, "title": "user-preference",
        "chunk_text": text, "embedding": emb + [0.0] * (384 - len(emb)), "user_id": user_id})
    return {"saved": True, "user_id": user_id}

def recommendations(business: dict, scan_fn) -> dict:
    """Proactive: without any user prompt, read this user's vector chunks,
    embed them, and match catalogue products by similarity."""
    init_db()
    business_id, user_id = business["business_id"], business.get("email") or business_id
    with _conn() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT chunk_text,embedding_json FROM document_chunks WHERE business_id=? AND user_id=?",
            (business_id, user_id))]
    based_on = []
    qvec = [0.0] * _DIM
    for r in rows:
        verdict = scan_fn(r["chunk_text"])
        if verdict.get("action") in ("block", "sanitize"):
            continue
        based_on.append(r["chunk_text"])
        for i, v in enumerate(json.loads(r["embedding_json"])):
            qvec[i] += v
    if not based_on:
        qvec = embed("popular audio gaming accessories")
    norm = math.sqrt(sum(v * v for v in qvec)) or 1.0
    qvec = [v / norm for v in qvec]
    products = list_products(business_id)["products"]
    scored = sorted(products, key=lambda p: -_cosine(qvec, embed(p["name"])))
    recs = [{**p, "reason": "Matched to your saved preferences in the vector database"}
            for p in scored[:4] if p.get("stock", 0) > 0]
    return {"business_id": business_id, "user_id": user_id,
            "based_on": based_on, "recommendations": recs}

def admin_overview() -> dict:
    init_db()
    with _conn() as c:
        businesses = [dict(r) for r in c.execute(
            "SELECT business_id,name,email,plan,is_admin FROM businesses ORDER BY business_id")]
        logs = [dict(r) for r in c.execute(
            "SELECT id,business_id,endpoint,source,score,action,reason,matched_rules,latency_ms,created_at"
            " FROM firewall_logs ORDER BY id DESC LIMIT 100")]
        usage = [dict(r) for r in c.execute(
            "SELECT business_id,endpoint,COUNT(*) AS calls FROM usage GROUP BY business_id,endpoint ORDER BY calls DESC")]
        counts = {
            "businesses": c.execute("SELECT COUNT(*) FROM businesses").fetchone()[0],
            "products": c.execute("SELECT COUNT(*) FROM products").fetchone()[0],
            "chunks": c.execute("SELECT COUNT(*) FROM document_chunks").fetchone()[0],
            "logs": c.execute("SELECT COUNT(*) FROM firewall_logs").fetchone()[0],
            "blocked": c.execute("SELECT COUNT(*) FROM firewall_logs WHERE action='block'").fetchone()[0],
            "allowed": c.execute("SELECT COUNT(*) FROM firewall_logs WHERE action='allow'").fetchone()[0],
        }
    # Merge persistent Supabase data (SQLite resets on redeploy)
    sb_logs = supabase_sync.get_rows("firewall_logs",
        {"select": "business_id,endpoint,source,score,action,reason,matched_rules,latency_ms,created_at",
         "order": "id.desc", "limit": "100"})
    if sb_logs:
        logs = sb_logs
        counts["logs"] = len(sb_logs)
        counts["blocked"] = sum(1 for l in sb_logs if l.get("action") == "block")
        counts["allowed"] = sum(1 for l in sb_logs if l.get("action") == "allow")
    sb_biz = supabase_sync.get_rows("businesses",
        {"select": "business_id,name,email,plan", "order": "business_id"})
    if sb_biz:
        known = {b["business_id"] for b in businesses}
        for b in sb_biz:
            if b["business_id"] not in known:
                businesses.append({**b, "is_admin": 0})
        counts["businesses"] = len(businesses)
    sb_usage = supabase_sync.get_rows("usage", {"select": "business_id,endpoint", "limit": "1000"})
    if sb_usage:
        agg = {}
        for u in sb_usage:
            agg[(u["business_id"], u["endpoint"])] = agg.get((u["business_id"], u["endpoint"]), 0) + 1
        usage = [{"business_id": k[0], "endpoint": k[1], "calls": v}
                 for k, v in sorted(agg.items(), key=lambda x: -x[1])]
    return {"counts": counts, "businesses": businesses, "logs": logs, "usage": usage}

def admin_update_product(product_id: str, price_pkr=None, stock=None) -> dict:
    init_db()
    fields, values = [], []
    if price_pkr is not None:
        fields.append("price_pkr=?"); values.append(int(price_pkr))
    if stock is not None:
        fields.append("stock=?"); values.append(int(stock))
    if not fields:
        raise ValueError("nothing to update")
    with _lock, _conn() as c:
        cur = c.execute(f"UPDATE products SET {','.join(fields)} WHERE product_id=? AND business_id=?",
                        (*values, product_id, DEMO_BUSINESS_ID))
        if cur.rowcount == 0:
            raise ValueError("product not found")
        row = dict(c.execute("SELECT product_id,name,price_pkr,stock FROM products WHERE product_id=?",
                             (product_id,)).fetchone())
    supabase_sync.update_row("products",
        {"product_id": product_id, "business_id": DEMO_BUSINESS_ID},
        {"price_pkr": row["price_pkr"], "stock": row["stock"]})
    return row

# --------------------------------------------------------------- demo checkout
def demo_checkout(business_name: str, email: str, plan: str, card_number: str, password: str = "demo1234") -> dict:
    """Mock payment only. No real charge, no card stored."""
    digits = re.sub(r"\D", "", card_number or "")
    if not digits.startswith("4111"):
        raise ValueError("Demo checkout accepts only the dummy test card 4111 1111 1111 1111")
    init_db()
    business_id = "biz_" + uuid.uuid4().hex[:12]
    api_key = "pf_live_demo_" + secrets.token_urlsafe(24)
    with _lock, _conn() as c:
        c.execute("INSERT INTO businesses(business_id,name,email,plan,plan_status,rate_limit_per_min,password_hash) VALUES(?,?,?,?,?,?,?)",
                  (business_id, business_name or "Demo Business", email, plan or "starter", "active", 60, _hash_password(password or "demo1234")))
        c.execute("INSERT INTO api_keys(business_id,key_hash,label) VALUES(?,?,?)",
                  (business_id, hash_key(api_key), "demo checkout key"))
        # Seed same demo catalogue so the new business can demo immediately.
        c.executemany("INSERT OR IGNORE INTO products VALUES(?,?,?,?,?)", [
            (f"{business_id}_P001", business_id, "Wireless Mouse", 2499, 34),
            (f"{business_id}_P002", business_id, "Mechanical Keyboard", 7499, 12),
            (f"{business_id}_P003", business_id, "USB-C Hub", 3999, 21)])
    return {"demo": True, "message": "Demo payment successful. No real charge was made.",
            "business_id": business_id, "plan": plan or "starter",
            "plan_status": "active", "api_key": api_key,
            "note": "Save this API key now. Only its hash is stored."}
