"""Supabase (PostgreSQL + pgvector) connection via PostgREST.
Active only when SUPABASE_URL and SUPABASE_SERVICE_KEY env vars are set.
Service key stays server-side in Render env, never in browser or git.
Login info storage: businesses.email + businesses.password_hash (PBKDF2,
never plain password). API keys: api_keys.key_hash (SHA-256, never raw).
Vector data: document_chunks.chunk_text + embedding vector(384).
"""
import os, requests
URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
KEY = os.environ.get("SUPABASE_SERVICE_KEY", "")
def connected() -> bool:
    return bool(URL and KEY)
def _headers(extra=None):
    h = {"apikey": KEY, "Authorization": f"Bearer {KEY}",
         "Content-Type": "application/json"}
    if extra: h.update(extra)
    return h
def insert(table: str, row: dict) -> bool:
    if not connected(): return False
    try:
        r = requests.post(f"{URL}/rest/v1/{table}", json=row, timeout=10,
                          headers=_headers({"Prefer": "return=minimal"}))
        return r.status_code in (200, 201, 204)
    except Exception:
        return False
def upsert_business(row: dict) -> bool:
    if not connected(): return False
    try:
        r = requests.post(f"{URL}/rest/v1/businesses", json=row, timeout=10,
                          headers=_headers({"Prefer": "resolution=merge-duplicates,return=minimal"}))
        return r.status_code in (200, 201, 204)
    except Exception:
        return False
def get_business_by_email(email: str):
    if not connected(): return None
    try:
        r = requests.get(f"{URL}/rest/v1/businesses", timeout=10, headers=_headers(),
                         params={"email": f"eq.{email}", "select": "*"})
        rows = r.json() if r.status_code == 200 else []
        return rows[0] if rows else None
    except Exception:
        return None
def search_chunks(business_id: str, query_embedding_128: list, top_k: int = 3):
    """pgvector cosine search via RPC if present, else REST rows + local cosine."""
    if not connected(): return None
    emb384 = list(query_embedding_128) + [0.0] * (384 - len(query_embedding_128))
    try:
        r = requests.post(f"{URL}/rest/v1/rpc/match_chunks", timeout=10, headers=_headers(),
                          json={"query_embedding": emb384, "match_business": business_id,
                                "match_count": top_k * 2})
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None

def get_products(business_id: str):
    if not connected(): return None
    try:
        r = requests.get(f"{URL}/rest/v1/products", timeout=10, headers=_headers(),
                         params={"business_id": f"eq.{business_id}",
                                 "select": "product_id,name,price_pkr,stock", "order": "product_id"})
        if r.status_code == 200 and r.json():
            return r.json()
    except Exception:
        pass
    return None

def get_rows(table: str, params: dict):
    if not connected(): return None
    try:
        r = requests.get(f"{URL}/rest/v1/{table}", timeout=10, headers=_headers(), params=params)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None

def update_row(table: str, match: dict, row: dict) -> bool:
    if not connected(): return False
    try:
        params = {k: f"eq.{v}" for k, v in match.items()}
        r = requests.patch(f"{URL}/rest/v1/{table}", json=row, timeout=10,
                           headers=_headers({"Prefer": "return=minimal"}), params=params)
        return r.status_code in (200, 204)
    except Exception:
        return False
