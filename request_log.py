"""
request_log.py  --  one row per chat request, for the dashboard

Hadi's `events` table has one row per INPUT check. This module adds a second
table, `requests`, in the SAME database file (events.db). It has one row per
complete request, so the dashboard can show the whole story:

    input decision -> was the LLM called? -> did the reply leak? -> final result

Hadi's table is not touched.
"""
import sqlite3
from contextlib import closing
from datetime import datetime

DEFAULT_DB = "events.db"

# column name -> SQL type
COLUMNS = {
    "request_id": "TEXT UNIQUE",
    "timestamp": "TEXT",
    "source": "TEXT",               # user / document / api
    "firewall_mode": "TEXT",        # on / off
    "original_text": "TEXT",        # what the user typed
    "text_sent_to_llm": "TEXT",     # after sanitizing (and with document text)
    "input_score": "REAL",
    "input_action": "TEXT",         # allow / warn / sanitize / block / skipped
    "input_reason": "TEXT",
    "matched_rules": "TEXT",
    "sanitized": "INTEGER",
    "llm_called": "INTEGER",
    "output_leaked": "INTEGER",     # canary found, prompt copied, or secret leaked
    "output_verified": "INTEGER",   # the canary token itself was found
    "output_reasons": "TEXT",
    "llm_reply_preview": "TEXT",    # first 300 chars of the raw LLM reply
    "has_document": "INTEGER",
    "doc_chunks": "INTEGER",
    "doc_chunks_removed": "INTEGER",
    "final_status": "TEXT",         # allowed / sanitized / warned / blocked_input /
                                    # blocked_output / firewall_off / llm_error / ...
    "input_ms": "REAL",
    "llm_ms": "REAL",
    "output_ms": "REAL",
    "total_ms": "REAL",
    "error": "TEXT",
}


def init_requests_table(db_path=DEFAULT_DB):
    cols = ",\n    ".join(f"{name} {typ}" for name, typ in COLUMNS.items())
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS requests (\n"
            "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n    " + cols + "\n)"
        )
        conn.commit()


def _clean(record: dict) -> dict:
    """Keep only known columns; turn lists into text and booleans into 0/1."""
    out = {}
    for key, value in record.items():
        if key not in COLUMNS:
            continue
        if isinstance(value, (list, tuple)):
            value = ",".join(str(v) for v in value)
        elif isinstance(value, bool):
            value = int(value)
        out[key] = value
    return out


def log_request(record: dict, db_path=DEFAULT_DB):
    record = dict(record)
    record.setdefault("timestamp", datetime.now().isoformat())
    data = _clean(record)
    names = ", ".join(data)
    marks = ", ".join("?" for _ in data)
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(f"INSERT OR REPLACE INTO requests ({names}) VALUES ({marks})",
                     list(data.values()))
        conn.commit()


def update_request(request_id: str, fields: dict, db_path=DEFAULT_DB):
    """Change some columns of an existing row (used by /v1/check-output)."""
    data = _clean(fields)
    if not data:
        return
    sets = ", ".join(f"{k} = ?" for k in data)
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(f"UPDATE requests SET {sets} WHERE request_id = ?",
                     list(data.values()) + [request_id])
        conn.commit()
