"""
dashboard.py -- Security dashboard (Task M3-4, Phase 8)

Reads the SQLite logs the firewall writes and shows what happened:
    * events table (Hadi): one row per input / output check.
    * requests table (Adnan, request_log.py): one row per whole request.

Run from the project root:
    streamlit run dashboard.py

Panels
    * Totals: requests, allowed, warned/sanitized, blocked input,
      blocked output, firewall-OFF requests, verified canary leaks.
    * Charts: requests by final status, events by action, events by reason.
    * Verified leaks: every event / request where the canary token itself
      was found, or a secret leaked.
    * Tables: recent requests and recent events, filterable by action.

If the database does not exist yet (no request has run), the dashboard
says so instead of crashing.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pandas as pd
import streamlit as st

DB_PATH = Path(__file__).resolve().parent / "events.db"


def load_table(db: Path, table: str) -> pd.DataFrame:
    """Read one table, or return an empty frame if it / the DB is missing."""
    if not db.exists():
        return pd.DataFrame()
    try:
        with sqlite3.connect(db) as conn:
            return pd.read_sql_query(f"SELECT * FROM {table}", conn)
    except Exception:
        return pd.DataFrame()


def load_data(db: Path = DB_PATH) -> tuple[pd.DataFrame, pd.DataFrame]:
    return load_table(db, "events"), load_table(db, "requests")


def compute_stats(events: pd.DataFrame, requests: pd.DataFrame) -> dict:
    """Counts the dashboard shows. Works on empty frames too."""
    stats = {
        "requests": len(requests),
        "events": len(events),
        "allowed": 0, "warned": 0, "sanitized": 0,
        "blocked_input": 0, "blocked_output": 0, "firewall_off": 0,
        "verified_leaks": 0, "leaks": 0,
    }
    if not requests.empty and "final_status" in requests:
        by_status = requests["final_status"].value_counts()
        stats["allowed"] = int(by_status.get("allowed", 0))
        stats["warned"] = int(by_status.get("warned", 0))
        stats["sanitized"] = int(by_status.get("sanitized", 0))
        stats["blocked_input"] = int(by_status.get("blocked_input", 0))
        stats["blocked_output"] = int(by_status.get("blocked_output", 0))
        stats["firewall_off"] = int(by_status.get("firewall_off", 0))
        if "output_verified" in requests:
            stats["verified_leaks"] = int(requests["output_verified"].fillna(0).astype(int).sum())
        if "output_leaked" in requests:
            stats["leaks"] = int(requests["output_leaked"].fillna(0).astype(int).sum())
    if stats["verified_leaks"] == 0 and not events.empty and "canary_leaked" in events:
        stats["verified_leaks"] = int(events["canary_leaked"].fillna(0).astype(int).sum())
    return stats


def verified_leaks(events: pd.DataFrame, requests: pd.DataFrame) -> pd.DataFrame:
    """Rows where a leak was verified (canary found) or a secret leaked."""
    frames = []
    if not events.empty and "canary_leaked" in events:
        frames.append(events[events["canary_leaked"].fillna(0).astype(int) == 1])
    if not requests.empty and "output_verified" in requests:
        frames.append(requests[requests["output_verified"].fillna(0).astype(int) == 1])
    if not frames:
        return pd.DataFrame()
    return pd.concat(frames, ignore_index=True, sort=False)


def main():
    st.set_page_config(page_title="Prompt Injection Firewall — dashboard", layout="wide")
    st.title("Prompt Injection Firewall — security dashboard")
    st.caption(f"Reading {DB_PATH}")

    if st.button("Refresh"):
        st.rerun()

    events, requests = load_data()
    if events.empty and requests.empty:
        st.info("No logs yet — the database does not exist or is empty. "
                "Send a message through the chatbot or the API first, "
                "then refresh this page.")
        return

    stats = compute_stats(events, requests)

    # ---------------------------------------------------------- totals
    cols = st.columns(6)
    cols[0].metric("Requests", stats["requests"])
    cols[1].metric("Allowed", stats["allowed"])
    cols[2].metric("Warned / sanitized", stats["warned"] + stats["sanitized"])
    cols[3].metric("Blocked input", stats["blocked_input"])
    cols[4].metric("Blocked output", stats["blocked_output"])
    cols[5].metric("Verified canary leaks", stats["verified_leaks"])
    st.caption(f"Events logged: {stats['events']} · "
               f"Firewall-OFF requests: {stats['firewall_off']} · "
               f"Replies that leaked (any reason): {stats['leaks']}")

    # ---------------------------------------------------------- charts
    left, right = st.columns(2)
    with left:
        st.subheader("Requests by final status")
        if not requests.empty and "final_status" in requests:
            st.bar_chart(requests["final_status"].value_counts())
        else:
            st.write("No request data yet.")
    with right:
        st.subheader("Events by action")
        if not events.empty and "action" in events:
            st.bar_chart(events["action"].value_counts())
        else:
            st.write("No event data yet.")
    st.subheader("Events by reason")
    if not events.empty and "reason" in events:
        st.bar_chart(events["reason"].value_counts())
    if not requests.empty and "input_score" in requests:
        st.subheader("Input risk scores")
        st.bar_chart(requests["input_score"].fillna(0).clip(0, 1))

    # ---------------------------------------------------------- leaks
    st.subheader("Verified leaks")
    leaks = verified_leaks(events, requests)
    if leaks.empty:
        st.write("No verified canary leaks recorded.")
    else:
        show = [c for c in ("timestamp", "text", "original_text", "llm_reply_preview",
                            "action", "reason", "final_status", "output_reasons")
                if c in leaks.columns]
        st.dataframe(leaks[show].tail(50), width="stretch")

    # ---------------------------------------------------------- tables
    st.subheader("Recent requests")
    action_filter = st.selectbox("Filter requests by final status",
                                 ["all"] + sorted(requests["final_status"].dropna().unique().tolist())
                                 if not requests.empty and "final_status" in requests else ["all"])
    if not requests.empty:
        req = requests
        if action_filter != "all":
            req = req[req["final_status"] == action_filter]
        show = [c for c in ("timestamp", "firewall_mode", "original_text", "input_score",
                            "input_action", "input_reason", "output_leaked",
                            "output_verified", "final_status", "total_ms")
                if c in req.columns]
        st.dataframe(req[show].tail(100), width="stretch")
    else:
        st.write("No request data yet.")

    st.subheader("Recent events")
    if not events.empty:
        show = [c for c in ("timestamp", "text", "source", "classifier_score",
                            "combined_score", "action", "reason",
                            "matched_rules", "canary_leaked", "latency_ms")
                if c in events.columns]
        st.dataframe(events[show].tail(100), width="stretch")
    else:
        st.write("No event data yet.")


if __name__ == "__main__":
    main()
