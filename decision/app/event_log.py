"""Persistent, queryable record of every major ARGUS decision - the
narrative backbone for the reporting system (Phase 12). Separate from
Prometheus: Prometheus holds numeric time series, this holds the
human-readable "what happened and why" timeline, with no retention limit."""

import sqlite3
import time
import json
from pathlib import Path
from contextlib import contextmanager

DB_PATH = Path(__file__).resolve().parent.parent / "argus_events.db"


def _init_db():
    with _connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                event_type TEXT NOT NULL,
                asset_id TEXT,
                cpl INTEGER,
                summary TEXT NOT NULL,
                details TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ts ON events(timestamp)")


@contextmanager
def _connect():
    conn = sqlite3.connect(DB_PATH)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def log_event(event_type: str, summary: str, asset_id: str | None = None,
              cpl: int | None = None, details: dict | None = None):
    """Fire-and-forget - never raises to the caller, since a logging
    failure must not be able to interrupt the enforcement loop."""
    try:
        with _connect() as conn:
            conn.execute(
                "INSERT INTO events (timestamp, event_type, asset_id, cpl, summary, details) VALUES (?, ?, ?, ?, ?, ?)",
                (time.time(), event_type, asset_id, cpl, summary,
                 json.dumps(details) if details else None)
            )
    except Exception as e:
        print(f"[event_log] WARNING: failed to log event: {type(e).__name__}: {e}")


def query_range(start_ts: float, end_ts: float) -> list[dict]:
    with _connect() as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM events WHERE timestamp >= ? AND timestamp <= ? ORDER BY timestamp ASC",
            (start_ts, end_ts)
        ).fetchall()
        return [dict(r) for r in rows]


_init_db()
