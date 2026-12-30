
import sqlite3
import logging
from contextlib import contextmanager

from config import DB_PATH

logger = logging.getLogger(__name__)


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
            event_type TEXT NOT NULL,
            source_ip TEXT,
            source TEXT,
            severity TEXT NOT NULL DEFAULT 'low',
            summary TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT '{}',
            token_id TEXT
        )""")

        db.execute("""CREATE TABLE IF NOT EXISTS tokens (
            id TEXT PRIMARY KEY,
            token_type TEXT NOT NULL,
            label TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
            active INTEGER NOT NULL DEFAULT 1
        )""")

        db.commit()


def add_event(
    event_type,
    summary,
    source_ip="127.0.0.1",
    source="local",
    severity="low",
    details=None,
    token_id=None
):
    import json

    with connect() as db:
        cur = db.execute(
            """INSERT INTO events
            (event_type, source_ip, source, severity, summary, details, token_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                event_type,
                source_ip,
                source,
                severity,
                summary,
                json.dumps(details or {}, ensure_ascii=False),
                token_id
            )
        )

        db.commit()

        row = db.execute(
            "SELECT * FROM events WHERE id=?",
            (cur.lastrowid,)
        ).fetchone()

        event = dict(row)

    # Broadcast saved event to connected WebSocket clients.
    try:
        from backend.live_monitor import publish_event
        publish_event(event)
    except Exception:
        logger.exception("WebSocket event publishing failed")

    return event


def list_events(limit=100):
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?",
            (min(max(int(limit), 1), 500),)
        ).fetchall()

        return [dict(row) for row in rows]


def create_token(token_id, token_type, label):
    with connect() as db:
        db.execute(
            """INSERT OR REPLACE INTO tokens
            (id, token_type, label, active)
            VALUES (?, ?, ?, 1)""",
            (token_id, token_type, label)
        )
        db.commit()


def list_tokens():
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM tokens ORDER BY created_at DESC"
        ).fetchall()

        return [dict(row) for row in rows]


def counts():
    with connect() as db:
        total = db.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        high = db.execute(
            "SELECT COUNT(*) FROM events WHERE severity IN ('high','critical')"
        ).fetchone()[0]

        hp = db.execute(
            "SELECT COUNT(*) FROM events WHERE event_type LIKE '%honeypot%'"
        ).fetchone()[0]

        honey = db.execute(
            """SELECT COUNT(*) FROM events
            WHERE event_type LIKE '%token%'
            OR event_type LIKE '%canary%'
            OR event_type LIKE '%decoy%'"""
        ).fetchone()[0]

        return {
            "total_events": total,
            "high_alerts": high,
            "honeypot_events": hp,
            "honeytoken_events": honey
        }
