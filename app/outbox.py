"""Append-only outbox and in-process publisher for the live center.

Every stored event, finding change and alert writes one row in the same
transaction as the change. The row id is the SSE event id and the resume
cursor. The publisher wakes SSE waiters in the hub process. The ingest app
runs as its own process, so the stream also polls the table at a short
interval to see rows written by the ingest process.
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any

SITE_ID = 1
TOPICS = ("event", "finding", "alert")
MAX_ROWS = 2000
PRUNE_EVERY = 100
POLL_INTERVAL = 1.0
KEEPALIVE_S = 15.0


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Publisher:
    """Wake SSE waiters in this process from any thread."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._waiters: dict[int, tuple[asyncio.AbstractEventLoop, asyncio.Event]] = {}
        self._next = 0
        self.version = 0

    def publish(self) -> None:
        with self._lock:
            self.version += 1
            waiters = list(self._waiters.values())
        for loop, event in waiters:
            try:
                loop.call_soon_threadsafe(event.set)
            except RuntimeError:
                # The loop closed between the snapshot and the call.
                pass

    def register(self, loop: asyncio.AbstractEventLoop, event: asyncio.Event) -> int:
        with self._lock:
            self._next += 1
            token = self._next
            self._waiters[token] = (loop, event)
            return token

    def unregister(self, token: int) -> None:
        with self._lock:
            self._waiters.pop(token, None)

    def waiter_count(self) -> int:
        with self._lock:
            return len(self._waiters)


PUBLISHER = Publisher()


def publish() -> None:
    PUBLISHER.publish()


def write(conn: sqlite3.Connection, topic: str, entity: str, payload: dict[str, Any],
          *, ts: str | None = None, site_id: int = SITE_ID) -> int:
    """Insert one outbox row in the caller's transaction. Returns its id."""
    if topic not in TOPICS:
        raise ValueError(f"unknown outbox topic: {topic}")
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    cur = conn.execute(
        "INSERT INTO outbox (ts, topic, entity, site_id, payload) VALUES (?,?,?,?,?)",
        (ts or now_iso(), topic, entity, site_id, body),
    )
    row_id = int(cur.lastrowid or 0)
    if row_id and row_id % PRUNE_EVERY == 0:
        prune(conn, MAX_ROWS)
    return row_id


def prune(conn: sqlite3.Connection, cap: int = MAX_ROWS) -> int:
    """Delete the oldest rows, keeping the newest cap rows. Returns the count."""
    cap = max(1, int(cap))
    row = conn.execute(
        "SELECT id FROM outbox ORDER BY id DESC LIMIT 1 OFFSET ?", (cap,)
    ).fetchone()
    if row is None:
        return 0
    cur = conn.execute("DELETE FROM outbox WHERE id <= ?", (row["id"],))
    return int(cur.rowcount)


def max_id(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT MAX(id) AS m FROM outbox").fetchone()
    return int(row["m"]) if row and row["m"] is not None else 0


def _decode(row: sqlite3.Row) -> dict[str, Any]:
    try:
        payload = json.loads(row["payload"])
    except (TypeError, ValueError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return {
        "id": int(row["id"]),
        "ts": row["ts"],
        "topic": row["topic"],
        "entity": row["entity"],
        "site_id": int(row["site_id"]),
        "payload": payload,
    }


def fetch_after(conn: sqlite3.Connection, after: int, *, site: int | None = None,
                severity: str = "", topic: str = "", limit: int = 200
                ) -> tuple[list[dict[str, Any]], int, int]:
    """Rows after a cursor. Returns (matching rows, scanned cursor, raw count).

    The scanned cursor advances over every row read, including rows removed
    by the severity filter, so a filtered consumer does not scan them again.
    """
    limit = max(1, min(int(limit), 500))
    sql = "SELECT id, ts, topic, entity, site_id, payload FROM outbox WHERE id>?"
    args: list[Any] = [int(after)]
    if site is not None:
        sql += " AND site_id=?"
        args.append(int(site))
    if topic:
        sql += " AND topic=?"
        args.append(topic)
    sql += " ORDER BY id ASC LIMIT ?"
    args.append(limit)
    raw = conn.execute(sql, args).fetchall()
    rows: list[dict[str, Any]] = []
    scanned = int(after)
    for row in raw:
        item = _decode(row)
        scanned = max(scanned, item["id"])
        if severity and item["payload"].get("severity") != severity:
            continue
        rows.append(item)
    return rows, scanned, len(raw)


def recent(conn: sqlite3.Connection, *, site: int | None = None, severity: str = "",
           topic: str = "", limit: int = 100) -> list[dict[str, Any]]:
    """Newest rows for the live page, filtered in the same way as the stream."""
    limit = max(1, min(int(limit), 500))
    sql = "SELECT id, ts, topic, entity, site_id, payload FROM outbox WHERE 1=1"
    args: list[Any] = []
    if site is not None:
        sql += " AND site_id=?"
        args.append(int(site))
    if topic:
        sql += " AND topic=?"
        args.append(topic)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(limit if not severity else min(500, limit * 5))
    out: list[dict[str, Any]] = []
    for row in conn.execute(sql, args).fetchall():
        item = _decode(row)
        if severity and item["payload"].get("severity") != severity:
            continue
        out.append(item)
        if len(out) >= limit:
            break
    return out

