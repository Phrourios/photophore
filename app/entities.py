"""Stable entity ids for the case and timeline layer.

Each entity id is ``<kind>:<row id>``: asset, finding, event, alert, case or
sensor. The database primary key is the id, so an id stays stable across
page loads and restarts. ``resolve`` returns the row behind an id, or None.

Asset rows are filled at ingest from scan.host and host.inventory events.
The ingest hook calls ``record_asset_event`` once per accepted event.
"""
from __future__ import annotations

import re
import sqlite3
from typing import Any

KINDS = ("asset", "finding", "event", "alert", "case", "sensor")

# One static SQL statement per kind, so resolve never builds SQL text.
_SELECT = {
    "asset": "SELECT * FROM assets WHERE id=?",
    "finding": "SELECT * FROM findings WHERE id=?",
    "event": "SELECT * FROM events WHERE id=?",
    "alert": "SELECT * FROM alerts WHERE id=?",
    "case": "SELECT * FROM cases WHERE id=?",
    "sensor": "SELECT * FROM sensors WHERE id=?",
}

_ID_RE = re.compile(r"^(asset|finding|event|alert|case|sensor):([1-9][0-9]*)$")
ASSET_EVENT_KINDS = ("scan.host", "host.inventory")
MAX_ADDRESS = 256


def make_id(kind: str, pk: int) -> str:
    """Return the stable string id for one row."""
    if kind not in KINDS:
        raise ValueError(f"unknown entity kind: {kind}")
    if isinstance(pk, bool) or not isinstance(pk, int) or pk < 1:
        raise ValueError("entity id must be a positive integer")
    return f"{kind}:{pk}"


def parse_id(value: str) -> tuple[str, int]:
    """Return (kind, row id) for an entity id, or raise ValueError."""
    if not isinstance(value, str):
        raise ValueError("entity id is not text")
    match = _ID_RE.match(value.strip())
    if match is None:
        raise ValueError(f"invalid entity id: {value!r}")
    return match.group(1), int(match.group(2))


def is_entity_id(value: Any) -> bool:
    try:
        parse_id(value)
    except ValueError:
        return False
    return True


def resolve(conn: sqlite3.Connection, entity_id: str) -> dict[str, Any] | None:
    """Return the row behind an entity id as a dict, or None."""
    try:
        kind, pk = parse_id(entity_id)
    except ValueError:
        return None
    row = conn.execute(_SELECT[kind], (pk,)).fetchone()
    if row is None:
        return None
    out = dict(row)
    out["entity_id"] = f"{kind}:{pk}"
    return out


def record_asset_event(
    conn: sqlite3.Connection, site_id: int, kind: str, target: str, ts: str
) -> int | None:
    """Upsert the asset row for one scan.host or host.inventory event.

    The caller owns the transaction and commits. Returns the asset row id.
    """
    if kind not in ASSET_EVENT_KINDS:
        return None
    address = str(target or "").strip()[:MAX_ADDRESS]
    if not address:
        return None
    conn.execute(
        "INSERT INTO assets (site_id, address, first_seen, last_seen) VALUES (?,?,?,?) "
        "ON CONFLICT(site_id, address) DO UPDATE SET "
        "first_seen=MIN(first_seen, excluded.first_seen), "
        "last_seen=MAX(last_seen, excluded.last_seen)",
        (int(site_id), address, ts, ts),
    )
    row = conn.execute(
        "SELECT id FROM assets WHERE site_id=? AND address=?", (int(site_id), address)
    ).fetchone()
    return int(row[0]) if row else None
