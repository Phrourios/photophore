"""AI activity: model changes with their cause, and who calls each service.

Reads the events the ai-activity sensor sent. It adds no conclusion of its
own: confidence and not_checked come from the sensor and stay visible.
"""
from __future__ import annotations

import json

from . import findings as findings_mod
from . import platform_store as store

CHANGES = 200
CALLER_DAYS = 7
MAX_ROWS = 20_000


def _data(raw) -> dict:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _origin(origin) -> dict:
    origin = origin if isinstance(origin, dict) else {}
    process = origin.get("process") if isinstance(origin.get("process"), dict) else {}
    claimed = origin.get("claimed") if isinstance(origin.get("claimed"), dict) else {}
    auto = origin.get("automation") if isinstance(origin.get("automation"), dict) else {}
    parents = process.get("parent_chain")
    names = [str(p.get("comm") or "?")[:64] for p in parents if isinstance(p, dict)] \
        if isinstance(parents, list) else []
    argv = process.get("argv")
    rows = origin.get("candidates")
    return {
        "name": findings_mod.origin_name(origin), "confidence": str(origin.get("confidence") or ""),
        "class": str(auto.get("class") or ""), "pid": process.get("pid"),
        "command": " ".join(str(a) for a in argv)[:400] if isinstance(argv, list) else "",
        "chain": " < ".join(names), "agent": str(claimed.get("agent") or claimed.get("user_agent") or ""),
        "candidates": [
            str(c.get("systemd_unit") or c.get("comm") or "?") for c in rows if isinstance(c, dict)
        ] if isinstance(rows, list) else [],
        "not_checked": [str(x) for x in origin.get("not_checked") or []][:16],
    }


def changes(conn, limit: int = CHANGES) -> list[dict]:
    out = []
    for row in conn.execute(
        "SELECT id, ts, target, summary, data FROM events WHERE site_id=? AND kind='ai.model_event' "
        "ORDER BY id DESC LIMIT ?", (store.SITE_ID, limit)):
        data = _data(row["data"])
        if data.get("op") == "unloaded" and "see_unload_started" in (data.get("not_checked") or []):
            continue  # the end of an unload already listed with its cause
        previous = data.get("previous") if isinstance(data.get("previous"), dict) else None
        elapsed = data.get("elapsed") if isinstance(data.get("elapsed"), dict) else {}
        model = data.get("model") if isinstance(data.get("model"), dict) else {}
        out.append({
            "id": row["id"], "ts": row["ts"], "target": row["target"],
            "op": str(data.get("op") or ""), "model": str(model.get("id") or ""),
            "by_request": (data.get("trigger") or {}).get("kind") == "request"
            if isinstance(data.get("trigger"), dict) else False,
            "origin": _origin(data.get("origin")),
            "ms": elapsed.get("load_ms", elapsed.get("queue_wait_ms")),
            "previous": {
                "model": str(previous.get("model") or ""), "active": previous.get("active_requests") or 0,
                "origin": _origin(previous.get("origin")),
            } if previous else None,
        })
    return out


def callers(conn) -> list[dict]:
    """One row per service, origin and model. Counts come from the hourly
    rollups; the name comes from the last raw request with the same key."""
    since = f"-{CALLER_DAYS} days"
    names: dict[str, dict] = {}
    for row in conn.execute(
        "SELECT data FROM events WHERE site_id=? AND kind='ai.request' "
        "AND julianday(ts)>=julianday('now',?) ORDER BY id DESC LIMIT ?",
        (store.SITE_ID, since, MAX_ROWS)):
        origin = _data(row["data"]).get("origin")
        key = origin.get("key") if isinstance(origin, dict) else None
        if key and key not in names:
            names[str(key)] = _origin(origin)
    out: dict[tuple, dict] = {}
    for row in conn.execute(
        "SELECT target, data FROM events WHERE site_id=? AND kind='ai.request.rollup' "
        "AND julianday(ts)>=julianday('now',?) ORDER BY id DESC LIMIT ?",
        (store.SITE_ID, since, MAX_ROWS)):
        data = _data(row["data"])
        dim = data.get("dim") if isinstance(data.get("dim"), dict) else {}
        key = str(dim.get("origin_key") or "")
        group = (row["target"], key, str(dim.get("model") or ""))
        item = out.setdefault(group, {
            "target": row["target"], "model": group[2], "count": 0, "last": "", "first": "",
            "operations": set(), "origin": names.get(key),
            "name": names[key]["name"] if key in names else {
                "unattributed": "not attributed", "other": "all other callers"}.get(key, "known caller"),
        })
        item["count"] += int(data.get("count") or 0)
        item["operations"].add(str(dim.get("operation") or ""))
        item["last"] = max(item["last"], str(data.get("last_seen") or ""))
        first = str(data.get("first_seen") or "")
        item["first"] = min(item["first"] or first, first)
    rows = sorted(out.values(), key=lambda r: (-r["count"], r["name"]))
    for item in rows:
        item["operations"] = sorted(item["operations"])
    return rows[:CHANGES]


def sensors(conn) -> list[dict]:
    """The state of each ai-activity sensor, from its last health event."""
    out = []
    for sensor in conn.execute(
        "SELECT id, name FROM sensors WHERE kind=? AND revoked_at IS NULL ORDER BY name",
        (store.AI_ACTIVITY_SENSOR_KIND,)).fetchall():
        row = conn.execute(
            "SELECT ts, data FROM events WHERE sensor_pk=? AND kind='sensor.health' "
            "ORDER BY id DESC LIMIT 1", (sensor["id"],)).fetchone()
        data = _data(row["data"]) if row else {}
        services = data.get("services") if isinstance(data.get("services"), dict) else {}
        gaps = data.get("gaps") if isinstance(data.get("gaps"), dict) else {}
        out.append({"name": sensor["name"], "ts": row["ts"] if row else "",
                    "services": [{"id": str(k), "state": str(v), "gaps": gaps.get(k, 0)}
                                 for k, v in sorted(services.items())]})
    return out
