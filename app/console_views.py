"""Read-only queries behind the console pages. No page writes here."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from . import decisions, detections, engagements, intel
from . import findings as findings_mod
from . import recheck
from . import platform_store as store

PAGE_SIZE = 50
TREND_DAYS = 14
MAX_DETAIL_EVENTS = 20
LEVELS = ("high", "medium", "low")


def pager(total: int, page: int, size: int = PAGE_SIZE) -> dict:
    pages = max(1, (total + size - 1) // size)
    page = max(1, min(page, pages))
    first = (page - 1) * size
    return {"page": page, "pages": pages, "total": total, "offset": first, "size": size,
            "first": first + 1 if total else 0, "last": min(total, first + size)}


def trend(conn, days: int = TREND_DAYS, now: datetime | None = None) -> dict:
    """Events above information per UTC day, by severity, and the bar geometry.

    The chart is drawn by the server as SVG, so it needs no script and no
    library, and it prints.
    """
    now = now or datetime.now(timezone.utc)
    start = (now - timedelta(days=days - 1)).date()
    counts = {(start + timedelta(days=i)).isoformat(): dict.fromkeys(LEVELS, 0) for i in range(days)}
    for row in conn.execute(
        "SELECT substr(ts,1,10) AS day, severity, COUNT(*) AS n FROM events "
        "WHERE site_id=? AND ts>=? AND severity<>'info' GROUP BY day, severity",
        (store.SITE_ID, start.isoformat())):
        if row["day"] in counts and row["severity"] in LEVELS:
            counts[row["day"]][row["severity"]] = row["n"]
    peak = max((sum(c.values()) for c in counts.values()), default=0)
    bars, height = [], 100.0
    for index, (day, by) in enumerate(counts.items()):
        y, segments = height, []
        for level in reversed(LEVELS):
            if by[level]:
                size = max(3.0, by[level] / peak * (height - 4))
                y -= size
                segments.append({"level": level, "y": round(max(0.0, y), 2), "h": round(size, 2)})
        bars.append({"day": day, "label": day[5:], "total": sum(by.values()), "by": by,
                     "x": index * 10, "segments": segments})
    totals = {level: sum(c[level] for c in counts.values()) for level in LEVELS}
    return {"bars": bars, "peak": peak, "total": sum(totals.values()), "totals": totals,
            "days": days, "width": days * 10}


def severity_counts(conn, state: str) -> dict:
    out = dict.fromkeys(reversed(findings_mod.SEVERITIES), 0)
    for row in conn.execute(
        "SELECT severity, COUNT(*) AS n FROM findings WHERE state=? GROUP BY severity", (state,)):
        out[row["severity"]] = row["n"]
    return out


def state_counts(conn) -> dict:
    out = dict.fromkeys(findings_mod.STATES, 0)
    for row in conn.execute("SELECT state, COUNT(*) AS n FROM findings GROUP BY state"):
        out[row["state"]] = row["n"]
    return out


def finding_kinds(conn, state: str) -> list[str]:
    return [r["kind"] for r in conn.execute(
        "SELECT DISTINCT kind FROM findings WHERE state=? ORDER BY kind", (state,))]


def finding_detail(conn, finding_id: int) -> dict | None:
    """One finding with its members, evidence events, cases and history."""
    row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    if row is None:
        return None
    finding = findings_mod.decorate(conn, [dict(row)])[0]
    wanted = finding["evidence"][-MAX_DETAIL_EVENTS:]
    events = []
    for event in conn.execute(
        "SELECT e.*, s.name AS sensor_name FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        "WHERE e.id IN (SELECT value FROM json_each(?)) ORDER BY e.id DESC", (json.dumps(wanted),)):
        item = dict(event)
        try:
            item["data_pretty"] = json.dumps(json.loads(event["data"]), indent=2, sort_keys=True)
        except ValueError:
            item["data_pretty"] = event["data"]
        events.append(item)
    history = [dict(r) for r in conn.execute(
        "SELECT ts, actor, action FROM audit_log WHERE target=? AND action LIKE 'finding.%' "
        "ORDER BY id DESC LIMIT 20", (row["key"],))]
    cases = [dict(r) for r in conn.execute(
        "SELECT c.id, c.title, c.state FROM case_items i JOIN cases c ON c.id=i.case_id "
        "WHERE i.entity_id=? ORDER BY c.id DESC", (f"finding:{finding_id}",))]
    engagements.annotate(conn, [finding])
    names = decisions.hosts_of(conn, [finding])[finding["key"]]
    return {"finding": finding, "address": names[0] if names else "",
            "proposal": decisions.proposals(conn, [finding]).get(finding["key"]),
            "events": events, "history": history, "cases": cases,
            "pruned": len(wanted) - len(events), "closing": recheck.describe(conn, row),
            "intel": intel.enrich(conn, dict(row), finding["members"]),
            "detections": detections.for_row(row), "no_detection": detections.NONE}


def events_page(conn, kind: str = "", severity: str = "", target: str = "", page: int = 1,
                size: int = 100) -> tuple[list, dict]:
    """One page of events and its pager. A target matches exactly."""
    where, args = ["e.site_id=?"], [store.SITE_ID]
    for column, value in (("kind", kind), ("severity", severity), ("target", target)):
        if value:
            where.append(f"e.{column}=?")
            args.append(value)
    clause = " AND ".join(where)
    total = conn.execute(f"SELECT COUNT(*) FROM events e WHERE {clause}", args).fetchone()[0]
    pages = pager(total, page, size)
    rows = conn.execute(
        "SELECT e.*, s.name AS sensor_name FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        f"WHERE {clause} ORDER BY e.id DESC LIMIT ? OFFSET ?", [*args, size, pages["offset"]]).fetchall()
    return rows, pages
