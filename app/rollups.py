"""Pure in-hub rollup store and aggregator for network telemetry.

Sensors send pre-aggregated rollup events inside the frozen nine-key
envelope. This module folds accepted events into one `net_rollups` row per
(window, kind, dimension), caps cardinality with top-N plus one `other`
bucket per client per window, and prunes old rows.

It makes no network calls and holds no credentials. Standard library only.
Design decisions are recorded in docs/TELEMETRY.md.
"""
from datetime import datetime, timedelta, timezone

SITE_ID = 1  # one site per instance; mirrors app.platform_store.SITE_ID
ROLLUP_KINDS = (
    "net.flow.rollup", "net.dns.rollup", "web.category.rollup", "net.health",
    "net.device", "net.client", "net.alert", "ai.egress",
)
# Kinds that group per client and destination-like dimension: top-N applies.
TOP_N_KINDS = ("net.flow.rollup", "net.dns.rollup", "web.category.rollup", "ai.egress")
TOP_N = 20
DEFAULT_WINDOW_S = 3600
MIN_WINDOW_S = 60
MAX_WINDOW_S = 86400
RETENTION_DAYS = 90
MAX_DIM = 256
SEP = "\x1f"  # unit separator: cannot appear in a validated event target
_ISO = "%Y-%m-%dT%H:%M:%SZ"
_CTRL = dict.fromkeys(range(0x20))


def _parse_iso(value):
    try:
        return datetime.strptime(str(value), _ISO).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _iso(value):
    parsed = _parse_iso(value)
    return parsed.strftime(_ISO) if parsed else None


def _int(value) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return number if number > 0 else 0


def _text(value) -> str:
    return str(value if value is not None else "").translate(_CTRL).strip()[:MAX_DIM]


def window_start(ts, seconds: int = DEFAULT_WINDOW_S) -> str | None:
    """Floor an ISO UTC time to the start of its window; None when invalid."""
    parsed = _parse_iso(ts)
    if parsed is None:
        return None
    seconds = int(seconds)
    if not MIN_WINDOW_S <= seconds <= MAX_WINDOW_S:
        return None
    epoch = int(parsed.timestamp()) // seconds * seconds
    return datetime.fromtimestamp(epoch, timezone.utc).strftime(_ISO)


def row_for(kind: str, target: str, data: dict, ts: str,
            window_seconds: int = DEFAULT_WINDOW_S) -> dict | None:
    """One normalised rollup row, or None for an unknown kind or bad time."""
    if kind not in ROLLUP_KINDS or not isinstance(data, dict):
        return None
    start = window_start(ts, window_seconds)
    if start is None:
        return None
    dim = data.get("dim") if isinstance(data.get("dim"), dict) else {}
    target = _text(target)
    row = {
        "window_start": start,
        "window_seconds": int(window_seconds),
        "kind": kind,
        "client": "",
        "dest": "",
        "domain": "",
        "category": "",
        "action": "",
        "bucket": "top",
        "count": _int(data.get("count", 1)) or 1,
        "bytes_in": _int(data.get("bytes_in")),
        "bytes_out": _int(data.get("bytes_out")),
        "first_seen": _iso(data.get("first_seen")) or _iso(ts),
        "last_seen": _iso(data.get("last_seen")) or _iso(ts),
        "provenance": data.get("provenance") if isinstance(data.get("provenance"), dict) else {},
    }
    if kind in ("net.flow.rollup", "ai.egress"):
        row["client"] = _text(dim.get("client") or target)
        row["dest"] = _text(dim.get("dest"))
        row["bucket"] = _text(dim.get("bucket")) or "top"
        row["dim_key"] = SEP.join((row["client"], row["dest"], row["bucket"]))
    elif kind == "net.dns.rollup":
        row["client"] = _text(dim.get("client") or target)
        row["domain"] = _text(dim.get("domain"))
        blocked = dim.get("blocked")
        row["action"] = "blocked" if blocked else (_text(dim.get("action")) or "allowed")
        row["bucket"] = _text(dim.get("bucket")) or "top"
        row["dim_key"] = SEP.join((row["client"], row["domain"], row["action"]))
    elif kind == "web.category.rollup":
        row["client"] = _text(dim.get("client") or target)
        row["category"] = _text(dim.get("category"))
        row["action"] = _text(dim.get("action")) or "allowed"
        row["dim_key"] = SEP.join((row["client"], row["category"], row["action"]))
    elif kind == "net.health":
        row["action"] = _text(dim.get("scope")) or "wan"
        row["dim_key"] = SEP.join((target, row["action"]))
    elif kind == "net.device":
        row["dim_key"] = SEP.join((target, _text(dim.get("mac"))))
    elif kind == "net.client":
        row["client"] = target
        row["dim_key"] = target
    else:  # net.alert
        row["client"] = _text(dim.get("src") or target)
        row["dest"] = _text(dim.get("dest"))
        row["action"] = _text(dim.get("action")) or "alert"
        row["dim_key"] = SEP.join((row["action"], _text(dim.get("signature")),
                                   row["client"], row["dest"]))
    return row


def fold_events(events, window_seconds: int = DEFAULT_WINDOW_S) -> list[dict]:
    """Fold telemetry events into rollup rows. Pure: no database, no clock."""
    acc: dict[tuple, dict] = {}
    for ev in events or ():
        if not isinstance(ev, dict):
            continue
        row = row_for(ev.get("kind"), ev.get("target", ""), ev.get("data") or {},
                      ev.get("ts"), window_seconds)
        if row is None:
            continue
        key = (row["window_start"], row["kind"], row["dim_key"])
        prev = acc.get(key)
        if prev is None:
            acc[key] = row
            continue
        prev["count"] += row["count"]
        prev["bytes_in"] += row["bytes_in"]
        prev["bytes_out"] += row["bytes_out"]
        for field, keep in (("first_seen", min), ("last_seen", max)):
            if row[field] and (prev[field] is None or keep(prev[field], row[field]) != prev[field]):
                prev[field] = row[field]
    return [acc[key] for key in sorted(acc)]


def upsert(conn, rows, site_id: int = SITE_ID, sensor_pk: int | None = None) -> int:
    """Add rows, summing counters on the unique (window, kind, dimension) key."""
    import json

    for row in rows:
        conn.execute(
            "INSERT INTO net_rollups (site_id, window_start, window_seconds, kind, dim_key, "
            "client, dest, domain, category, action, bucket, count, bytes_in, bytes_out, "
            "first_seen, last_seen, sensor_pk, provenance) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(site_id, window_start, kind, dim_key) DO UPDATE SET "
            "count=count+excluded.count, bytes_in=bytes_in+excluded.bytes_in, "
            "bytes_out=bytes_out+excluded.bytes_out, "
            "first_seen=CASE WHEN excluded.first_seen IS NULL THEN first_seen "
            "WHEN first_seen IS NULL OR excluded.first_seen<first_seen THEN excluded.first_seen "
            "ELSE first_seen END, "
            "last_seen=CASE WHEN excluded.last_seen IS NULL THEN last_seen "
            "WHEN last_seen IS NULL OR excluded.last_seen>last_seen THEN excluded.last_seen "
            "ELSE last_seen END, "
            "sensor_pk=COALESCE(net_rollups.sensor_pk, excluded.sensor_pk), "
            "provenance=excluded.provenance",
            (site_id, row["window_start"], row["window_seconds"], row["kind"], row["dim_key"],
             row["client"], row["dest"], row["domain"], row["category"], row["action"],
             row["bucket"], row["count"], row["bytes_in"], row["bytes_out"],
             row["first_seen"], row["last_seen"], sensor_pk,
             json.dumps(row["provenance"], separators=(",", ":"), sort_keys=True)),
        )
    return len(rows)


def store_events(conn, site_id: int, sensor_pk: int | None, events) -> int:
    """Fold accepted telemetry events, store them, then bound cardinality."""
    rows = fold_events(events)
    if not rows:
        return 0
    upsert(conn, rows, site_id, sensor_pk)
    for kind, window in sorted({(r["kind"], r["window_start"]) for r in rows
                                if r["kind"] in TOP_N_KINDS}):
        enforce_top_n(conn, site_id, kind, window)
    conn.commit()
    return len(rows)


def _magnitude(row) -> tuple:
    return (row["count"] + row["bytes_in"] + row["bytes_out"], row["count"],
            row["bytes_in"], row["bytes_out"])


def enforce_top_n(conn, site_id: int, kind: str, window: str, n: int = TOP_N) -> int:
    """Keep the n largest dimensions for each client and fold the rest into
    one `other` row. Returns how many rows were collapsed."""
    n = max(1, int(n))
    rows = conn.execute(
        "SELECT id, client, dim_key, count, bytes_in, bytes_out, first_seen, last_seen, "
        "window_seconds FROM net_rollups "
        "WHERE site_id=? AND kind=? AND window_start=? AND bucket<>'other'",
        (site_id, kind, window),
    ).fetchall()
    by_client: dict[str, list] = {}
    for row in rows:
        by_client.setdefault(row["client"], []).append(row)
    collapsed = 0
    for client, group in sorted(by_client.items()):
        if len(group) <= n:
            continue
        group.sort(key=_magnitude, reverse=True)
        rest = group[n:]
        ids = [row["id"] for row in rest]
        marks = ",".join("?" * len(ids))
        conn.execute(f"DELETE FROM net_rollups WHERE id IN ({marks})", ids)
        other = {
            "window_start": window, "window_seconds": rest[0]["window_seconds"], "kind": kind,
            "dim_key": SEP.join((client, "other")), "client": client, "dest": "",
            "domain": "", "category": "", "action": "", "bucket": "other",
            "count": sum(row["count"] for row in rest),
            "bytes_in": sum(row["bytes_in"] for row in rest),
            "bytes_out": sum(row["bytes_out"] for row in rest),
            "first_seen": min((row["first_seen"] for row in rest if row["first_seen"]), default=None),
            "last_seen": max((row["last_seen"] for row in rest if row["last_seen"]), default=None),
            "provenance": {},
        }
        upsert(conn, [other], site_id)
        collapsed += len(rest)
    return collapsed


def totals(conn, kind: str = "net.flow.rollup", since: str | None = None,
           until: str | None = None, site_id: int = SITE_ID, limit: int = 100):
    """Per-client sums for one rollup kind, largest first."""
    sql = ("SELECT client, SUM(count) AS count, SUM(bytes_in) AS bytes_in, "
           "SUM(bytes_out) AS bytes_out FROM net_rollups "
           "WHERE site_id=? AND kind=? AND bucket<>'other'")
    args: list = [site_id, kind]
    if since:
        sql += " AND window_start>=?"
        args.append(since)
    if until:
        sql += " AND window_start<?"
        args.append(until)
    sql += " GROUP BY client ORDER BY (SUM(bytes_in)+SUM(bytes_out)) DESC, client LIMIT ?"
    args.append(max(1, int(limit)))
    return conn.execute(sql, args).fetchall()


def destinations(conn, kind: str = "net.flow.rollup", since: str | None = None,
                 site_id: int = SITE_ID, limit: int = 100):
    """Per-destination sums, including the `other` bucket."""
    sql = ("SELECT dest, SUM(count) AS count, SUM(bytes_in) AS bytes_in, "
           "SUM(bytes_out) AS bytes_out FROM net_rollups "
           "WHERE site_id=? AND kind=? AND dest<>''")
    args: list = [site_id, kind]
    if since:
        sql += " AND window_start>=?"
        args.append(since)
    sql += " GROUP BY dest ORDER BY (SUM(bytes_in)+SUM(bytes_out)) DESC, dest LIMIT ?"
    args.append(max(1, int(limit)))
    return conn.execute(sql, args).fetchall()


def category_totals(conn, since: str | None = None, site_id: int = SITE_ID):
    """Allowed and blocked counts per web category."""
    sql = ("SELECT category, action, SUM(count) AS count FROM net_rollups "
           "WHERE site_id=? AND kind='web.category.rollup'")
    args: list = [site_id]
    if since:
        sql += " AND window_start>=?"
        args.append(since)
    sql += " GROUP BY category, action ORDER BY category, action"
    return conn.execute(sql, args).fetchall()


def health(conn, site_id: int = SITE_ID, limit: int = 50):
    """Latest net.health samples, newest window first."""
    return conn.execute(
        "SELECT * FROM net_rollups WHERE site_id=? AND kind='net.health' "
        "ORDER BY window_start DESC, dim_key LIMIT ?",
        (site_id, max(1, int(limit))),
    ).fetchall()


def stats(conn, site_id: int = SITE_ID) -> dict:
    row = conn.execute(
        "SELECT COUNT(*) AS rows, MIN(window_start) AS oldest, MAX(window_start) AS newest "
        "FROM net_rollups WHERE site_id=?",
        (site_id,),
    ).fetchone()
    return {"rows": row["rows"], "oldest": row["oldest"], "newest": row["newest"]}


def prune(conn, days: int = RETENTION_DAYS, now: float | None = None,
          site_id: int = SITE_ID) -> int:
    """Delete rollup windows older than the retention window."""
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    cutoff = (datetime.fromtimestamp(now, timezone.utc) - timedelta(days=max(1, int(days)))
              ).strftime(_ISO)
    cur = conn.execute(
        "DELETE FROM net_rollups WHERE site_id=? AND window_start<?", (site_id, cutoff)
    )
    conn.commit()
    return cur.rowcount
