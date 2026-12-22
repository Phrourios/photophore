"""Alert inbox and optional multi-channel delivery.

An alert is a local row first: the console keeps the record whether or not a
channel exists. A finding opening at medium or high makes one alert; a
repeat sighting does not make another, and a resolved finding that comes
back makes a new one.

Channels are operator-only: the PHOTOPHORE_ALERT_CHANNELS TOML file (mode
0640 or stricter) and the legacy PHOTOPHORE_ALERT_WEBHOOK variable. Secrets
live only in files named by `*_file` keys. Delivery goes through
`app/egress.py`, so each host is on the allowlist (added from the channel
config only), each call is ledgered, and token paths never reach the ledger.

Per channel and alert, `alert_deliveries` holds the state. Each channel has
a min_severity and optional kinds filter and a rate limit (default 10
messages per 10 minutes). Alerts over the limit are held and one digest is
sent at the window end.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from . import alert_channels, learning, outbox
from .auth import now_iso

MIN_SEVERITY = ("medium", "high")
MAX_TEXT = 500
MAX_TITLE = 200
BATCH = 50
TEST_SETTING_PREFIX = "alert_test:"


def unread_count(conn) -> int:
    row = conn.execute("SELECT COUNT(*) FROM alerts WHERE state='new'").fetchone()
    return int(row[0]) if row else 0


def inbox_summary(conn) -> dict:
    """Unread total, actionable unread (not learning-only), and actionable high."""
    row = conn.execute(
        "SELECT COUNT(*), "
        "COALESCE(SUM(CASE WHEN delivery != 'learning' THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN delivery != 'learning' AND severity='high' THEN 1 ELSE 0 END), 0) "
        "FROM alerts WHERE state='new'"
    ).fetchone()
    if row is None:
        return {"unread": 0, "actionable": 0, "high": 0}
    return {"unread": int(row[0]), "actionable": int(row[1]), "high": int(row[2])}


def _insert_alert(conn, *, finding_id, severity: str, kind: str, target: str,
                  title: str, delivery: str) -> int | None:
    ts = now_iso()
    kind = str(kind or "")[:40]
    target = str(target or "")[:MAX_TITLE]
    title = str(title or "")[:MAX_TITLE]
    cur = conn.execute(
        "INSERT INTO alerts (ts, finding_id, severity, kind, target, title, state, delivery) "
        "VALUES (?,?,?,?,?,?, 'new', ?)",
        (ts, finding_id, severity, kind, target, title, delivery),
    )
    alert_pk = int(cur.lastrowid or 0)
    outbox.write(conn, "alert", f"alert:{alert_pk}", {
        "alert_id": alert_pk, "finding_id": finding_id,
        "severity": severity, "kind": kind, "target": target,
        "title": title, "state": "new", "ts": ts,
    }, ts=ts)
    return cur.lastrowid


def record(conn, finding: dict) -> int | None:
    """Insert one alert for a new or reopened finding.

    In learning mode only never-normal classes go to channels. Other
    medium and high findings stay in the local inbox with delivery
    "learning" and are never sent. In production, non-never-normal alerts
    come from the baseline triggers in learning.tick, so this returns None.
    Severity is filtered here; any database error propagates to the caller.
    """
    if finding.get("severity") not in MIN_SEVERITY:
        return None
    kind = str(finding.get("kind", ""))[:40]
    code = str(finding.get("code") or "")
    exposure = str(finding.get("exposure") or "")
    payload = {"exposure": exposure} if exposure else None
    mode = learning.mode_of(conn)
    never = learning.is_never_normal(kind, code, payload)
    if mode == learning.MODE_LEARNING:
        if never:
            delivery = "pending" if alert_channels.has_channels() else "local"
        else:
            delivery = "learning"
    else:
        if not never:
            return None
        delivery = "pending" if alert_channels.has_channels() else "local"
    return _insert_alert(conn, finding_id=finding.get("id"), severity=finding["severity"],
                         kind=kind, target=str(finding.get("target", "")),
                         title=str(finding.get("title", "")), delivery=delivery)


def record_alert(conn, *, kind: str, severity: str, target: str, title: str,
                 finding_id=None, delivery: str | None = None) -> int | None:
    """Insert one alert row for a baseline trigger or a never-normal event.

    Pass delivery only to force a value such as "learning"; the default is
    pending when channels exist, otherwise local. Channels and rate limits
    apply to every pending row through deliver_pending().
    """
    if severity not in MIN_SEVERITY:
        return None
    if delivery is None:
        delivery = "pending" if alert_channels.has_channels() else "local"
    return _insert_alert(conn, finding_id=finding_id, severity=severity, kind=kind,
                         target=target, title=title, delivery=delivery)


def list_alerts(conn, limit: int = 200, state: str = "", severity: str = "",
                delivery: str = "", q: str = "") -> list[dict]:
    sql = "SELECT * FROM alerts"
    where: list[str] = []
    args: list = []
    if state in ("new", "read"):
        where.append("state=?")
        args.append(state)
    if severity in ("medium", "high"):
        where.append("severity=?")
        args.append(severity)
    if delivery == "learning":
        where.append("delivery=?")
        args.append("learning")
    elif delivery == "live":
        where.append("delivery != ?")
        args.append("learning")
    needle = str(q or "").strip().lower()[:200]
    if needle:
        escaped = needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("(LOWER(target) LIKE ? ESCAPE '\\' OR LOWER(title) LIKE ? ESCAPE '\\' "
                     "OR LOWER(kind) LIKE ? ESCAPE '\\')")
        pattern = f"%{escaped}%"
        args.extend([pattern, pattern, pattern])
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(int(limit), 500)))
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


def retry_failed(conn) -> int:
    cur = conn.execute(
        "UPDATE alerts SET delivery='pending', delivery_note=NULL WHERE delivery='failed'"
    )
    conn.execute(
        "UPDATE alert_deliveries SET state='pending', note=NULL, sent_at=NULL WHERE state='failed'"
    )
    conn.commit()
    return cur.rowcount


def failed_count(conn) -> int:
    row = conn.execute("SELECT COUNT(*) FROM alerts WHERE delivery='failed'").fetchone()
    return int(row[0]) if row else 0


def mark_read(conn, alert_pk: int) -> None:
    conn.execute("UPDATE alerts SET state='read' WHERE id=?", (alert_pk,))
    conn.commit()


def mark_all_read(conn) -> int:
    cur = conn.execute("UPDATE alerts SET state='read' WHERE state='new'")
    conn.commit()
    return cur.rowcount


def _parse_iso(value: str) -> float:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds")


def _over_rate(conn, channel, now: float) -> bool:
    window_start = _iso(now - channel.rate_window)
    row = conn.execute(
        "SELECT COUNT(*) FROM alert_deliveries WHERE channel=? AND state IN ('sent','digested') "
        "AND sent_at IS NOT NULL AND sent_at >= ?",
        (channel.name, window_start),
    ).fetchone()
    return int(row[0]) >= channel.rate_limit


def _send_and_record(conn, user_id, channel, notice, row_id: int, client_factory,
                     smtp_factory, result: dict) -> None:
    ok, note = alert_channels.send_channel(
        conn, user_id, channel, notice, client_factory=client_factory,
        smtp_factory=smtp_factory)
    if ok:
        conn.execute(
            "UPDATE alert_deliveries SET state='sent', note=?, sent_at=? WHERE id=?",
            (note[:200], now_iso(), row_id),
        )
        result["sent"] += 1
    else:
        conn.execute(
            "UPDATE alert_deliveries SET state='failed', note=? WHERE id=?",
            (note[:200], row_id),
        )
        result["failed"] += 1
    conn.commit()


def _maybe_digest(conn, user_id, channel, client_factory, smtp_factory,
                  result: dict) -> list[int]:
    """Send one digest for held alerts when the rate window ends."""
    now = time.time()
    held = conn.execute(
        "SELECT d.id, d.alert_id, d.created_at, a.severity FROM alert_deliveries d "
        "JOIN alerts a ON a.id=d.alert_id WHERE d.channel=? AND d.state='held' ORDER BY d.id",
        (channel.name,),
    ).fetchall()
    if not held:
        return []
    window_start = _iso(now - channel.rate_window)
    recent = conn.execute(
        "SELECT sent_at FROM alert_deliveries WHERE channel=? AND state IN ('sent','digested') "
        "AND sent_at IS NOT NULL AND sent_at >= ? ORDER BY sent_at LIMIT 1",
        (channel.name, window_start),
    ).fetchone()
    if recent is not None:
        end = _parse_iso(recent["sent_at"]) + channel.rate_window
        if now < end:
            return []
    # No send in the current window: the window that held these alerts ended.
    high = sum(1 for h in held if h["severity"] == "high")
    medium = len(held) - high
    notice = alert_channels.digest_notice(len(held), high, medium)
    ok, note = alert_channels.send_channel(
        conn, user_id, channel, notice, client_factory=client_factory,
        smtp_factory=smtp_factory)
    ids = [int(h["id"]) for h in held]
    if ok:
        stamp = now_iso()
        conn.executemany(
            "UPDATE alert_deliveries SET state='digested', note=?, sent_at=? WHERE id=?",
            [(note[:200], stamp, i) for i in ids],
        )
        result["sent"] += 1
    else:
        conn.executemany(
            "UPDATE alert_deliveries SET state='failed', note=? WHERE id=?",
            [(note[:200], i) for i in ids],
        )
        result["failed"] += 1
    conn.commit()
    return [int(h["alert_id"]) for h in held]


def _refresh_alert(conn, alert_id: int) -> None:
    """Fold per-channel rows into the alerts row the inbox shows."""
    rows = conn.execute(
        "SELECT channel, state, note, sent_at FROM alert_deliveries WHERE alert_id=? ORDER BY id",
        (alert_id,),
    ).fetchall()
    if not rows:
        conn.execute(
            "UPDATE alerts SET delivery='local', delivery_note=NULL, delivered_at=NULL WHERE id=?",
            (alert_id,),
        )
        conn.commit()
        return
    states = [r["state"] for r in rows]
    if any(s in ("pending", "held") for s in states):
        delivery = "pending"
    elif any(s == "failed" for s in states):
        delivery = "failed"
    else:
        delivery = "sent"
    notes: list[str] = []
    for r in rows:
        if r["note"] and r["note"] not in notes:
            notes.append(r["note"])
    note = "; ".join(notes)[:200] or None
    sent_at = None
    if delivery == "sent":
        sent_at = max((r["sent_at"] for r in rows if r["sent_at"]), default=None)
    conn.execute(
        "UPDATE alerts SET delivery=?, delivery_note=?, delivered_at=? WHERE id=?",
        (delivery, note, sent_at, alert_id),
    )
    conn.commit()


def deliver_pending(conn, user_id: int, client_factory=None, smtp_factory=None) -> dict:
    """Send unsent alerts through every configured channel.

    `user_id` owns the ledger rows; pass the admin who runs the drain, not a
    sensor. Failed sends are not retried in a loop: the note says why, and
    the local alert row stays. Per-channel rate limits hold extra alerts and
    send one digest at the window end.
    """
    result: dict = {"pending": 0, "sent": 0, "failed": 0}
    channels, errors = alert_channels.load_all_channels()
    if errors:
        result["errors"] = errors
    if not channels:
        if not errors:
            # A row queued by another process or before channels were removed
            # falls back to the local inbox instead of staying pending forever.
            conn.execute(
                "UPDATE alerts SET delivery='local', delivery_note=NULL, delivered_at=NULL "
                "WHERE delivery='pending'"
            )
            conn.commit()
        return result
    by_name = {c.name: c for c in channels}
    rows = conn.execute(
        "SELECT * FROM alerts WHERE delivery='pending' ORDER BY id LIMIT ?", (BATCH,)
    ).fetchall()
    result["pending"] = len(rows)
    if not rows:
        return result

    now = time.time()
    stamp = now_iso()
    affected: set[int] = set()
    for row in rows:
        alert = dict(row)
        affected.add(int(alert["id"]))
        for channel in channels:
            if not channel.allows(alert):
                continue
            conn.execute(
                "INSERT OR IGNORE INTO alert_deliveries "
                "(alert_id, channel, state, created_at) VALUES (?,?,?,?)",
                (alert["id"], channel.name, "pending", stamp),
            )
        conn.commit()

    for row in rows:
        alert = dict(row)
        pending_rows = conn.execute(
            "SELECT * FROM alert_deliveries WHERE alert_id=? AND state='pending' ORDER BY id",
            (alert["id"],),
        ).fetchall()
        for delivery_row in pending_rows:
            channel = by_name.get(delivery_row["channel"])
            if channel is None:
                conn.execute("DELETE FROM alert_deliveries WHERE id=?", (delivery_row["id"],))
                conn.commit()
                continue
            if _over_rate(conn, channel, now):
                conn.execute(
                    "UPDATE alert_deliveries SET state='held', note='rate limit' WHERE id=?",
                    (delivery_row["id"],),
                )
                conn.commit()
                continue
            notice = alert_channels.alert_notice(alert)
            _send_and_record(conn, user_id, channel, notice, int(delivery_row["id"]),
                             client_factory, smtp_factory, result)

    for channel in channels:
        for alert_id in _maybe_digest(conn, user_id, channel, client_factory,
                                      smtp_factory, result):
            affected.add(alert_id)

    for alert_id in sorted(affected):
        _refresh_alert(conn, alert_id)
    return result


def _test_setting(conn, name: str) -> dict | None:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (TEST_SETTING_PREFIX + name,)).fetchone()
    if row is None:
        return None
    try:
        data = json.loads(row["value"])
    except (TypeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _save_test_setting(conn, name: str, ok: bool, note: str) -> None:
    payload = {"ok": bool(ok), "status": "sent" if ok else "failed",
               "note": note[:200], "ts": now_iso()}
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (TEST_SETTING_PREFIX + name, json.dumps(payload)),
    )
    conn.commit()


def send_test(conn, user_id: int, name: str, client_factory=None,
              smtp_factory=None) -> dict:
    """Send one test message through the named channel. Never returns secrets."""
    channels, _ = alert_channels.load_all_channels()
    channel = next((c for c in channels if c.name == name), None)
    if channel is None:
        return {"channel": name, "ok": False, "note": "unknown channel"}
    ok, note = alert_channels.send_channel(
        conn, user_id, channel, alert_channels.test_notice(),
        client_factory=client_factory, smtp_factory=smtp_factory)
    _save_test_setting(conn, name, ok, note)
    return {"channel": name, "ok": ok, "note": note}


def channel_status(conn) -> dict:
    """Channels for the admin page and CLI --list: no secrets."""
    channels, errors = alert_channels.load_all_channels()
    items = []
    for channel in channels:
        last = None
        row = conn.execute(
            "SELECT state, note, sent_at, created_at FROM alert_deliveries "
            "WHERE channel=? ORDER BY id DESC LIMIT 1",
            (channel.name,),
        ).fetchone()
        if row is not None:
            last = {"state": row["state"], "note": row["note"] or "",
                    "ts": row["sent_at"] or row["created_at"]}
        test = _test_setting(conn, channel.name)
        if test is not None and (last is None or test.get("ts", "") >= last["ts"]):
            last = {"state": test.get("status", "failed"), "note": test.get("note", ""),
                    "ts": test.get("ts", "")}
        items.append({
            "name": channel.name,
            "type": channel.type,
            "min_severity": channel.min_severity,
            "kinds": list(channel.kinds),
            "rate_limit": channel.rate_limit,
            "rate_window": channel.rate_window,
            "target": alert_channels.mask_target(channel),
            "last": last,
        })
    return {"channels": items, "errors": errors}
