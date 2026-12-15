"""Alert inbox and optional webhook delivery.

An alert is a local row first: the console keeps the record whether or not a
webhook exists. A finding opening at medium or high makes one alert; a
repeat sighting does not make another, and a resolved finding that comes
back makes a new one.

The webhook is operator-only (`PHOTOPHORE_ALERT_WEBHOOK`) and https-only.
Delivery goes through `app/egress.py`, so the host must be on the allowlist
(it is added from the variable), the call is ledgered, and the token in a
webhook path is never written to the ledger.
"""
import json
import re

from . import config, outbox
from .auth import now_iso

MIN_SEVERITY = ("medium", "high")
MAX_TEXT = 500
MAX_TITLE = 200
BATCH = 50


def unread_count(conn) -> int:
    row = conn.execute("SELECT COUNT(*) FROM alerts WHERE state='new'").fetchone()
    return int(row[0]) if row else 0


def record(conn, finding: dict) -> int | None:
    """Insert one alert for a new or reopened finding.

    Severity is filtered here; any database error propagates to the caller.
    """
    if finding.get("severity") not in MIN_SEVERITY:
        return None
    delivery = "pending" if config.ALERT_WEBHOOK else "local"
    ts = now_iso()
    kind = str(finding.get("kind", ""))[:40]
    target = str(finding.get("target", ""))[:MAX_TITLE]
    title = str(finding.get("title", ""))[:MAX_TITLE]
    cur = conn.execute(
        "INSERT INTO alerts (ts, finding_id, severity, kind, target, title, state, delivery) "
        "VALUES (?,?,?,?,?,?, 'new', ?)",
        (ts, finding.get("id"), finding["severity"], kind, target, title, delivery),
    )
    alert_pk = int(cur.lastrowid or 0)
    outbox.write(conn, "alert", f"alert:{alert_pk}", {
        "alert_id": alert_pk, "finding_id": finding.get("id"),
        "severity": finding["severity"], "kind": kind, "target": target,
        "title": title, "state": "new", "ts": ts,
    }, ts=ts)
    return cur.lastrowid


def list_alerts(conn, limit: int = 200, state: str = "") -> list[dict]:
    sql = "SELECT * FROM alerts"
    args: list = []
    if state in ("new", "read"):
        sql += " WHERE state=?"
        args.append(state)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(int(limit), 500)))
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


def retry_failed(conn) -> int:
    cur = conn.execute(
        "UPDATE alerts SET delivery='pending', delivery_note=NULL WHERE delivery='failed'"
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


def _payload(webhook: str) -> tuple[str, str] | tuple[None, None]:
    """Split the webhook into (host, path with query)."""
    parts = config.webhook_parts(webhook)
    return parts if parts else (None, None)


def _message(alert: dict) -> str:
    text = f"[{alert['severity']}] {alert['title']} | {alert['target']}"
    return text[:MAX_TEXT]


def _request_for(host: str, alert: dict) -> tuple[dict, bytes]:
    text = _message(alert)
    name = (host or "").lower()
    if "discord" in name:
        body = json.dumps({"content": text}).encode("utf-8")
        return {"Content-Type": "application/json"}, body
    if name == "ntfy.sh" or name.startswith("ntfy."):
        title = re.sub(r"[\r\n]+", " ", alert["title"])
        title = title.encode("ascii", "replace").decode("ascii")[:120]
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Title": title,
            "Tags": alert["severity"],
        }
        return headers, text.encode("utf-8")
    body = json.dumps(
        {
            "text": text,
            "severity": alert["severity"],
            "title": alert["title"],
            "target": alert["target"],
        }
    ).encode("utf-8")
    return {"Content-Type": "application/json"}, body


def deliver_pending(conn, user_id: int, client_factory=None) -> dict:
    """Send unsent alerts through the operator webhook.

    `user_id` owns the ledger rows; pass the admin who runs the drain, not a
    sensor. Failed sends are not retried in a loop: the note says why, and
    the local alert row stays. A fixed webhook applies to new alerts.
    """
    result = {"pending": 0, "sent": 0, "failed": 0}
    if not config.ALERT_WEBHOOK:
        return result
    from . import egress  # kept out of the ingest process import path
    rows = conn.execute(
        "SELECT * FROM alerts WHERE delivery='pending' ORDER BY id LIMIT ?", (BATCH,)
    ).fetchall()
    result["pending"] = len(rows)
    host, path = _payload(config.ALERT_WEBHOOK)
    if not host:
        for row in rows:
            _finish(conn, row["id"], "failed", "webhook has no host")
            result["failed"] += 1
        return result

    # The path usually holds the webhook token. Keep it out of the ledger.
    ledger_url = f"https://{host}/..."
    for row in rows:
        alert = dict(row)
        headers, body = _request_for(host, alert)
        try:
            resp = egress.fetch(
                conn, user_id, host, "alert webhook", method="POST", path=path,
                headers=headers, content=body, timeout=8,
                client_factory=client_factory, ledger_url=ledger_url,
                redact_error_note=True,
            )
            if 200 <= resp.status_code < 300:
                _finish(conn, row["id"], "sent", f"http {resp.status_code}", sent=True)
                result["sent"] += 1
            else:
                _finish(conn, row["id"], "failed", f"http {resp.status_code}")
                result["failed"] += 1
        except Exception as exc:  # the token must not reach the note
            _finish(conn, row["id"], "failed", type(exc).__name__[:200])
            result["failed"] += 1
    return result


def _finish(conn, alert_pk: int, state: str, note: str, sent: bool = False) -> None:
    conn.execute(
        "UPDATE alerts SET delivery=?, delivery_note=?, delivered_at=? WHERE id=?",
        (state, note[:200], now_iso() if sent else None, alert_pk),
    )
    conn.commit()
