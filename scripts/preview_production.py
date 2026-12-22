#!/usr/bin/env python3
"""What would production mode have alerted on? Replay a hub's own events.

  .venv/bin/python scripts/preview_production.py --db data/photophore.db

Learns from the first part of the event log, starts production, then feeds the
rest in the order it arrived. The database is opened read-only. Events and
sensor names go to a temporary copy that is deleted at the end; sensor keys and
accounts are not read, and nothing is sent.

Use it before you press Start production, and as a release gate: a seeded soak
never restarts a process or edits a file, a real network does both all day.
"""
import argparse
import json
import os
import re
import sqlite3
import sys
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

GATE = 1.0  # release gate, 2026-12-15: alerts per day that are not never-normal


def _iso(stamp: datetime) -> str:
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


def load(path: Path) -> tuple[list[dict], list[dict]]:
    source = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    source.row_factory = sqlite3.Row
    try:
        source.execute("BEGIN")
        return ([dict(r) for r in source.execute("SELECT * FROM events ORDER BY id")],
                [dict(r) for r in source.execute("SELECT * FROM sensors")])
    finally:
        source.close()


def _insert(conn, table: str, row: dict) -> None:
    names = ",".join(row)
    conn.execute(f"INSERT INTO {table} ({names}) VALUES ({','.join('?' * len(row))})",
                 tuple(row.values()))


def preview(events: list[dict], sensors: list[dict], learn_days: float) -> dict:
    """Run the replay in the scratch data directory set up by main()."""
    from app import certcheck, db, findings, learning

    certcheck.check = lambda conn: None  # this machine's certificate is not part of the replay
    db.init_schema()
    conn = db.get_conn()
    first, last = _time(events[0]["received_at"]), _time(events[-1]["received_at"])
    split = first + timedelta(days=learn_days)
    clock = [first.timestamp()]
    learning._CLOCK = lambda: clock[0]
    for sensor in sensors:
        # A past key error is state, not an event, so it cannot be replayed.
        _insert(conn, "sensors", dict(sensor, last_error=None, last_error_at=None))
    before = [e for e in events if _time(e["received_at"]) < split]
    after = [e for e in events if _time(e["received_at"]) >= split]
    if not before or not after:
        raise ValueError("the event log does not reach past the learning days")
    learning.state(conn)
    for event in before:
        _insert(conn, "events", event)
    conn.commit()
    clock[0] = split.timestamp()
    findings.derive(conn)
    if learning.mode_of(conn) == learning.MODE_LEARNING:
        learning.end_early(conn, "preview")
        learning.start_production(conn, "preview")
    base = conn.execute("SELECT COALESCE(MAX(id),0) FROM alerts").fetchone()[0]
    batches: dict[str, list[dict]] = {}
    for event in after:
        batches.setdefault(event["received_at"][:16], []).append(event)
    for batch in batches.values():
        for event in batch:
            _insert(conn, "events", event)
        conn.commit()
        clock[0] = _time(batch[-1]["received_at"]).timestamp()
        findings.derive(conn)
    never = learning.never_keys(conn)
    keys = {r["id"]: r["key"] for r in conn.execute("SELECT id, key FROM findings")}
    classes: Counter = Counter()
    urgent = 0
    for row in conn.execute("SELECT * FROM alerts WHERE id>?", (base,)):
        if keys.get(row["finding_id"]) in never:
            urgent += 1
        classes[f"{row['kind']}: {re.sub(r'[0-9]+', 'N', row['title'])[:110]}"] += 1
    total = sum(classes.values())
    days = max((last - split).total_seconds() / 86400, 1 / 24)
    rate = (total - urgent) / days
    return {
        "events": len(events), "learned_from": _iso(first), "production_from": _iso(split),
        "until": _iso(last), "production_days": round(days, 2), "alerts": total,
        "never_normal": urgent, "other_per_day": round(rate, 2), "gate_per_day": GATE,
        "gate": "pass" if rate <= GATE else "fail",
        "top": [{"count": n, "alert": name} for name, n in classes.most_common(15)],
        "open_findings": conn.execute(
            "SELECT COUNT(*) FROM findings WHERE state='open'").fetchone()[0],
        "not_checked": ["sensor key errors (state, not events)"]
        + (["a full learning period: fewer than 7 days were learned"] if learn_days < 7 else []),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--db", type=Path, required=True, help="the hub database, or a plain backup of it")
    ap.add_argument("--learn-days", type=float, help="days to learn from (default: 70%% of the log)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if not args.db.is_file():
        print(f"no database at {args.db}", file=sys.stderr)
        return 2
    events, sensors = load(args.db)
    if len(events) < 2:
        print("the database holds no events to replay", file=sys.stderr)
        return 2
    span = (_time(events[-1]["received_at"]) - _time(events[0]["received_at"])).total_seconds() / 86400
    learn = args.learn_days if args.learn_days is not None else span * 0.7
    with tempfile.TemporaryDirectory(prefix="photophore-preview-") as scratch:
        # Set before any app module is imported: the replay must never open
        # the real data directory.
        os.environ["PHOTOPHORE_DATA"] = scratch
        os.environ["PHOTOPHORE_KEK_FILE"] = str(Path(scratch) / "hub.kek")
        for name in ("PHOTOPHORE_ALERT_CHANNELS", "PHOTOPHORE_ALERT_WEBHOOK", "CREDENTIALS_DIRECTORY"):
            os.environ.pop(name, None)
        try:
            result = preview(events, sensors, learn)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['events']} events. Learned until {result['production_from']}, "
              f"then {result['production_days']} days of production.")
        print(f"{result['alerts']} alerts, {result['never_normal']} of them never-normal.")
        print(f"{result['other_per_day']} other alerts per day. Gate: {GATE:g} or fewer. "
              f"{result['gate'].upper()}")
        for row in result["top"]:
            print(f"  {row['count']:5}  {row['alert']}")
        for item in result["not_checked"]:
            print(f"Not checked: {item}")
    return 0 if result["gate"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
