#!/usr/bin/env python3
"""One day of the v0.1 seven-day soak: measure, compare with the seeded exposures, log.

Run once a day (a systemd timer or cron) on the soak box. It only reads: the hub
database is opened read-only, and the process table comes from /proc. It writes
two files in --out:

    day-YYYY-MM-DD.json   every number for that day
    LOG.md                one table row per day, appended

The v0.1 exit criteria it checks (docs/ROADMAP.md, "v0.1: exposure truth"):

    6 of 6 seeded exposures found      seeded.json lists each one
    0 false criticals                  an open `high` finding whose target is
                                       not seeded and not listed as known_real
    idle RAM under 1 GB                summed resident memory of the hub processes
    every outbound call in the ledger  outbound calls today, from the egress ledger

The highest finding severity is `high`; it stands in for "critical".

seeded.json:

    {"seeded": [{"id": "S1", "target": "192.168.1.42:11434", "kind": "ai.exposure",
                 "note": "Ollama on all interfaces, no auth"}, ...],
     "known_real": ["192.168.1.20:8006"]}

A seeded exposure counts as found when an open finding's target contains its
`target` text and, when `kind` is given, the finding's kind matches.

Standard library only. Python 3.12 or later.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

RAM_LIMIT_MB = 1024
LOG_HEADER = (
    "| Day | Date (UTC) | Seeded found | False high | Open findings (h/m/l/i) | Alerts 24 h | "
    "Events 24 h | Outbound 24 h | RAM MB | DB MB | Disk free GB | Pass |\n"
    "|---|---|---|---|---|---|---|---|---|---|---|---|\n"
)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def process_rss_mb(pattern: str, proc: Path = Path("/proc")) -> tuple[float, list[dict]]:
    """Sum VmRSS of every process whose command line matches `pattern`."""
    rx = re.compile(pattern)
    total_kb, found = 0, []
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmd = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace").strip()
            if not cmd or not rx.search(cmd) or "soak_day" in cmd:
                continue
            rss = next((int(line.split()[1]) for line in (entry / "status").read_text().splitlines()
                        if line.startswith("VmRSS:")), 0)
        except (OSError, ValueError, StopIteration):
            continue
        total_kb += rss
        found.append({"pid": int(entry.name), "rss_mb": round(rss / 1024, 1), "cmd": cmd[:160]})
    return round(total_kb / 1024, 1), sorted(found, key=lambda p: p["pid"])


def _count(conn, sql: str, args=()) -> int:
    try:
        return int(conn.execute(sql, args).fetchone()[0] or 0)
    except sqlite3.Error:
        return 0


def hub_numbers(db: Path, since: str) -> dict:
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        events = {r["kind"]: r["n"] for r in conn.execute(
            "SELECT kind, COUNT(*) AS n FROM events WHERE received_at>=? GROUP BY kind ORDER BY kind", (since,))}
        findings = [dict(r) for r in conn.execute(
            "SELECT id, kind, severity, target, title, first_seen, last_seen FROM findings WHERE state='open'")]
        by_sev = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in ("high", "medium", "low", "info")}
        version = _count(conn, "PRAGMA user_version")
        return {
            "schema_version": version,
            "events_24h": events,
            "events_24h_total": sum(events.values()),
            "alerts_24h": _count(conn, "SELECT COUNT(*) FROM alerts WHERE ts>=?", (since,)),
            "outbound_24h": _count(conn, "SELECT COUNT(*) FROM ledger WHERE ts>=?", (since,)),
            "outbound_total": _count(conn, "SELECT COUNT(*) FROM ledger"),
            "open_findings": by_sev,
            "findings": findings,
            "sensors_active": _count(conn, "SELECT COUNT(*) FROM sensors WHERE revoked_at IS NULL"),
            "last_event": (conn.execute("SELECT MAX(received_at) FROM events").fetchone() or [None])[0],
        }
    finally:
        conn.close()


def compare(findings: list[dict], seeded: dict) -> dict:
    """Which seeded exposures were found, and which open high findings are false."""
    results = []
    for item in seeded.get("seeded", []):
        hits = [f for f in findings if item["target"] in f["target"]
                and (not item.get("kind") or f["kind"] == item["kind"])]
        results.append({"id": item.get("id"), "target": item["target"], "kind": item.get("kind"),
                        "found": bool(hits), "finding_ids": [f["id"] for f in hits]})
    seeded_targets = [item["target"] for item in seeded.get("seeded", [])]
    known = seeded_targets + list(seeded.get("known_real", []))
    false_high = [f for f in findings if f["severity"] == "high"
                  and not any(t in f["target"] for t in known)]
    return {"seeded": results, "found": sum(r["found"] for r in results), "of": len(results),
            "false_high": [{k: f[k] for k in ("id", "kind", "target", "title")} for f in false_high]}


def day_number(out: Path, start: str | None) -> int:
    if start:
        first = datetime.strptime(start, "%Y-%m-%d").date()
        return (datetime.now(timezone.utc).date() - first).days + 1
    return len(list(out.glob("day-*.json"))) + 1


def run(args) -> dict:
    now = datetime.now(timezone.utc)
    since = _iso(now - timedelta(hours=24))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    seeded = json.loads(Path(args.seeded).read_text(encoding="utf-8")) if args.seeded else {"seeded": []}
    hub = hub_numbers(Path(args.db), since)
    rss, procs = process_rss_mb(args.process)
    data_dir = Path(args.db).parent
    usage = shutil.disk_usage(data_dir)
    db_mb = round(sum(p.stat().st_size for p in data_dir.glob(Path(args.db).name + "*")) / 2**20, 1)
    cmp = compare(hub.pop("findings"), seeded)
    day = day_number(out, args.start)
    checks = {
        "seeded_all_found": cmp["of"] > 0 and cmp["found"] == cmp["of"],
        "no_false_high": not cmp["false_high"],
        "ram_under_1gb": 0 < rss < RAM_LIMIT_MB,
        "hub_reporting": bool(hub["last_event"]) and hub["last_event"] >= since,
    }
    record = {
        "day": day, "date": now.strftime("%Y-%m-%d"), "measured_at": _iso(now), "window_since": since,
        "hub": hub, "seeded": cmp, "ram_mb": rss, "processes": procs,
        "db_mb": db_mb, "disk_free_gb": round(usage.free / 2**30, 1),
        "checks": checks, "pass": all(checks.values()),
        "notes": args.note or "",
    }
    (out / f"day-{record['date']}.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n",
                                                    encoding="utf-8")
    log = out / "LOG.md"
    if not log.exists():
        log.write_text("# Seven-day soak log\n\nWritten by `scripts/soak_day.py`, one row per day. "
                       "Day files hold every number.\n\n" + LOG_HEADER, encoding="utf-8")
    sev = hub["open_findings"]
    with log.open("a", encoding="utf-8") as fh:
        fh.write(f"| {day} | {record['date']} | {cmp['found']}/{cmp['of']} | {len(cmp['false_high'])} | "
                 f"{sev['high']}/{sev['medium']}/{sev['low']}/{sev['info']} | {hub['alerts_24h']} | "
                 f"{hub['events_24h_total']} | {hub['outbound_24h']} | {rss} | {db_mb} | "
                 f"{record['disk_free_gb']} | {'yes' if record['pass'] else 'no'} |\n")
    return record


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--db", default=os.environ.get("PHOTOPHORE_DATA", "data") + "/photophore.db",
                    help="the hub database (opened read-only)")
    ap.add_argument("--seeded", help="seeded.json: the planted exposures and known real findings")
    ap.add_argument("--out", default="docs/soak", help="folder for day files and LOG.md")
    ap.add_argument("--start", help="first soak day, YYYY-MM-DD (default: count the day files)")
    ap.add_argument("--process", default=r"uvicorn app\.(main|ingest)|run_(hub|ingest|alerts|watch|integrations)\.py",
                    help="regex for the hub's process command lines")
    ap.add_argument("--note", help="free text for this day, such as a restart or an upgrade")
    args = ap.parse_args(argv)
    if not Path(args.db).is_file():
        print(f"soak: no hub database at {args.db}", file=sys.stderr)
        return 2
    record = run(args)
    print(json.dumps({"day": record["day"], "pass": record["pass"], "checks": record["checks"],
                      "seeded": f"{record['seeded']['found']}/{record['seeded']['of']}",
                      "false_high": len(record["seeded"]["false_high"]), "ram_mb": record["ram_mb"]}))
    return 0 if record["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
