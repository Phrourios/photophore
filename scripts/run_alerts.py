#!/usr/bin/env python3
"""Drain queued alert copies, list channels, or send a channel test.

Run from a timer with no arguments. `--list` prints the configured channels
with secrets masked. `--test NAME` sends one test message through that
channel. Without channels or PHOTOPHORE_ALERT_WEBHOOK, alerts stay local and
the drain prints zeros; it never invents a destination.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import alerts, db


def _admin_id(conn) -> int | None:
    row = conn.execute("SELECT id FROM users WHERE is_admin=1 ORDER BY id LIMIT 1").fetchone()
    return int(row["id"]) if row else None


def _cmd_list(conn) -> int:
    status = alerts.channel_status(conn)
    for err in status["errors"]:
        print(f"config error: {err}")
    for ch in status["channels"]:
        kinds = ",".join(ch["kinds"]) if ch["kinds"] else "all"
        last = ch["last"]
        tail = f"last={last['state']} {last['note']}".strip() if last else "last=never"
        print(f"{ch['name']}  {ch['type']}  min={ch['min_severity']}  kinds={kinds}  "
              f"rate={ch['rate_limit']}/{ch['rate_window']}s  target={ch['target']}  {tail}")
    if not status["channels"] and not status["errors"]:
        print("no alert channels configured")
    return 0 if not status["errors"] else 1


def _cmd_test(conn, name: str) -> int:
    admin_id = _admin_id(conn)
    if admin_id is None:
        print(json.dumps({"skipped": "no admin account yet"}))
        return 0
    result = alerts.send_test(conn, admin_id, name)
    print(json.dumps(result))
    return 0 if result["ok"] else 2


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Photophore alert drain and channel tools.")
    parser.add_argument("--list", action="store_true", help="list channels with secrets masked")
    parser.add_argument("--test", metavar="CHANNEL", help="send one test message to a channel")
    args = parser.parse_args(argv)

    conn = db.get_conn()
    db.init_schema()
    if args.list:
        return _cmd_list(conn)
    if args.test:
        return _cmd_test(conn, args.test)
    admin_id = _admin_id(conn)
    if admin_id is None:
        print(json.dumps({"skipped": "no admin account yet"}))
        return 0
    result = alerts.deliver_pending(conn, admin_id)
    print(json.dumps(result))
    return 0 if result["failed"] == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
