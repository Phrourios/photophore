#!/usr/bin/env python3
"""Send queued alert copies through the operator webhook.

Run from a timer. Without PHOTOPHORE_ALERT_WEBHOOK, alerts stay local and
this script prints zeros; it never invents a destination.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import alerts, db


def main() -> int:
    conn = db.get_conn()
    db.init_schema()
    row = conn.execute("SELECT id FROM users WHERE is_admin=1 ORDER BY id LIMIT 1").fetchone()
    if row is None:
        print(json.dumps({"error": "no admin account exists"}))
        return 1
    result = alerts.deliver_pending(conn, row["id"])
    print(json.dumps(result))
    return 0 if result["failed"] == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
