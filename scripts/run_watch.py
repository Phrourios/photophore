#!/usr/bin/env python
"""Run watch for one user, no HTTP needed. Cron-friendly.

Usage: scripts/run_watch.py <username>
The username must exist on this instance. Email checks use that user's HIBP
key; domains are diffed against the last snapshot. Output is one JSON line.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import db as dbmod, watchlib  # noqa: E402


def main():
    if len(sys.argv) != 2:
        print(json.dumps({"error": "usage: run_watch.py <username>"}))
        return 2
    conn = dbmod.get_conn()
    dbmod.init_schema()
    user = conn.execute("SELECT id FROM users WHERE username=?", (sys.argv[1],)).fetchone()
    if user is None:
        print(json.dumps({"error": f"no such user: {sys.argv[1]}"}))
        return 1
    summary = watchlib.run_all(conn, user["id"])
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())