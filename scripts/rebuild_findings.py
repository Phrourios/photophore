#!/usr/bin/env python3
"""Rebuild findings after an upgrade when the stored rules version is stale.

Run by install-appliance.sh after the services restart. It is an admin
action: the installer is run by the operator. It does nothing when the
stored rules version already matches the code.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import db, findings


def main() -> int:
    conn = db.get_conn()
    if not findings.rules_stale(conn):
        print("findings: rules current")
        return 0
    counts = findings.rebuild(conn)
    print(f"findings: rebuilt under rules {findings.RULES_VERSION}: {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
