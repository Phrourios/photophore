#!/usr/bin/env python3
"""Verify the audit log hash chain.

Exit 0: the chain is intact. Exit 1: a row is broken, the table is
missing, or the schema is newer than this release. Exit 2: usage error, including a database that does not exist.

Prints the row count and the last hash. With --db, checks that file
instead of the configured data directory.
"""
import argparse
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify the audit log hash chain of a Photophore database.")
    parser.add_argument("--db", help="path to photophore.db (default: the configured data dir)")
    args = parser.parse_args(argv)

    if args.db:
        path = Path(args.db)
    else:
        from app import config
        path = config.DB_PATH
    if not path.is_file():
        print(f"no database at {path}", file=sys.stderr)
        return 2

    from app import audit, schema

    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        # Read-only tool: no migration, but a schema newer than this code is
        # refused with the same message the hub gives.
        try:
            schema.check_not_newer(conn)
        except schema.SchemaTooNew as exc:
            print(f"audit_verify: {exc}", file=sys.stderr)
            return 1
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_log'"
        ).fetchone()
        if has_table is None:
            print("no audit_log table in the database", file=sys.stderr)
            return 1
        count = audit.count(conn)
        broken = audit.verify(conn)
        print(f"rows: {count}")
        print(f"last hash: {audit.last_hash(conn)}")
        if broken is not None:
            print(f"chain broken at row {broken}", file=sys.stderr)
            return 1
        print("chain intact")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())