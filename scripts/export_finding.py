#!/usr/bin/env python3
"""Export one finding as Markdown, with a SHA-256 for each evidence event.

Opens the hub database read-only. The finding page has the same export.

Examples:
    python3 scripts/export_finding.py 12
    python3 scripts/export_finding.py 12 --out finding-12.md
"""
import argparse
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import appendix, config, schema


def export(db_path: Path, finding_id: int) -> str:
    conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        found = schema.check_not_newer(conn)
        if found < schema.latest():
            raise schema.SchemaError(f"the database schema is version {found}; start this release of the hub once")
        return appendix.markdown(conn, finding_id)
    finally:
        conn.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Export one finding as Markdown.")
    parser.add_argument("finding", type=int, help="the number in finding:<number>")
    parser.add_argument("--db", default=str(config.DB_PATH), help="path to the hub database (default: the data dir)")
    parser.add_argument("--out", default="-", help="output file, or - for stdout (default: -)")
    args = parser.parse_args(argv)
    db_path = Path(args.db)
    if not db_path.is_file():
        print(f"error: no database at {db_path}", file=sys.stderr)
        return 2
    try:
        text = export(db_path, args.finding)
    except (sqlite3.Error, schema.SchemaError, LookupError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out == "-":
        sys.stdout.write(text)
    else:
        Path(args.out).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
