#!/usr/bin/env python3
"""Export Photophore findings as SARIF 2.1.0.

Reads the findings table of the hub database read-only and writes one SARIF
log. The database is never written and the schema is unchanged. SARIF is an
export for other tools; the SEF record stays canonical.

Examples:
    python3 scripts/export_sarif.py
    python3 scripts/export_sarif.py --out findings.sarif --state all
"""
import argparse
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config
from app import findings as findings_mod
from app import sarif
from app import schema
from app.version import VERSION

STATES = ("open", "resolved", "suppressed", "all")


def export(db_path: Path, state: str = "open", severity: str = "",
           version: str = VERSION) -> dict:
    """Read findings from db_path and return a SARIF log."""
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        # Read-only: no migration, but refuse a schema newer than this code.
        schema.check_not_newer(conn)
        finding_state = "" if state == "all" else state
        rows = findings_mod.list_findings(conn, severity=severity, state=finding_state)
    finally:
        conn.close()
    return sarif.to_sarif(rows, version=version)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Export Photophore findings as SARIF 2.1.0.")
    parser.add_argument("--db", default=str(config.DB_PATH),
                        help="path to the hub database (default: the data dir)")
    parser.add_argument("--out", default="-",
                        help="output file, or - for stdout (default: -)")
    parser.add_argument("--state", choices=STATES, default="open",
                        help="which finding states to export (default: open)")
    parser.add_argument("--severity", default="",
                        help="only findings at this severity")
    parser.add_argument("--version", default=VERSION,
                        help="tool version recorded in the log")
    args = parser.parse_args()

    db_path = Path(args.db)
    if not db_path.exists():
        print(f"error: no database at {db_path}", file=sys.stderr)
        return 2

    try:
        document = export(db_path, state=args.state, severity=args.severity,
                          version=args.version)
    except sqlite3.Error as exc:
        print(f"error: cannot read {db_path}: {exc}", file=sys.stderr)
        return 2
    except schema.SchemaTooNew as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
    else:
        Path(args.out).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
