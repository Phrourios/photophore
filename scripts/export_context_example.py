#!/usr/bin/env python3
"""Turn a CSV file or a Markdown table into a vulnerability knowledge export.

    python3 scripts/export_context_example.py notes.csv --name my-notes --out /path/to/data/knowledge/my-notes

It writes vuln-knowledge.jsonl and vuln-knowledge.manifest.json to the folder.
Copy this script and change it when your notes have another form. The contract is
in docs/INTELLIGENCE.md.

One row is one record. A row with a `cve` column is a CVE verdict, a row with a
`target` column is context. The column names are the field names of the contract.
For nested fields use an underscore: exploit_ref, exploit_path, scanner_path,
scanner_safe, mitigation_note. Separate the items of fixed_in, tags, applies_to
and detection with a semicolon. Write a detection as `sigma:path/to/rule.yml`.
`updated_at` can stay empty: then it is the start of the verdict date.

Exit code: 0 written, 1 a row is not valid and nothing was written.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.knowledge import MANIFEST_FILE, RECORDS_FILE, SCHEMA_VERSION, record_problem  # noqa: E402

LISTS = ("fixed_in", "tags", "applies_to")
NESTED = ("exploit", "scanner", "mitigation")


def read_rows(path: Path) -> list[dict]:
    """The rows of a CSV file, or of every table in a Markdown file."""
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() not in (".md", ".markdown"):
        return [dict(row) for row in csv.DictReader(text.splitlines())]
    rows, head = [], []
    for line in text.splitlines():
        if not line.strip().startswith("|"):
            head = []
            continue
        cells = [c.strip().replace("\0", "|") for c in line.strip().replace("\\|", "\0").strip("|").split("|")]
        if not head:
            head = cells
        elif not all(set(c) <= set("-: ") for c in cells):
            rows.append(dict(zip(head, cells)))
    return rows


def to_record(row: dict) -> dict:
    """One record from one row. Empty cells are left out."""
    cells = {str(k).strip().lower().replace(" ", "_"): v.strip()
             for k, v in row.items() if k and isinstance(v, str) and v.strip()}
    out: dict = {"type": "cve" if "cve" in cells else "context"}
    for key, value in cells.items():
        part, _, field = key.partition("_")
        if key in LISTS:
            out[key] = [item.strip() for item in value.split(";") if item.strip()]
        elif key == "detection":
            pairs = [item.strip().partition(":") for item in value.split(";") if item.strip()]
            out[key] = [{"kind": kind.strip(), "path": where.strip()} for kind, _, where in pairs]
        elif part in NESTED and field:
            safe = value.lower() in ("yes", "true", "1") if key == "scanner_safe" else value
            out.setdefault(part, {})[field] = safe
        else:
            out[key] = value
    if out["type"] == "context":
        out.setdefault("expires_at", None)
    elif "updated_at" not in out and "verdict_date" in out:
        out["updated_at"] = f"{out['verdict_date'][:10]}T00:00:00Z"
    if "scanner" in out:
        out["scanner"].setdefault("safe", False)  # nobody said it is safe
    return out


def export(rows: list[dict], name: str, folder: Path) -> dict:
    """Write the two files. The records first: until the manifest follows, its
    SHA-256 does not match and the hub reads neither."""
    records = [to_record(row) for row in rows]
    raw = "".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in records).encode()
    manifest = {
        "schema_version": SCHEMA_VERSION, "producer": {"name": name},
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "counts": {kind: sum(r["type"] == kind for r in records) for kind in ("cve", "context")},
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    folder.mkdir(parents=True, exist_ok=True)
    for file, body in ((RECORDS_FILE, raw), (MANIFEST_FILE, (json.dumps(manifest, indent=2) + "\n").encode())):
        tmp = folder / f".{file}.tmp"
        tmp.write_bytes(body)
        os.replace(tmp, folder / file)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Turn a CSV or a Markdown table into a knowledge export.")
    parser.add_argument("table", type=Path, help="a .csv or .md file")
    parser.add_argument("--name", required=True, help="a short name for these notes; the hub shows it")
    parser.add_argument("--out", type=Path, required=True, help="the export folder")
    args = parser.parse_args(argv)
    try:
        rows = read_rows(args.table)
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        print(f"cannot read {args.table}: {type(exc).__name__}", file=sys.stderr)
        return 1
    bad = [f"row {n}: {why}" for n, row in enumerate(rows, 1) if (why := record_problem(to_record(row)))]
    if bad or not rows or not args.name.strip():
        print("\n".join(bad) or "no rows or no name", file=sys.stderr)
        return 1
    counts = export(rows, args.name.strip(), args.out)["counts"]
    print(f"{args.out}: {counts['cve']} CVE records, {counts['context']} context records")
    return 0


if __name__ == "__main__":
    sys.exit(main())
