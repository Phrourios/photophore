#!/usr/bin/env python3
"""Consistent SQLite backup with rotation.

Uses the SQLite backup API, so a running hub is safe. The copy is written to
a temporary name, checked with PRAGMA integrity_check, then renamed. Old
backups beyond --keep are removed; nothing else is touched.
"""
import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config


def backup(db_path: Path, out_dir: Path, keep: int = 7) -> dict:
    if not db_path.exists():
        raise FileNotFoundError(f"no database at {db_path}")
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    final = out_dir / f"photophore-{stamp}.db"
    tmp = out_dir / f".{final.name}.tmp"
    dst = sqlite3.connect(tmp)
    try:
        src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            src.backup(dst)
        finally:
            src.close()
        check = dst.execute("PRAGMA integrity_check").fetchone()[0]
        if check != "ok":
            raise RuntimeError(f"integrity check failed: {check}")
    except Exception:
        dst.close()
        tmp.unlink(missing_ok=True)
        raise
    dst.close()
    os.chmod(tmp, 0o600)
    os.replace(tmp, final)

    backups = sorted(out_dir.glob("photophore-*.db"))
    removed = []
    while len(backups) > max(1, keep):
        old = backups.pop(0)
        old.unlink()
        removed.append(str(old))
    return {"backup": str(final), "removed": removed}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(config.DATA_DIR / "backups"),
                        help="directory for backup files")
    parser.add_argument("--keep", type=int, default=7,
                        help="number of backups to keep (default 7)")
    args = parser.parse_args()
    try:
        result = backup(config.DB_PATH, Path(args.out), args.keep)
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
