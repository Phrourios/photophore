#!/usr/bin/env python3
"""Restore an encrypted Photophore backup.

Decrypts FILE with the recipient private key, runs PRAGMA integrity_check on
the result, then writes it to --out. Refuses to overwrite an existing file
unless --force is given.
"""
import argparse
import json
import os
import sqlite3
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import backup as backupmod
from app import schema


def restore(src: Path, out: Path, key_path: Path, force: bool = False) -> dict:
    if not src.exists():
        raise FileNotFoundError(f"no backup at {src}")
    if out.exists() and not force:
        raise FileExistsError(f"{out} exists; pass --force to overwrite")
    out.parent.mkdir(parents=True, exist_ok=True)
    key_data = backupmod.load_private_key(key_path)
    mode = stat.S_IMODE(key_path.stat().st_mode)
    warnings = []
    if mode & 0o077:
        warnings.append(f"{key_path} mode is {oct(mode)}; keep it 0600")
    info = backupmod.decrypt_file(src, out, key_data)
    check = sqlite3.connect(out)
    try:
        result = check.execute("PRAGMA integrity_check").fetchone()[0]
        user_version = schema.current_version(check)
    finally:
        check.close()
    if result != "ok":
        out.unlink(missing_ok=True)
        raise RuntimeError(f"integrity check failed: {result}")
    # The hub migrates an older schema when it starts. A newer one makes the
    # hub refuse to start, so say so now.
    known = schema.latest()
    if user_version > known:
        warnings.append(f"schema version {user_version} is newer than this release knows "
                        f"({known}); this release's hub refuses to start on it")
    return {"restored": str(out), "integrity": result,
            "schema_user_version": user_version,
            "kem": info["kem"], "key_id": info["key_id"],
            "chunks": info["chunks"], "warnings": warnings}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", help="encrypted backup file")
    parser.add_argument("--key", required=True, help="recipient.key private key")
    parser.add_argument("--out", required=True, help="path for the restored database")
    parser.add_argument("--force", action="store_true",
                        help="overwrite --out if it exists")
    args = parser.parse_args()
    try:
        result = restore(Path(args.file), Path(args.out), Path(args.key), args.force)
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
