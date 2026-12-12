#!/usr/bin/env python3
"""Sync every integration once (for a timer): python3 scripts/run_integrations.py [name ...]"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import db as dbmod  # noqa: E402
from app import integrations  # noqa: E402


def main(argv: list[str]) -> int:
    dbmod.init_schema()
    conn = dbmod.get_conn()
    names = argv or list(integrations.REGISTRY)
    unknown = [n for n in names if n not in integrations.REGISTRY]
    if unknown:
        print(f"unknown integration(s): {', '.join(unknown)}; known: {', '.join(integrations.REGISTRY)}", file=sys.stderr)
        return 2
    results = {n: integrations.run(conn, n) for n in names}
    print(json.dumps({n: {k: v for k, v in r.items() if k in ("status", "events", "reason", "error", "counts")}
                      for n, r in results.items()}, sort_keys=True))
    return 1 if any(r["status"] == "error" for r in results.values()) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
