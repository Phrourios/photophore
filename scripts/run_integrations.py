#!/usr/bin/env python3
"""Sync every integration once (for a timer): python3 scripts/run_integrations.py [name ...]

With no names it runs every registered integration and every hypervisor
endpoint whose interval_s has elapsed. Name "hypervisors" to run only the
due hypervisor endpoints.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import db as dbmod  # noqa: E402
from app import hypervisors as hv  # noqa: E402
from app import integrations  # noqa: E402

BRIEF_KEYS = ("status", "events", "reason", "error", "counts")


def _brief(result: dict) -> dict:
    return {k: v for k, v in result.items() if k in BRIEF_KEYS}


def main(argv: list[str]) -> int:
    dbmod.init_schema()
    conn = dbmod.get_conn()
    if argv:
        unknown = [n for n in argv if n not in integrations.REGISTRY and n != "hypervisors"]
        if unknown:
            print(f"unknown integration(s): {', '.join(unknown)}; known: "
                  f"{', '.join(integrations.REGISTRY)}, hypervisors", file=sys.stderr)
            return 2
        names = [n for n in argv if n in integrations.REGISTRY]
        want_hv = "hypervisors" in argv
    else:
        names = list(integrations.REGISTRY)
        want_hv = True
    results = {n: integrations.run(conn, n) for n in names}
    payload = {n: _brief(r) for n, r in results.items()}
    failed = any(r["status"] == "error" for r in results.values())
    if want_hv:
        hv_result = hv.sync_due(conn)
        hv_payload = {label: _brief(r) for label, r in hv_result["endpoints"].items()}
        if hv_result["skipped"]:
            hv_payload["skipped"] = hv_result["skipped"]
        if hv_result["errors"]:
            hv_payload["errors"] = hv_result["errors"]
            failed = True
        if any(r.get("status") == "error" for r in hv_result["endpoints"].values()):
            failed = True
        payload["hypervisors"] = hv_payload
    print(json.dumps(payload, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
