"""Write the host list a code node sends to the hub: who should be on the network.

    python3 -m photophore_sdk.hostlist observations.db hosts.json
    python3 -m photophore_sdk node push --kind host-list --name dev-alice hosts.json

The hub compares this list with what its scanner saw (asset drift). The input
is the ping map of PhrourRepograph (`observations.db`). Any other tool can
write the same document: see docs/integrations/repograph.md. Only addresses,
names and up or down leave the machine. Standard library only.
"""
import json
import sqlite3
import sys
from pathlib import Path

SCHEMA = "photophore.host-list"
SCHEMA_VERSION = "1.0"
UP_STATES = ("open", "closed")  # a refused connect still proves the host is up


def build(db: Path) -> dict | None:
    """The newest finished ping-map run as a document, or None without one."""
    conn = sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    try:
        run = conn.execute(
            "SELECT id, finished FROM runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
        if run is None:
            return None
        hosts: dict[str, dict] = {}
        for address, name, state in conn.execute(
                "SELECT address, name, state FROM observations WHERE run_id=? ORDER BY address, port", (run[0],)):
            host = hosts.setdefault(address, {"address": address, "name": name or "", "up": False})
            host["up"] = host["up"] or state in UP_STATES
    finally:
        conn.close()
    return {"schema": SCHEMA, "schema_version": SCHEMA_VERSION, "observed_at": run[1],
            "hosts": [hosts[a] for a in sorted(hosts)]}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: python3 -m photophore_sdk.hostlist OBSERVATIONS_DB OUT_JSON", file=sys.stderr)
        return 2
    try:
        doc = build(Path(args[0]))
    except (OSError, sqlite3.Error) as exc:
        print(f"hostlist: cannot read {args[0]}: {exc}", file=sys.stderr)
        return 1
    if doc is None:
        print("hostlist: the ping map has no finished run", file=sys.stderr)
        return 1
    Path(args[1]).write_text(json.dumps(doc, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
