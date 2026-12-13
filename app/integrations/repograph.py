"""PhrourRepograph integration: the code and infrastructure graph.

Reads Repograph's store read-only (graph.db, observations.db) and writes one
file Repograph can import: the observed inventory (schema
photophore.observed-inventory 1.0, see docs/integrations/repograph.md).
Photophore never imports Repograph code; the two meet only in these files.
"""
import json
import os
import sqlite3
from pathlib import Path

from .. import config
from .. import platform_store as store
from ..version import VERSION

NAME = "repograph"
TITLE = "PhrourRepograph"
DESCRIPTION = ("Code and infrastructure graph. Photophore reads its graph and ping-map observations, "
               "and writes an observed inventory it can import.")
# Editable on the web page: nothing that names a file or a command.
SETTINGS = {
    "ui_url": ("", "Link to the Repograph UI (optional, http or https)"),
}
# Host settings: only from the environment (PHOTOPHORE_REPOGRAPH_<KEY>), so a
# web session can never point the hub at another file.
HOST_SETTINGS = {
    "store_dir": ("~/.local/share/phrour-repograph/store", "Folder that holds graph.db and observations.db"),
}
INVENTORY_SCHEMA = "photophore.observed-inventory"
INVENTORY_VERSION = "1.0"


def _ro(path: Path) -> sqlite3.Connection:
    # as_uri() percent-encodes the path, so '#' or '?' in it cannot change the URI.
    conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _paths(cfg: dict) -> tuple[Path, Path]:
    base = Path(cfg["store_dir"])
    return base / "graph.db", base / "observations.db"


def export_path(cfg: dict) -> Path:
    return config.DATA_DIR / "integrations" / "observed-inventory.json"


def graph_stats(graph_db: Path) -> dict:
    with _ro(graph_db) as g:
        kinds = {r["kind"]: r["n"] for r in g.execute("SELECT kind, COUNT(*) AS n FROM nodes GROUP BY kind")}
        edges = g.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
    return {"nodes": sum(kinds.values()), "edges": edges, "repositories": kinds.get("repository", 0),
            "files": kinds.get("file", 0), "dependencies": kinds.get("dependency", 0),
            "endpoints": kinds.get("endpoint", 0), "advisories": kinds.get("vulnerability", 0),
            "hosts": kinds.get("host", 0), "services": kinds.get("service", 0)}


def latest_observations(obs_db: Path) -> dict:
    """The newest ping-map run: which targets answered on any port."""
    with _ro(obs_db) as o:
        run = o.execute("SELECT id, started, finished FROM runs ORDER BY id DESC LIMIT 1").fetchone()
        if run is None:
            return {"run": None, "targets": {}}
        targets: dict = {}
        for r in o.execute("SELECT target, name, address, port, state FROM observations WHERE run_id=?", (run["id"],)):
            t = targets.setdefault(r["address"], {"name": r["name"] or "", "up": False, "ports": {}})
            t["ports"][r["port"]] = r["state"]
            if r["state"] in ("open", "closed"):  # a refused connect still proves the host is up
                t["up"] = True
    return {"run": {"id": run["id"], "started": run["started"], "finished": run["finished"]}, "targets": targets}


def advisories(graph_db: Path) -> dict:
    with _ro(graph_db) as g:
        return {r["key"]: r["name"] for r in g.execute("SELECT key, name FROM nodes WHERE kind='vulnerability'")}


def observed_inventory(conn) -> dict:
    """Deterministic for a given hub state: sorted, no wall clock."""
    hosts = store.current_inventory(conn)
    row = conn.execute(
        "SELECT MAX(ts) FROM events WHERE kind='scan.run' AND data LIKE '%\"check\":\"discovery\"%'"
    ).fetchone()
    return {
        "schema": INVENTORY_SCHEMA, "schema_version": INVENTORY_VERSION,
        "generator": {"name": "photophore", "version": VERSION},
        "site": "home", "observed_at": row[0],
        "provenance": "observed",
        "hosts": [{
            "address": h["address"], "mac": h["mac"], "vendor": h["vendor"],
            "ports": [{"port": p["port"], "protocol": "tcp", "service": p["service"],
                       "product": p["product"], "version": p["version"],
                       "ai_service": p["port"] in h["ai_ports"]} for p in h["ports"]],
        } for h in hosts],
    }


def status(conn, cfg: dict) -> dict:
    graph_db, obs_db = _paths(cfg)
    out = {"available": graph_db.exists(), "store_dir": str(graph_db.parent), "ui_url": cfg.get("ui_url", ""),
           "export_present": export_path(cfg).is_file()}
    if not out["available"]:
        out["reason"] = f"no graph.db in {graph_db.parent}"
        return out
    out["graph"] = graph_stats(graph_db)
    if obs_db.exists():
        obs = latest_observations(obs_db)
        out["observations"] = {"run": obs["run"], "targets": len(obs["targets"]),
                               "up": sum(1 for t in obs["targets"].values() if t["up"])}
    return out


def sync(conn, cfg: dict) -> dict:
    graph_db, obs_db = _paths(cfg)
    if not graph_db.exists():
        return {"_status": "unavailable", "reason": f"no graph.db in {graph_db.parent}"}
    prev = (store.last_integration_run(conn, NAME) or {}).get("summary", {})
    events: list[tuple] = []
    summary: dict = {"graph": graph_stats(graph_db)}

    # Hosts the ping map says stopped answering, or came back.
    down: list[str] = []
    listed: set[str] = set()
    if obs_db.exists():
        obs = latest_observations(obs_db)
        listed = set(obs["targets"])
        down = sorted(a for a, t in obs["targets"].items() if not t["up"])
        was_down = set(prev.get("down", []))
        names = {a: t["name"] for a, t in obs["targets"].items()}
        for a in sorted(set(down) - was_down):
            events.append(("asset.down", "low", a, "Repograph ping map: host stopped answering",
                           {"name": names.get(a, ""), "run": obs["run"]["id"] if obs["run"] else None}))
        for a in sorted(was_down - set(down)):
            if a in listed:
                events.append(("asset.down", "info", a, "Repograph ping map: host answers again",
                               {"name": names.get(a, ""), "state": "up"}))
        summary["observations"] = {"run": obs["run"], "targets": len(listed), "up": len(listed) - len(down)}
    summary["down"] = down

    # Hosts the scanner found that Repograph's inventory does not list.
    seen = {h["address"] for h in store.current_inventory(conn)}
    unlisted = sorted(seen - listed) if listed else []
    for a in sorted(set(unlisted) - set(prev.get("unlisted", []))):
        events.append(("asset.unlisted", "low", a, "scanner found a host that the Repograph inventory does not list",
                       {"source": "scanner"}))
    summary["unlisted"] = unlisted

    # Advisories linked in the code graph (from ExploitGraph import-findings).
    adv = advisories(graph_db)
    for key in sorted(set(adv) - set(prev.get("advisories", []))):
        events.append(("vuln.match", "medium", key[:256], "advisory linked in the Repograph code graph",
                       {"source": "repograph", "raw_name": str(adv[key])[:500]}))
    summary["advisories"] = sorted(adv)

    # The file Repograph imports.
    path = export_path(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    inv = observed_inventory(conn)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(inv, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, path)
    summary["export"] = {"path": str(path), "hosts": len(inv["hosts"])}

    if events:
        store.record_integration_events(conn, NAME, events)
    summary["events"] = len(events)
    return summary
