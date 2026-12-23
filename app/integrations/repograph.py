"""PhrourRepograph integration: the code and infrastructure graph.

Reads Repograph's declared inventory (declared-inventory.json, schema
phrour-repograph.declared-inventory 1.x) when the store folder holds one, and
then never opens graph.db. Without that file it falls back to reading the
store read-only (graph.db). The list of hosts that should exist comes from
observations.db, the ping map, or from a code node that pushed its list
(photophore.host-list 1.0). It writes one file Repograph can import: the observed inventory
(schema photophore.observed-inventory 1.0, see docs/integrations/repograph.md).
Photophore never imports Repograph code; the two meet only in these files.
"""
import ipaddress
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .. import config
from .. import platform_store as store
from ..version import VERSION

NAME = "repograph"
TITLE = "PhrourRepograph"
DESCRIPTION = ("Code and infrastructure graph. Photophore reads its declared inventory and ping-map "
               "observations, and writes an observed inventory it can import.")
# PhrourRepograph is proprietary; Photophore may bundle an unmodified copy under
# the written grant in PhrourRepograph's LICENSE. The manifest reports its terms.
LICENSE = "LicenseRef-Proprietary"
# Editable on the web page: nothing that names a file or a command.
SETTINGS = {
    "ui_url": ("", "Link to the Repograph UI (optional, http or https)"),
}
# Host settings: only from the environment (PHOTOPHORE_REPOGRAPH_<KEY>), so a
# web session can never point the hub at another file.
HOST_SETTINGS = {
    "store_dir": ("~/.local/share/phrour-repograph/store",
                  "Folder that holds declared-inventory.json, graph.db and observations.db"),
}
INVENTORY_SCHEMA = "photophore.observed-inventory"
INVENTORY_VERSION = "1.0"
DECLARED_FILE = "declared-inventory.json"  # written by `phrour-repograph up` or `declared --out`
DECLARED_SCHEMA = "phrour-repograph.declared-inventory"
MAX_DECLARED_BYTES = 16 * 1024 * 1024
# Compose wildcard bind addresses, compared as text; nothing here binds a socket.
WILDCARD_ADDRESSES = ("0.0.0.0", "::", "", "*")  # noqa: S104
MAX_DRIFT_EVENTS = 100  # per sync; the summary keeps the full count
MAX_DRIFT_LIST = 1000
MAX_LISTED_HOSTS = 5000
HOST_LIST_MAX_AGE_H = 24


def _ro(path: Path) -> sqlite3.Connection:
    # as_uri() percent-encodes the path, so '#' or '?' in it cannot change the URI.
    conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _paths(cfg: dict) -> tuple[Path, Path]:
    base = Path(cfg["store_dir"])
    return base / "graph.db", base / "observations.db"


def declared_path(cfg: dict) -> Path:
    return Path(cfg["store_dir"]) / DECLARED_FILE


def read_declared(path: Path) -> tuple[dict | None, str | None]:
    """(document, None) for a usable declared inventory, else (None, why not).

    The file is a partner's output: size-capped, schema-checked, and refused on
    any major version but 1, so a later contract cannot be half-read.
    """
    if not path.is_file():
        return None, None
    try:
        if path.stat().st_size > MAX_DECLARED_BYTES:
            return None, f"{DECLARED_FILE} is larger than {MAX_DECLARED_BYTES} bytes"
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"{DECLARED_FILE} is not readable JSON: {type(exc).__name__}"
    if not isinstance(doc, dict) or doc.get("schema") != DECLARED_SCHEMA:
        return None, f"{DECLARED_FILE} is not a {DECLARED_SCHEMA} document"
    version = doc.get("schema_version")
    if not isinstance(version, str) or version.split(".")[0] != "1":
        return None, f"{DECLARED_FILE} has schema_version {str(version)[:20]!r}; this hub reads 1.x"
    return doc, None


def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def declared_counts(doc: dict) -> dict:
    """The same shape as graph_stats, from the declared file's store-wide counts."""
    c = doc.get("counts") if isinstance(doc.get("counts"), dict) else {}
    keys = ("nodes", "edges", "repositories", "files", "dependencies", "endpoints", "advisories",
            "hosts", "services")
    return {k: _int(c.get(k)) or 0 for k in keys}


def declared_bindings(doc: dict) -> list[dict]:
    """Every host binding with a host port, as plain text fields."""
    out = []
    for repo in doc.get("repos") or []:
        if not isinstance(repo, dict):
            continue
        for b in repo.get("bindings") or []:
            if not isinstance(b, dict) or _int(b.get("host_port")) is None:
                continue
            src = b.get("source") if isinstance(b.get("source"), dict) else {}
            out.append({
                "repo": str(repo.get("repo") or "")[:200],
                "address": str(b.get("address") or "")[:64],
                "port": b["host_port"],
                "protocol": str(b.get("protocol") or "tcp")[:8],
                "service": str(b.get("service") or "")[:120],
                "source": f"{str(src.get('path') or '')[:300]}:{_int(src.get('line')) or ''}".rstrip(":"),
            })
    return sorted(out, key=lambda b: (b["address"], b["port"], b["repo"], b["source"]))


def _loopback(address: str) -> bool:
    return address.startswith("127.") or address in ("::1", "localhost")


def port_drift(hosts: list[dict], bindings: list[dict]) -> tuple[list[dict], list[dict]]:
    """(open ports no binding declares, bindings no scanned host answers on).

    A binding on a wildcard address can be any host, so it covers that port on
    every host. A loopback binding is never visible to a network scan, so it
    covers only an observed loopback address and is never reported as not seen.
    Only TCP: the scanner reports TCP ports.
    """
    tcp = [b for b in bindings if b["protocol"] == "tcp"]
    undeclared = []
    seen: set[int] = set()
    for h in hosts:
        for p in h["ports"]:
            match = [i for i, b in enumerate(tcp) if b["port"] == p["port"]
                     and (b["address"] in WILDCARD_ADDRESSES or b["address"] == h["address"])]
            if match:
                seen.update(match)
            else:
                undeclared.append({"address": h["address"], "port": p["port"],
                                   "service": p["service"], "product": p["product"]})
    not_seen = [b for i, b in enumerate(tcp) if i not in seen and not _loopback(b["address"])]
    return undeclared, not_seen


def fleet_bindings(items: list[dict]) -> tuple[list[dict], dict]:
    """Bindings from code nodes' declared inventories, each tagged with node and team.

    No cross-team join without a shared host: a wildcard binding (0.0.0.0,
    ::) from a code node covers only the hosts its own team declares by
    address. A team with no such host has its wildcard bindings counted as
    unplaced and never matched, so one team's compose file cannot claim
    another team's server. Returns (bindings, info).
    """
    explicit: list[dict] = []
    wildcard: list[dict] = []
    inventories = []
    for item in items:
        bs = declared_bindings(item["doc"])
        repos = [str(r.get("repo") or "")[:200] for r in item["doc"].get("repos") or [] if isinstance(r, dict)]
        inventories.append({"node": item["node"], "team": item["team"], "name": item["name"],
                            "repos": len(repos), "bindings": len(bs),
                            "received_at": item["received_at"], "sha256": item["sha256"][:12]})
        for b in bs:
            b = {**b, "node": item["node"], "team": item["team"]}
            (wildcard if b["address"] in WILDCARD_ADDRESSES else explicit).append(b)
    team_hosts: dict[str, set] = {}
    for b in explicit:
        if not _loopback(b["address"]):
            team_hosts.setdefault(b["team"], set()).add(b["address"])
    placed, unplaced = [], 0
    for b in wildcard:
        hosts = sorted(team_hosts.get(b["team"], ()))
        if not hosts:
            unplaced += 1
        placed.extend({**b, "address": h, "via": "wildcard"} for h in hosts)
    return explicit + placed, {"inventories": inventories, "unplaced_wildcard": unplaced}


def team_seen(hosts: list[dict], bindings: list[dict]) -> dict[str, list[str]]:
    """Per team, the observed address:port pairs one of its bindings declares."""
    out: dict[str, set] = {}
    for h in hosts:
        for p in h["ports"]:
            for b in bindings:
                if b.get("protocol", "tcp") != "tcp" or b["port"] != p["port"] or "team" not in b:
                    continue
                if b["address"] == h["address"]:
                    out.setdefault(b["team"], set()).add(f"{h['address']}:{p['port']}")
    return {team: sorted(v)[:MAX_DRIFT_LIST] for team, v in sorted(out.items())}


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


def _age_hours(stamp) -> float | None:
    try:
        at = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - at).total_seconds() / 3600


def _fleet_hosts(doc: dict) -> dict:
    """The hosts of a pushed list. An entry without a valid address is skipped."""
    targets: dict = {}
    for host in (doc.get("hosts") if isinstance(doc.get("hosts"), list) else [])[:MAX_LISTED_HOSTS]:
        if not isinstance(host, dict):
            continue
        try:
            address = str(ipaddress.ip_address(str(host.get("address"))))
        except ValueError:
            continue
        targets[address] = {"name": str(host.get("name") or "")[:120], "up": host.get("up") is True, "ports": {}}
    return targets


def host_list(conn, cfg: dict) -> dict:
    """The hosts that should exist: {"targets", "run", "source", "note"}.

    The local ping map, else the lists that code nodes pushed. A list that is
    too old says nothing about today, so it is not used and the note says why.
    """
    out: dict = {"targets": {}, "run": None, "source": "", "note": ""}
    _, obs_db = _paths(cfg)
    if obs_db.is_file():
        obs = latest_observations(obs_db)
        run = obs["run"]
        if run is not None:
            age = _age_hours(run["finished"] or run["started"])
            if age is not None and age <= HOST_LIST_MAX_AGE_H:
                return {**out, "targets": obs["targets"], "run": run, "source": "local"}
            out["note"] = f"the Repograph ping map is older than {HOST_LIST_MAX_AGE_H} hours"
    nodes, newest = [], ""
    for item in store.artifact_documents(conn, "host-list"):
        stamp = str(item["doc"].get("observed_at") or "")
        age = _age_hours(stamp)
        if age is None or age > HOST_LIST_MAX_AGE_H:
            out["note"] = f"the host list from {item['node']} is older than {HOST_LIST_MAX_AGE_H} hours"
            continue
        nodes.append(item["node"])
        newest = max(newest, stamp)
        for address, target in _fleet_hosts(item["doc"]).items():
            known = out["targets"].setdefault(address, target)
            known["up"] = known["up"] or target["up"]
    if nodes:
        out.update(run={"id": None, "started": None, "finished": newest}, note="",
                   source="node " + ", ".join(sorted(nodes)))
    elif not out["note"]:
        out["note"] = "no Repograph ping map here, and no code node has pushed a host list"
    return out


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


def _declared_summary(doc: dict) -> dict:
    store_block = doc.get("store") if isinstance(doc.get("store"), dict) else {}
    coverage = doc.get("coverage") if isinstance(doc.get("coverage"), dict) else {}
    return {
        "schema_version": str(doc.get("schema_version"))[:20],
        "store_sha256": str(store_block.get("content_sha256") or "")[:64],
        "bindings": len(declared_bindings(doc)),
        "iac_not_read": [str(x)[:80] for x in (coverage.get("iac_not_read") or [])[:20]],
    }


def status(conn, cfg: dict) -> dict:
    graph_db, obs_db = _paths(cfg)
    doc, note = read_declared(declared_path(cfg))
    fleet = store.list_artifacts(conn)
    fleet_declared = sum(1 for a in fleet if a["kind"] == "declared-inventory" and a["status"] == "approved")
    out = {"available": doc is not None or graph_db.exists() or fleet_declared > 0,
           "store_dir": str(graph_db.parent), "fleet_inventories": fleet_declared,
           "ui_url": cfg.get("ui_url", ""), "export_present": export_path(cfg).is_file(),
           "source": "declared" if doc is not None else ("graph.db" if graph_db.exists() else "none")}
    if note:
        out["declared_note"] = note
    if not out["available"]:
        out["reason"] = f"no {DECLARED_FILE} or graph.db in {graph_db.parent}, and no code node has pushed one"
        return out
    if doc is None and not graph_db.exists():
        return out
    if doc is not None:
        out["graph"] = declared_counts(doc)
        out["declared"] = _declared_summary(doc)
    else:
        out["graph"] = graph_stats(graph_db)
    hosts = host_list(conn, cfg)
    out["observations"] = {"run": hosts["run"], "targets": len(hosts["targets"]),
                           "up": sum(1 for t in hosts["targets"].values() if t["up"]),
                           "source": hosts["source"], "note": hosts["note"]}
    return out


def sync(conn, cfg: dict) -> dict:
    graph_db, obs_db = _paths(cfg)
    doc, note = read_declared(declared_path(cfg))
    fleet_items = store.artifact_documents(conn, "declared-inventory")
    if doc is None and not graph_db.exists() and not fleet_items:
        reason = note or f"no {DECLARED_FILE} or graph.db in {graph_db.parent}, and no code node has pushed one"
        return {"_status": "unavailable", "reason": reason}
    prev = (store.last_integration_run(conn, NAME) or {}).get("summary", {})
    events: list[tuple] = []
    local = "declared" if doc is not None else ("graph.db" if graph_db.exists() else "")
    summary: dict = {"source": "+".join(s for s in (local, "fleet" if fleet_items else "") if s),
                     "graph": (declared_counts(doc) if doc is not None
                               else graph_stats(graph_db) if graph_db.exists() else {})}
    if note:
        summary["declared_note"] = note

    # Hosts the ping map says stopped answering, or came back.
    # Without a current list the last answer stays: silence is not a change.
    down: list[str] = list(prev.get("down", []))
    listed: set[str] = set()
    obs = host_list(conn, cfg)
    if obs["targets"]:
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
        summary["observations"] = {"run": obs["run"], "targets": len(listed), "up": len(listed) - len(down),
                                   "source": obs["source"]}
    else:
        summary["host_list_note"] = obs["note"]
    summary["down"] = down

    # Hosts the scanner found that Repograph's inventory does not list.
    seen = {h["address"] for h in store.current_inventory(conn)}
    unlisted = sorted(seen - listed) if listed else list(prev.get("unlisted", []))
    for a in sorted(set(unlisted) - set(prev.get("unlisted", []))):
        events.append(("asset.unlisted", "low", a, "scanner found a host that the Repograph inventory does not list",
                       {"source": "scanner"}))
    summary["unlisted"] = unlisted

    bindings: list[dict] = []
    if doc is not None:
        summary["declared"] = _declared_summary(doc)
        bindings = declared_bindings(doc)
    if fleet_items:
        fb, info = fleet_bindings(fleet_items)
        bindings = bindings + fb
        summary["fleet"] = info
    if doc is not None or fleet_items:
        # Declared versus observed, port by port: the local declared file plus
        # every code node's inventory.
        if not bindings and not summary.get("fleet", {}).get("unplaced_wildcard"):
            summary["port_drift"] = "off: the declared inventories hold no host bindings"
        else:
            hosts = store.current_inventory(conn)
            undeclared, not_seen = port_drift(hosts, bindings)
            keys = [f"{u['address']}:{u['port']}" for u in undeclared]
            fresh = [u for u, k in zip(undeclared, keys) if k not in set(prev.get("undeclared_ports", []))]
            for u in fresh[:MAX_DRIFT_EVENTS]:
                events.append(("asset.unlisted", "low", f"{u['address']}:{u['port']}",
                               "open port that no indexed infrastructure file declares",
                               {"source": "declared", "address": u["address"], "port": u["port"],
                                "service": str(u["service"] or "")[:120],
                                "product": str(u["product"] or "")[:120]}))
            summary["undeclared_ports"] = keys[:MAX_DRIFT_LIST]
            summary["undeclared_total"] = len(keys)
            summary["declared_not_seen"] = not_seen[:MAX_DRIFT_LIST]
            summary["declared_not_seen_total"] = len(not_seen)
            if fleet_items:
                summary["fleet"]["teams_seen"] = team_seen(hosts, bindings)
            if len(fresh) > MAX_DRIFT_EVENTS:
                summary["drift_events_capped"] = len(fresh) - MAX_DRIFT_EVENTS
    if doc is None and graph_db.exists():
        # Advisories linked in the code graph (from ExploitGraph import-findings).
        # With the declared file the hub reads advisories from ExploitGraph only.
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
