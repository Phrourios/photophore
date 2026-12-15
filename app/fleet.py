"""The Fleet view: every member of this hub on one page. Read only.

A member is a sensor (scanner, decoy, host, telemetry), a fleet node that
joined with a token (code or review node), or an integration that runs
inside the hub. This module only reads; platform_store writes the tables.
See research/2026-12-14-fleet-architecture.md.
"""
import json
import time

from . import platform_store as store

# A member is stale when it has been silent for more than this many of its
# expected intervals (the dashboard uses the same factor).
STALE_FACTOR = 2


def _state(last_seen, interval_s: int, now: float) -> str:
    if last_seen is None:
        return "never"
    return "up" if 0 <= now - last_seen <= STALE_FACTOR * interval_s else "stale"


def members(conn, now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    nodes = {n["sensor_pk"]: n for n in store.list_nodes(conn)}
    held: dict[int, int] = {}
    for a in store.list_artifacts(conn):
        held[a["sensor_pk"]] = held.get(a["sensor_pk"], 0) + 1
    out = []
    for s in store.list_sensors(conn):
        if s["revoked_at"] and s["id"] not in nodes:
            continue
        node = nodes.get(s["id"])
        if s["kind"] == store.INTEGRATION_SENSOR_KIND:
            group, role = "integration", s["name"].removeprefix("integ-")
            run = store.last_integration_run(conn, role) or {}
            state = {"ok": "up", "error": "error"}.get(run.get("status"), run.get("status") or "never")
            last = s["last_seen"]
        elif node is not None:
            group, role = "node", node["role"]
            last = node["last_heartbeat"] or s["last_seen"]
            if node["status"] == "pending":
                state = "pending"
            elif node["status"] == "revoked":
                state = "revoked"
            else:
                state = _state(last, s["interval_s"], now)
            run = {}
        else:
            group, role = "sensor", s["kind"]
            last = s["last_seen"]
            state = _state(last, s["interval_s"], now)
            run = {}
        heartbeat = json.loads(node["heartbeat"]) if node else {}
        out.append({
            "id": s["id"], "name": s["name"], "label": s["label"], "group": group, "role": role,
            "team": node["team"] if node else "", "hostname": node["hostname"] if node else "",
            "state": state, "last_seen": last, "interval_s": s["interval_s"],
            "sources": json.loads(s["allowed_sources"]), "accepted": s["accepted"],
            "rejected": s["rejected"], "last_error": s["last_error"], "last_error_at": s["last_error_at"],
            "versions": heartbeat.get("versions", {}), "platform": heartbeat.get("platform", ""),
            "joined_from": node["joined_from"] if node else "",
            "joined_at": node["joined_at"] if node else s["created_at"],
            "approved_by": node["approved_by"] if node else "",
            "run_status": run.get("status", ""),
            "artifacts": held.get(s["id"], 0),
        })
    order = {"pending": 0, "error": 1, "stale": 2, "never": 3, "up": 4, "revoked": 5}
    out.sort(key=lambda m: (order.get(m["state"], 3), m["group"], m["name"]))
    return out


def summary(items: list[dict]) -> dict:
    live = [m for m in items if m["state"] != "revoked"]
    counts = {k: sum(1 for m in live if m["state"] == k) for k in ("up", "stale", "never", "pending", "error")}
    counts["total"] = len(live)
    counts["by_group"] = {g: sum(1 for m in live if m["group"] == g) for g in ("sensor", "node", "integration")}
    return counts


def attention(items: list[dict]) -> list[dict]:
    """What a person should look at first: pending joins, errors, silence."""
    out = []
    for m in items:
        if m["state"] == "pending":
            out.append({"member": m, "why": f"joined from {m['joined_from']} and waits for approval"})
        elif m["state"] == "error":
            out.append({"member": m, "why": "the last integration run failed"})
        elif m["state"] == "stale":
            out.append({"member": m, "why": "has gone quiet"})
        elif m["state"] == "never" and m["group"] != "integration":
            out.append({"member": m, "why": "has never reported"})
        elif m["last_error"] and m["state"] != "revoked":
            out.append({"member": m, "why": f"last refused batch: {m['last_error']}"})
    return out[:10]


def tokens(conn, now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    out = []
    for t in store.list_join_tokens(conn):
        if t["revoked_at"]:
            state = "revoked"
        elif t["used_at"]:
            state = "used"
        elif t["expires_at"] <= now:
            state = "expired"
        else:
            state = "open"
        out.append({"id": t["id"], "role": t["role"], "team": t["team"], "label": t["label"],
                    "sources": json.loads(t["allowed_sources"]), "created_at": t["created_at"],
                    "created_by": t["created_by"], "expires_at": t["expires_at"], "state": state,
                    "node_name": t["node_name"]})
    return out


def artifacts(conn) -> list[dict]:
    """What code nodes pushed: one row per node, kind and name, newest first."""
    return [{"node": a["node_name"], "team": a["team"], "status": a["status"], "kind": a["kind"],
             "name": a["name"], "size": a["size"], "sha256": a["sha256"], "received_at": a["received_at"]}
            for a in store.list_artifacts(conn)]

