"""Read-only hypervisor integrations: Proxmox VE, PBS, libvirt and Incus.

Endpoints live in the operator-only TOML file named by PHOTOPHORE_HYPERVISORS.
Every adapter sends GET requests only (or fixed read-only virsh commands),
keeps secrets in owner-only files, walks app/egress.py with a ledger row and
writes events under the keyless sensor row integ-<kind>-<name>. Failure is
visible on the Integrations page and never stops the hub.

Tiers: Proxmox VE, Proxmox Backup Server and libvirt are intermediate. Incus
is advanced. The Integrations page shows a basic view (count per hypervisor
and top findings) and an advanced view (full table and raw events).
"""
from __future__ import annotations

import time
from datetime import datetime

from .. import platform_store as store
from . import common
from . import config
from . import incus, libvirt, pbs, proxmox
from .config import Endpoint, HypervisorConfigError, KINDS, load_all, load_endpoints

ADAPTERS = {"proxmox": proxmox, "pbs": pbs, "libvirt": libvirt, "incus": incus}
TIERS = {"proxmox": "intermediate", "pbs": "intermediate",
         "libvirt": "intermediate", "incus": "advanced"}
EVENT_KINDS = ("hv.inventory", "hv.version", "hv.posture", "hv.change", "hv.auth", "hv.task")
STATUSES = ("not_configured", "ok", "auth_failed", "tls_mismatch", "unreachable", "error")
STATUS_LABELS = {
    "not_configured": "not configured",
    "ok": "ok",
    "auth_failed": "auth failed",
    "tls_mismatch": "tls mismatch",
    "unreachable": "unreachable",
    "error": "error",
}


def endpoints(path: str | None = None) -> tuple[list[Endpoint], list[str]]:
    return load_all(path)


SYSTEM_USERNAME = "@system"


def system_actor(conn) -> int:
    """The reserved non-login user that timer jobs act as.

    The name fails the username pattern, so nobody can register or collide
    with it, and its password hash is not a bcrypt hash, so it cannot log in.
    Ledger rows from timer syncs then show "@system", not a person.
    """
    conn.execute(
        "INSERT OR IGNORE INTO users (username, pw_hash, is_admin, created_at)"
        " VALUES (?, '!', 0, strftime('%Y-%m-%dT%H:%M:%SZ','now'))",
        (SYSTEM_USERNAME,))
    conn.commit()
    row = conn.execute("SELECT id FROM users WHERE username=?", (SYSTEM_USERNAME,)).fetchone()
    return int(row["id"])


def resolve_actor(conn, user_id: int | None = None) -> int:
    """A real user id for ledger rows: the given user, else the system actor."""
    if user_id is not None:
        try:
            wanted = int(user_id)
        except (TypeError, ValueError):
            wanted = 0
        if wanted > 0 and conn.execute(
                "SELECT 1 FROM users WHERE id=?", (wanted,)).fetchone():
            return wanted
    return system_actor(conn)


def sync_endpoint(conn, endpoint: Endpoint, user_id: int | None = None, **kwargs) -> dict:
    actor = resolve_actor(conn, user_id)
    adapter = ADAPTERS[endpoint.kind]
    return adapter.sync(conn, endpoint, actor, **kwargs)


def derive_findings(conn) -> str | None:
    """Derive findings from new events; return an error note, or None."""
    try:
        from .. import findings as findings_mod
        findings_mod.derive(conn)
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"[:300]
    return None


def sync_all(conn, user_id: int | None = None, path: str | None = None, **kwargs) -> dict:
    eps, errors = endpoints(path)
    actor = resolve_actor(conn, user_id)
    out = {}
    for ep in eps:
        out[ep.label] = sync_endpoint(conn, ep, actor, **kwargs)
    result = {"endpoints": out, "errors": errors}
    derive_error = derive_findings(conn)
    if derive_error:
        result["derive_error"] = derive_error
    return result


def _ended_epoch(value) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def sync_due(conn, user_id: int | None = None, path: str | None = None,
             now: float | None = None, **kwargs) -> dict:
    """Sync only the endpoints whose interval_s has elapsed since the last run."""
    eps, errors = endpoints(path)
    now_ts = time.time() if now is None else float(now)
    actor = resolve_actor(conn, user_id)
    out = {}
    skipped = []
    for ep in eps:
        run = _last_run(conn, ep)
        ended = _ended_epoch(run.get("ended_at")) if run else None
        if ended is not None and now_ts - ended < ep.interval_s:
            skipped.append(ep.label)
            continue
        out[ep.label] = sync_endpoint(conn, ep, actor, **kwargs)
    result = {"endpoints": out, "errors": errors, "skipped": skipped}
    if out:
        derive_error = derive_findings(conn)
        if derive_error:
            result["derive_error"] = derive_error
    return result


def _last_run(conn, endpoint: Endpoint):
    return store.last_integration_run(conn, endpoint.label)


def _status_from_run(run) -> str:
    if not run:
        return "not_configured"
    value = str(run.get("status") or "error")
    if value in STATUS_LABELS:
        return value
    if value in ("inputs-only", "unavailable"):
        return "not_configured"
    return "error"


def _counts(run) -> dict:
    if not run:
        return {}
    summary = run.get("summary") or {}
    keys = ("nodes", "guests", "instances", "datastores", "nics", "networks",
            "profiles", "snapshots", "events", "posture", "changes")
    return {k: int(summary[k]) for k in keys
            if isinstance(summary.get(k), int) and not isinstance(summary.get(k), bool)}


def status(conn, endpoint: Endpoint) -> dict:
    run = _last_run(conn, endpoint)
    status_value = _status_from_run(run)
    summary = (run or {}).get("summary") or {}
    out = {
        "kind": endpoint.kind,
        "name": endpoint.name,
        "label": endpoint.label,
        "sensor": endpoint.sensor_name,
        "url": endpoint.url,
        "interval_s": endpoint.interval_s,
        "syslog": endpoint.syslog,
        "tier": TIERS.get(endpoint.kind, "advanced"),
        "status": status_value,
        "status_label": STATUS_LABELS.get(status_value, status_value),
        "last_run": run.get("ended_at") if run else None,
        "counts": _counts(run),
        "reason": str(summary.get("error") or "")[:300],
        "not_checked": summary.get("not_checked") or [],
    }
    return out


def status_all(conn, path: str | None = None) -> dict:
    """Every configured endpoint with its visible status, plus load errors."""
    eps, errors = endpoints(path)
    rows = [status(conn, ep) for ep in eps]
    return {
        "configured": bool(rows),
        "endpoints": rows,
        "errors": errors,
        "tiers": TIERS,
        "statuses": list(STATUSES),
    }


def _live_endpoints(path: str | None = None) -> list[Endpoint]:
    eps, _ = endpoints(path)
    return eps


def latest_findings(conn, limit: int = 5) -> list[dict]:
    """Open hv.posture findings, most severe and recent first."""
    rows = conn.execute(
        "SELECT * FROM findings WHERE kind='hv.posture' AND state='open' ORDER BY "
        "CASE severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, "
        "last_seen DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def open_finding_count(conn) -> int:
    row = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE kind='hv.posture' AND state='open'").fetchone()
    return int(row[0]) if row else 0


def raw_events(conn, limit: int = 100) -> list[dict]:
    """Recent raw hypervisor events for the advanced view."""
    rows = conn.execute(
        "SELECT e.id, e.ts, e.kind, e.severity, e.target, e.summary, s.name AS sensor "
        "FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        "WHERE e.kind LIKE 'hv.%' ORDER BY e.id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


__all__ = [
    "ADAPTERS", "EVENT_KINDS", "KINDS", "STATUSES", "STATUS_LABELS", "TIERS",
    "Endpoint", "HypervisorConfigError", "endpoints", "load_all", "load_endpoints",
    "derive_findings", "resolve_actor", "sync_endpoint", "sync_all", "sync_due",
    "status", "status_all", "latest_findings",
    "open_finding_count", "raw_events", "common", "config",
]
