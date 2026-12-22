"""Proxmox Backup Server read-only integration.

Reads datastores, snapshots (last backup age per guest), verify, prune and GC
job status through GET requests only. Logs and failed tasks are read only
when syslog=true. Privileges checked against the PBS API viewer on
2026-12-15: Datastore.Audit on /datastore, Sys.Audit on /system for the
system log and tasks. Certificate info needs Sys.Modify on
/system/certificates, so certificate expiry is not checked on PBS.
"""
from __future__ import annotations

import time

from .. import platform_store as store
from . import common
from . import config as hvconfig
from .proxmox import _parse_syslog

PRODUCT = "proxmox-backup-server"
BACKUP_MAX_AGE_DAYS = 7
MAX_DATASTORES = 64
MAX_SNAPSHOTS = 2000
SYSLOG_LIMIT = 500
TASK_LIMIT = 200
MAX_LOG_LINES = 200


def _data(resp):
    if isinstance(resp, dict) and "data" in resp:
        return resp["data"]
    return resp


def _failed_state(value) -> bool:
    return str(value or "").strip().lower() in ("error", "failed", "failure", "err", "warning")


def sync(conn, endpoint: hvconfig.Endpoint, user_id: int = 0, *,
         client_factory=None, clock=time.monotonic, sleep=time.sleep,
         now: float | None = None, max_age_days: int = BACKUP_MAX_AGE_DAYS) -> dict:
    started = store.now_iso()
    now = time.time() if now is None else now
    client = common.ReadOnlyClient(conn, endpoint, user_id, client_factory=client_factory,
                                   clock=clock, sleep=sleep)
    summary = {"datastores": 0, "snapshots": 0, "events": 0, "posture": 0}
    not_checked: list[str] = []
    try:
        _sync(conn, endpoint, client, summary, not_checked, now, max_age_days)
        status = "ok"
    except common.HypervisorError as exc:
        status = exc.status
        summary["error"] = str(exc)[:300]
    except Exception as exc:
        status = "error"
        summary["error"] = f"{type(exc).__name__}: {exc}"[:300]
    if not_checked:
        summary["not_checked"] = sorted(set(not_checked))[:20]
    summary["requests"] = client.requests
    store.record_integration_run(conn, endpoint.label, started, status, summary)
    return {"status": status, **summary}


def _sync(conn, endpoint, client, summary, not_checked, now, max_age_days):
    events: list = []
    cursor = common.load_json_setting(conn, common.cursor_key(endpoint), {})
    try:
        ver = _data(client.get_json("/version"))
        version = common.clean_text((ver or {}).get("version"), 60)
        if version:
            events.append(common.event(
                "hv.version", "info", endpoint.label, f"Proxmox Backup Server {version}",
                {"product": PRODUCT, "version": version,
                 "release": common.clean_text((ver or {}).get("release"), 20)}))
    except common.HypervisorError as exc:
        if exc.status == "auth_failed":
            not_checked.append("version")
        else:
            raise
    stores_raw = _data(client.get_json("/admin/datastore"))
    stores = []
    for item in stores_raw if isinstance(stores_raw, list) else []:
        name = item.get("store") if isinstance(item, dict) else item
        if isinstance(name, str) and name:
            stores.append(common.clean_text(name, 64))
            if len(stores) >= MAX_DATASTORES:
                break
    summary["datastores"] = len(stores)
    cutoff = now - max_age_days * 86400
    latest: dict[tuple, int] = {}
    for store_name in stores:
        try:
            snaps = _data(client.get_json(f"/admin/datastore/{store_name}/snapshots"))
        except common.HypervisorError as exc:
            if exc.status == "auth_failed":
                not_checked.append("datastore snapshots")
                continue
            raise
        for snap in snaps if isinstance(snaps, list) else []:
            if not isinstance(snap, dict):
                continue
            summary["snapshots"] += 1
            if summary["snapshots"] > MAX_SNAPSHOTS:
                not_checked.append("datastore snapshots")
                break
            btype = common.clean_text(snap.get("backup-type"), 32)
            bid = common.clean_text(snap.get("backup-id"), 120)
            btime = snap.get("backup-time")
            if not bid or isinstance(btime, bool) or not isinstance(btime, (int, float)):
                continue
            key = (btype, bid)
            if int(btime) > latest.get(key, 0):
                latest[key] = int(btime)
    for (btype, bid), btime in sorted(latest.items()):
        if btime < cutoff:
            age = max(0, int((now - btime) // 86400))
            target = f"{btype}/{bid}"
            events.append(common.posture(
                "backup-stale", "medium", target,
                f"No backup for {bid} newer than {max_age_days} days",
                {"backup_type": btype, "backup_id": bid, "last_backup": btime, "age_days": age}))
    for path, code, label in (
        ("/admin/verify", "verify-failed", "verify"),
        ("/admin/prune", "prune-failed", "prune"),
        ("/admin/gc", "gc-failed", "garbage collection"),
    ):
        try:
            jobs = _data(client.get_json(path))
        except common.HypervisorError as exc:
            if exc.status == "auth_failed":
                not_checked.append(f"{label} jobs")
                continue
            raise
        for job in jobs if isinstance(jobs, list) else []:
            if not isinstance(job, dict):
                continue
            state = job.get("last-run-state") or job.get("state")
            if state is not None and _failed_state(state):
                jid = common.clean_text(job.get("id") or job.get("store") or "job", 64)
                target = f"{label}/{jid}"
                events.append(common.posture(
                    code, "medium", target, f"PBS {label} job {jid} last run failed",
                    {"job": jid, "store": common.clean_text(job.get("store"), 64),
                     "state": common.clean_text(state, 40)}))
    if endpoint.syslog:
        _sync_logs(client, cursor, events)
    events.append(common.event(
        "hv.inventory", "info", endpoint.label,
        f"{len(stores)} datastore(s), {len(latest)} backup group(s) read",
        {"kind": endpoint.kind, "datastores": stores, "guests": len(latest)}))
    common.save_json_setting(conn, common.cursor_key(endpoint), cursor)
    result = common.record_events(conn, endpoint, events, not_checked, now)
    summary["events"] = result.get("accepted", 0)
    summary["posture"] = sum(1 for e in events if e[0] == "hv.posture")


def _sync_logs(client, cursor, events):
    node = "localhost"
    syslog_cursor = cursor.get("syslog") if isinstance(cursor.get("syslog"), dict) else {}
    last_n = int(syslog_cursor.get(node, 0) or 0)
    try:
        raw = _data(client.get_json(f"/nodes/{node}/syslog", {"limit": SYSLOG_LIMIT}))
    except common.HypervisorError:
        return
    entries = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, dict):
            n = item.get("n")
            if isinstance(n, int) and not isinstance(n, bool) and n > last_n:
                entries.append(item)
    entries.sort(key=lambda x: int(x.get("n", 0)))
    if len(entries) > MAX_LOG_LINES:
        entries = entries[-MAX_LOG_LINES:]
    if entries:
        last_n = max(last_n, int(entries[-1].get("n", last_n)))
    syslog_cursor[node] = last_n
    cursor["syslog"] = syslog_cursor
    known = set(cursor.get("root_ips") or [])
    auth_events, known = _parse_syslog(entries, known)
    events.extend(auth_events)
    cursor["root_ips"] = sorted(known)[:50]
    try:
        tasks = _data(client.get_json(f"/nodes/{node}/tasks", {"limit": TASK_LIMIT}))
    except common.HypervisorError:
        return
    seen = cursor.get("failed_tasks") if isinstance(cursor.get("failed_tasks"), list) else []
    seen_set = set(seen)
    new_seen = list(seen)
    for task in tasks if isinstance(tasks, list) else []:
        if not isinstance(task, dict):
            continue
        upid = str(task.get("upid") or "")
        exitstatus = task.get("exitstatus")
        if not upid or exitstatus in (None, "", "OK") or upid in seen_set:
            continue
        seen_set.add(upid)
        new_seen.append(upid)
        events.append(common.event(
            "hv.task", "medium", node, "Failed PBS task",
            {"worker_type": common.clean_text(task.get("worker_type"), 60),
             "upid": upid[:80], "status": common.clean_text(exitstatus, 200)}))
    cursor["failed_tasks"] = new_seen[-200:]
