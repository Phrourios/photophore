"""The automation register: what starts by itself, and does it need a model?

Reads the host.automation events of the host sensors. It joins three more
facts: what a person decided about the job, what the ai-activity sensor saw it
call, and which machines talk to a cloud AI provider. It adds no conclusion:
"no sign found" is never shown as "no AI".
"""
from __future__ import annotations

import json

from . import findings as findings_mod
from . import platform_store as store

MAX_EVENTS = 50_000
SEEN_DAYS = 7
STALE_HOURS = 48
CODE = "ai-automation"
# What the sensor found, in the words of the page. The order is the order of
# the list: what needs a person comes first.
USES = {
    "agent": ("Starts an agent", "Its code starts a coding agent. The agent decides what to do on each run."),
    "calls": ("Can call a model", "Its code loads a model SDK or uses a model API. It may need a model when it runs."),
    "serves": ("Serves a model", "It gives a model to other programs."),
    "mentions": ("Names a provider", "A provider's address or key name is in its code, and no call was found."),
    "unknown": ("Could not tell", "A part of its code could not be read. Read the reason before you trust it."),
    "none": ("No sign found", "The files that were read show no use of a model."),
}
TRIGGERS = {"timer": "timer", "cron": "cron", "agent-schedule": "agent's own schedule", "always-on": "always on",
            "file-change": "when a file changes", "connection": "on a connection",
            "schedule": "workflow schedule", "container": "running container"}
UNATTENDED = ("timer", "cron", "agent-schedule", "file-change")


def _data(raw) -> dict:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _text(value, limit: int = 256) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _rows(value) -> list[dict]:
    return [v for v in value if isinstance(v, dict)][:20] if isinstance(value, list) else []


def _names(value) -> list[str]:
    return [v[:64] for v in value if isinstance(v, str)][:20] if isinstance(value, list) else []


def _texts(value, limit: int = 20, size: int = 200) -> list[str]:
    return [v[:size] for v in value if isinstance(v, str)][:limit] if isinstance(value, list) else []


def hosts(conn) -> list[dict]:
    """Each host sensor with its last inventory, and what that did not read."""
    out = []
    for sensor in conn.execute(
        "SELECT id, name FROM sensors WHERE kind='host' AND revoked_at IS NULL ORDER BY name").fetchall():
        row = conn.execute(
            "SELECT ts, data, julianday('now')-julianday(ts) AS age FROM events WHERE sensor_pk=? "
            "AND kind='host.inventory' ORDER BY id DESC LIMIT 1", (sensor["id"],)).fetchone()
        jobs = _data(row["data"]).get("automations") if row else None
        jobs = jobs if isinstance(jobs, dict) else {}
        out.append({
            "pk": sensor["id"], "name": sensor["name"], "ts": row["ts"] if row else "",
            "stale": row is None or row["age"] * 24 > STALE_HOURS,
            # An older sensor, or one with the check off, sends no list.
            "reports": isinstance(jobs.get("ids"), list),
            "ids": {i for i in jobs["ids"] if isinstance(i, str)} if isinstance(jobs.get("ids"), list) else set(),
            "not_checked": [{"source": _text(n.get("source"), 64), "why": _text(n.get("why"), 200)}
                            for n in _rows(jobs.get("not_checked"))],
            "capped": jobs.get("capped") is True, "error": _text(jobs.get("error"), 64),
        })
    return out


def _observed(conn) -> dict[str, dict]:
    """{systemd unit: what the ai-activity sensor saw it call}, last days."""
    out: dict[str, dict] = {}
    for row in conn.execute(
        "SELECT ts, data FROM events WHERE site_id=? AND kind='ai.request' "
        "AND julianday(ts)>=julianday('now',?) ORDER BY id DESC LIMIT ?",
        (store.SITE_ID, f"-{SEEN_DAYS} days", MAX_EVENTS)):
        data = _data(row["data"])
        origin = data.get("origin") if isinstance(data.get("origin"), dict) else {}
        process = origin.get("process") if isinstance(origin.get("process"), dict) else {}
        model = data.get("model") if isinstance(data.get("model"), dict) else {}
        if origin.get("confidence") not in ("exact", "strong"):
            continue
        if unit := _text(process.get("systemd_unit"), 128):
            out.setdefault(unit.removesuffix(".service"), {"ts": row["ts"], "model": _text(model.get("id"), 128)})
    return out


def register(conn) -> dict:
    """{"jobs", "hosts", "counts"}: the current jobs of every host."""
    sensors = {h["pk"]: h for h in hosts(conn)}
    jobs: dict[tuple, dict] = {}
    for row in conn.execute(
        "SELECT id, sensor_pk, ts, target, data FROM events WHERE site_id=? AND kind='host.automation' "
        "ORDER BY id DESC LIMIT ?", (store.SITE_ID, MAX_EVENTS)):
        host = sensors.get(row["sensor_pk"])
        data = _data(row["data"])
        key = (row["sensor_pk"], _text(data.get("id"), 40))
        if host is None or not key[1] or (host["reports"] and key[1] not in host["ids"]):
            continue  # a revoked sensor, or a job that is gone
        if key in jobs:
            jobs[key]["first_seen"] = row["ts"]
            if data.get("code_changed") is True:
                jobs[key]["changed"] = jobs[key]["changed"] or row["ts"]
            continue
        use = _text(data.get("ai_use")) if _text(data.get("ai_use")) in USES else "unknown"
        trigger = _text(data.get("trigger"))
        schedule = _text(data.get("schedule"), 120)
        container = None
        if trigger == "container":
            container = {
                "image": _text(data.get("image"), 256),
                "compose_project": _text(data.get("compose_project"), 128),
                "labels": _texts(data.get("labels"), 64, 128),
                "schedule_facts": _texts(data.get("schedule_facts"), 12, 200),
                "scripts": _texts(data.get("scripts"), 12, 200),
            }
        scheduled = bool(schedule or any(
            fact.startswith(("label ", "crontab mount:", "systemd mount:"))
            for fact in (container or {}).get("schedule_facts", [])))
        unattended = trigger in UNATTENDED or (trigger == "container" and scheduled)
        jobs[key] = {
            "event": row["id"], "host": host["name"], "name": _text(data.get("name"), 128), "target": row["target"],
            "trigger": TRIGGERS.get(trigger, "unknown"), "schedule": schedule,
            "unattended": unattended, "enabled": data.get("enabled") is True, "container": container,
            "use": use, "label": USES[use][0], "why": USES[use][1], "owner": _text(data.get("owner"), 64),
            "program": _text(data.get("program")), "source": _text(data.get("source")),
            "routes": [r for r in _names(data.get("routes")) if r != "any"],
            "signs": [{"name": _text(s.get("name"), 64), "file": _text(s.get("file")),
                       "line": s.get("line") if isinstance(s.get("line"), int) else 0} for s in _rows(data.get("signs"))],
            "open_permissions": data.get("open_permissions") is True and use == "agent",
            "built_with": _names(data.get("built_with")), "files_read": data.get("files_read") if isinstance(data.get("files_read"), int) else 0,
            "unread": [{"file": _text(u.get("file")), "why": _text(u.get("why"), 120)}
                       for u in _rows(data.get("unread"))],
            "first_seen": row["ts"], "last_seen": row["ts"],
            "changed": row["ts"] if data.get("code_changed") is True else "",
            "seen_calling": None, "finding": None, "stale": host["stale"],
        }
    listed = list(jobs.values())
    names = [j["name"] for j in listed if j["container"] is None]
    observed = _observed(conn)
    for job in listed:
        # The activity sensor does not say which host sensor it sits beside.
        if job["container"] is None and job["name"] in observed and names.count(job["name"]) == 1:
            job["seen_calling"] = observed[job["name"]]

    git_jobs, git_repos, git_servers, git_errors = [], [], [], []
    try:
        from . import integrations as integ_mod
        from .integrations import git_server as git_mod
        raw_jobs = git_mod.jobs(conn)
        raw_repos = git_mod.repositories(conn)
        git_servers, git_errors = git_mod.servers_for(integ_mod.settings_for(conn, "git"))
    except Exception as exc:  # keep the host page working if git state is broken
        raw_jobs, raw_repos = [], []
        git_errors = [f"{type(exc).__name__}: {exc}"[:200]]
    for raw in raw_jobs:
        use = raw.get("use") if raw.get("use") in USES else "unknown"
        job = {
            "event": raw["event"], "host": raw["server"], "server": raw["server"],
            "repository": raw["repository"], "workflow": raw["workflow"], "file": raw["file"],
            "ref": raw["ref"], "target": raw["target"], "name": raw["target"],
            "trigger": TRIGGERS["schedule"], "schedule": raw["schedule"], "unattended": True,
            "enabled": True, "use": use, "label": USES[use][0], "why": USES[use][1], "owner": "",
            "program": raw["program"], "source": raw["source"], "routes": raw["routes"],
            "signs": raw["signs"], "open_permissions": raw["open_permissions"], "built_with": [],
            "files_read": raw["files_read"], "unread": raw["unread"],
            "first_seen": raw["first_seen"], "last_seen": raw["last_seen"],
            "changed": raw["changed"], "seen_calling": None, "finding": None, "stale": False,
            "last_run": raw.get("last_run"),
        }
        git_jobs.append(job)
    by_repo: dict[tuple, int] = {}
    for job in git_jobs:
        key = (job["server"], job["repository"])
        by_repo[key] = by_repo.get(key, 0) + 1
    for raw in raw_repos:
        git_repos.append({
            "event": raw["event"], "server": raw["server"], "repository": raw["repository"],
            "target": raw["target"], "ref": raw["ref"], "created_at": raw["created_at"],
            "first_seen": raw["first_seen"], "last_seen": raw["last_seen"],
            "workflows": by_repo.get((raw["server"], raw["repository"]), 0), "finding": None,
        })
    git_jobs.sort(key=lambda j: (j["server"], j["repository"], j["workflow"]))
    keys = {findings_mod.key_for("host.exposure", findings_mod.scoped_target(
        "host.exposure", j["host"], j["target"]), CODE): j for j in listed}
    for job in git_jobs:
        keys[findings_mod.key_for("git.exposure", job["target"], CODE)] = job
    for repo in git_repos:
        keys[findings_mod.key_for("git.exposure", repo["target"], CODE)] = repo
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM findings WHERE key IN (SELECT value FROM json_each(?))", (json.dumps(list(keys)),))]
    for finding in findings_mod.decorate(conn, rows):
        decision = finding.get("decision") if isinstance(finding.get("decision"), dict) else {}
        if finding["key"] in keys:
            keys[finding["key"]]["finding"] = {"id": finding["id"], "state": finding["state"],
                                               "severity": finding["severity"],
                                               "reason": decision.get("reason") or ""}
    order = list(USES)
    listed.sort(key=lambda j: (not j["enabled"], order.index(j["use"]), not j["unattended"], j["host"], j["name"]))
    active = [j for j in listed if j["enabled"]]
    git_active = [j for j in git_jobs if j["enabled"]]
    needs = [j for j in active + git_active if j["use"] in ("agent", "calls")]
    container_jobs = sorted((j for j in listed if j["container"] is not None), key=lambda j: (j["host"], j["name"]))
    return {"jobs": [j for j in listed if j["container"] is None], "container_jobs": container_jobs,
            "hosts": list(sensors.values()), "git_jobs": git_jobs,
            "git_repositories": git_repos,
            "git": {"configured": bool(git_servers), "servers": git_servers, "errors": git_errors},
            "counts": {
                "all": len(active) + len(git_active), "needs": len(needs),
                "alone": sum(j["unattended"] for j in needs),
                "unknown": sum(j["use"] == "unknown" for j in active + git_active),
                "undecided": sum(bool(j["finding"]) and j["finding"]["state"] == "open" for j in needs),
            }}


def cloud_callers(conn) -> list[dict]:
    """Machines that a gateway sensor saw talking to a cloud AI provider."""
    out: dict[tuple, dict] = {}
    for row in conn.execute(
        "SELECT ts, target, data FROM events WHERE site_id=? AND kind='ai.egress' "
        "AND julianday(ts)>=julianday('now',?) ORDER BY id DESC LIMIT ?",
        (store.SITE_ID, f"-{SEEN_DAYS} days", MAX_EVENTS)):
        dim = _data(row["data"]).get("dim")
        dim = dim if isinstance(dim, dict) else {}
        key = (_text(dim.get("client"), 128) or row["target"], _text(dim.get("dest")))
        if key[1]:
            out.setdefault(key, {"client": key[0], "dest": key[1], "last": row["ts"], "hours": 0})["hours"] += 1
    return sorted(out.values(), key=lambda r: (r["client"], r["dest"]))[:200]


def network_hosts(conn) -> int:
    """Addresses that answered a scan in the last days."""
    return conn.execute(
        "SELECT COUNT(DISTINCT target) FROM events WHERE site_id=? AND kind='scan.host' "
        "AND julianday(ts)>=julianday('now',?)", (store.SITE_ID, f"-{SEEN_DAYS} days")).fetchone()[0]
