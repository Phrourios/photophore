"""The automation register: what starts by itself, and does it need a model?

Reads the host.automation events of the host sensors. It joins three more
facts: what a person decided about the job, what the ai-activity sensor saw it
call, and which machines talk to a cloud AI provider. It adds no conclusion:
"no sign found" is never shown as "no AI".
"""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import date, datetime, timedelta, timezone

from . import audit
from . import findings as findings_mod
from . import learning
from . import outbox
from . import platform_store as store

MAX_EVENTS = 50_000
SEEN_DAYS = 7
STALE_HOURS = 48
CODE = "ai-automation"
REVIEW_KIND = "automation.review"
REVIEW_CODE = "review-due"
REVIEW_SEVERITY = "medium"
REVIEW_FIX = ("Set a review date after today on the Automations page, or clear the owner. "
              "Accept the finding with the owner and the review as the reason.")
OWNER_MAX = 80
BUDGET_MAX = 200
DUE_SOON_DAYS = 30
NO_OWNER = "no owner"
OVERDUE = "overdue"
DUE_SOON = "due soon"
CURRENT = "current"
REPORT_HEADERS = ("Group", "Name", "Host or server", "Schedule", "Model route", "Finding status",
                  "Owner", "Review date", "Review state", "Budget note")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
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
            "schedule": "workflow schedule", "container": "running container",
            "launchd": "launchd", "task-scheduler": "Task Scheduler"}
UNATTENDED = ("timer", "cron", "agent-schedule", "file-change", "launchd", "task-scheduler")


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


def _field(value, label: str, limit: int) -> str:
    clean = " ".join(_CTRL_RE.sub(" ", str(value or "")).split())
    if len(clean) > limit:
        raise ValueError(f"{label} must be at most {limit} characters")
    return clean


def _review_date(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if not _DATE_RE.fullmatch(text):
        raise ValueError("the review date must be an ISO date, YYYY-MM-DD")
    try:
        date.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("the review date is not a real date") from exc
    return text


def _today() -> date:
    return datetime.fromtimestamp(learning._now(), tz=timezone.utc).date()


def review_state(owner: str, review_at: str, today: date | None = None) -> str:
    """The review state of one row: no owner, overdue, due soon or current.

    A row with no owner is "no owner" whatever its date. A row with an owner
    and no review date is "overdue", because no review is scheduled.
    """
    if not owner:
        return NO_OWNER
    if not review_at:
        return OVERDUE
    try:
        due = date.fromisoformat(review_at)
    except ValueError:
        return OVERDUE
    day = today or _today()
    if due < day:
        return OVERDUE
    if due <= day + timedelta(days=DUE_SOON_DAYS):
        return DUE_SOON
    return CURRENT


def ownership_rows(conn) -> dict[str, dict]:
    """{target: ownership row} for this site."""
    rows = conn.execute(
        "SELECT target, owner, review_at, budget, updated_by, updated_at "
        "FROM automation_ownership WHERE site_id=? ORDER BY target", (store.SITE_ID,)).fetchall()
    return {row["target"]: {
        "target": row["target"], "owner": row["owner"], "review_at": row["review_at"],
        "budget": row["budget"], "updated_by": row["updated_by"], "updated_at": row["updated_at"],
    } for row in rows}


def set_ownership(conn, target: str, owner: str, review_at: str, budget: str, author: str,
                  ip: str = "") -> dict | None:
    """Save or clear the owner, review date and budget note of one target.

    Raises ValueError for a bad target or date. Empty fields on all three
    remove the row. A change writes one audit row.
    """
    clean_target = _field(target, "target", store.MAX_TARGET)
    if not clean_target:
        raise ValueError("the target is missing")
    clean_owner = _field(owner, "owner", OWNER_MAX)
    clean_date = _review_date(review_at)
    clean_budget = _field(budget, "budget note", BUDGET_MAX)
    old = conn.execute(
        "SELECT owner, review_at, budget FROM automation_ownership WHERE site_id=? AND target=?",
        (store.SITE_ID, clean_target)).fetchone()
    before = (old["owner"], old["review_at"], old["budget"]) if old else ("", "", "")
    after = (clean_owner, clean_date, clean_budget)
    if before == after:
        return ownership_rows(conn).get(clean_target)
    cleared = not any(after)
    if cleared:
        conn.execute("DELETE FROM automation_ownership WHERE site_id=? AND target=?",
                     (store.SITE_ID, clean_target))
        saved = None
    else:
        now = learning._iso(learning._now())
        conn.execute(
            "INSERT INTO automation_ownership (site_id, target, owner, review_at, budget, updated_by, "
            "updated_at) VALUES (?,?,?,?,?,?,?) ON CONFLICT(site_id, target) DO UPDATE SET "
            "owner=excluded.owner, review_at=excluded.review_at, budget=excluded.budget, "
            "updated_by=excluded.updated_by, updated_at=excluded.updated_at",
            (store.SITE_ID, clean_target, clean_owner, clean_date, clean_budget, author, now))
        saved = {"target": clean_target, "owner": clean_owner, "review_at": clean_date,
                 "budget": clean_budget, "updated_by": author, "updated_at": now}
    wrote = sync_review_findings(conn)
    audit.record(conn, author, "automation.ownership_changed", clean_target,
                 {"owner": clean_owner, "review_at": clean_date, "budget": clean_budget,
                  "cleared": cleared}, ip)
    if wrote:
        outbox.publish()
    return saved


def _finding_status(finding) -> str:
    if not finding:
        return "no finding"
    state = str(finding.get("state") or "")
    return {"open": "needs an owner", "suppressed": "accepted", "resolved": "closed"}.get(state, state)


def report_rows(state: dict) -> list[list[str]]:
    """One row per automation job or repository, in the order of the page."""
    rows: list[list[str]] = []

    def add(group: str, name: str, host: str, schedule: str, routes: list, row: dict) -> None:
        values = [group, name, host, schedule, ", ".join(routes), _finding_status(row.get("finding")),
                  row.get("assigned_owner", ""), row.get("review_at", ""),
                  row.get("review_state", NO_OWNER), row.get("budget", "")]
        rows.append([str(value or "") for value in values])

    for job in state.get("jobs", []):
        use = job.get("use") if job.get("use") in USES else "unknown"
        add(USES[use][0], job.get("name", ""), job.get("host", ""), job.get("schedule", ""),
            job.get("routes") or [], job)
    for job in state.get("container_jobs", []):
        add("Containers", job.get("name", ""), job.get("host", ""), job.get("schedule", ""),
            job.get("routes") or [], job)
    for job in state.get("git_jobs", []):
        add("Git server workflows", job.get("name", ""), job.get("server", ""), job.get("schedule", ""),
            job.get("routes") or [], job)
    for repo in state.get("git_repositories", []):
        add("Git server repositories", repo.get("repository", ""), repo.get("server", ""), "", [], repo)
    return rows


def report_csv(state: dict) -> str:
    """The CSV report for a manager or auditor, with correct quoting."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(REPORT_HEADERS)
    writer.writerows(report_rows(state))
    return buf.getvalue()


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


def _collect(conn) -> dict:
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
            "ownership_target": findings_mod.scoped_target("host.exposure", host["name"], row["target"]),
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
            "ownership_target": raw["target"],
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
            "target": raw["target"], "ownership_target": raw["target"], "ref": raw["ref"],
            "created_at": raw["created_at"],
            "first_seen": raw["first_seen"], "last_seen": raw["last_seen"],
            "workflows": by_repo.get((raw["server"], raw["repository"]), 0), "finding": None,
        })
    git_jobs.sort(key=lambda j: (j["server"], j["repository"], j["workflow"]))
    keys = {findings_mod.key_for("host.exposure", j["ownership_target"], CODE): j for j in listed}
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
    owned = ownership_rows(conn)
    today = _today()
    for row in [*listed, *git_jobs, *git_repos]:
        record = owned.get(row["ownership_target"])
        row["assigned_owner"] = record["owner"] if record else ""
        row["review_at"] = record["review_at"] if record else ""
        row["budget"] = record["budget"] if record else ""
        row["review_state"] = review_state(row["assigned_owner"], row["review_at"], today)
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


def _review_title(row: dict) -> str:
    name = row.get("name") or row.get("repository") or row.get("ownership_target") or ""
    name = " ".join(str(name).split())[:120]
    owner = row.get("assigned_owner") or ""
    review_at = row.get("review_at") or ""
    if review_at:
        return f"Review overdue for {name} (due {review_at}, owner {owner})"[:200]
    return f"Review overdue for {name} (owner {owner}, no review date)"[:200]


def sync_review_findings(conn, state: dict | None = None, notify: bool = True, emit: bool = True) -> bool:
    """Open one review-due finding per overdue automation row and close the rest.

    Covers host jobs, containers, git workflows and git repositories that the
    register lists. A row with no owner is not overdue. Returns True when it
    wrote a finding row.
    """
    owned = ownership_rows(conn)
    existing = conn.execute(
        "SELECT * FROM findings WHERE kind=?", (REVIEW_KIND,)).fetchall()
    if state is None:
        if not owned and not existing:
            return False
        state = _collect(conn)
    rows = [*state["jobs"], *state["container_jobs"], *state["git_jobs"], *state["git_repositories"]]
    by_target = {row["ownership_target"]: row for row in rows}
    overdue = {target: row for target, row in by_target.items()
               if row.get("review_state") == OVERDUE}
    now = learning._iso(learning._now())
    touched = False
    existing_by_target = {row["target"]: row for row in existing}
    for target, row in overdue.items():
        current = existing_by_target.get(target)
        quiet = current is not None and current["state"] != findings_mod.STATE_RESOLVED
        findings_mod.upsert_state_finding(
            conn, REVIEW_KIND, target, REVIEW_CODE, REVIEW_SEVERITY, _review_title(row), REVIEW_FIX, now,
            notify=notify and not quiet, emit=emit and not quiet)
        touched = True
    overdue_keys = {findings_mod.key_for(REVIEW_KIND, target, REVIEW_CODE) for target in overdue}
    for finding in existing:
        if finding["key"] in overdue_keys or finding["state"] != findings_mod.STATE_OPEN:
            continue
        row = by_target.get(finding["target"])
        if row is None:
            if state["git"].get("errors"):
                continue  # a git read failed, so a missing git row is not proof
            reason = "The automation row is no longer on the Automations page."
        elif not row.get("assigned_owner"):
            reason = "The row has no owner."
        else:
            reason = "The row has a review date today or later."
        findings_mod.resolve_state_finding(conn, finding["key"], now, reason, emit=emit)
        touched = True
    return touched


def register(conn) -> dict:
    """{"jobs", "hosts", "counts"}: the current jobs of every host.

    Also opens or closes the review-due findings for the rows it lists.
    """
    state = _collect(conn)
    if sync_review_findings(conn, state):
        conn.commit()
        outbox.publish()
    return state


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
