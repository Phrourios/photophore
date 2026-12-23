"""Compare the agent files and units with the last pass and build the events.

Severity, in one place:

- `high`: the change lets an agent act without asking.
- `medium`: everything else that a person has to look at. A new hook, MCP
  server, plugin, permission or trusted project is at least this with any
  writer: a hijacked agent is also a known agent.
- `low`: an agent changed its own settings file, its own program did it, the
  owner of the file ran it, both versions could be read, and nothing that gives
  power is new. All five, or it is `medium`.
"""
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import agentcfg, agentselect, agentunits
from .writer import Recorder, is_agent_itself

FIX = ("Review the change. If you did not make it, restore the file "
       "from a known copy and review the agent's last session.")
FIX_REMOVED = ("Restore the file unless the removal was planned, then "
               "review the agent's last session.")
FIX_UNIT = ("Read the unit with systemctl cat. If you did not add it, disable it, remove the file "
            "and review what it started.")
RISK_TITLES = {
    "approvals-off": "Agent can act without asking", "new-hook": "New hook",
    "new-mcp-server": "New MCP server", "mcp-server-changed": "MCP server changed",
    "new-plugin": "New plugin", "plugin-changed": "Plugin changed",
    "wider-permission": "Wider permission", "project-trusted": "Project trusted",
    "environment-changed": "Agent environment or provider changed",
}
MAX_LISTED = 20
# More files of one skill in one pass are an install or an update: one event.
MAX_SINGLE = 5


@dataclass
class Result:
    events: list[dict] = field(default_factory=list)
    files: dict[str, dict] = field(default_factory=dict)
    projects: int = 0
    units: int = 0
    error: str = ""
    delta: dict[str, int] = field(default_factory=lambda: {"added": 0, "changed": 0, "removed": 0})
    rebaselined: int = 0
    away: int = 0  # files in a home that is not there now, so not checked
    writer: dict = field(default_factory=lambda: {"source": "off"})


def _issue_event(make: Callable, issue: dict) -> dict:
    path, limit = issue["path"], issue.get("limit")
    if issue["kind"] == "size":
        return make("medium", path, f"Agent skill file is too large to hash: {path}",
                    {"code": "agent-file-too-large", "path": path, "size": issue["size"], "limit": limit,
                     "fix": "Move the file out of the skill directory or reduce it below "
                            "the limit, then review the skill."})
    if issue["kind"] == "link":
        return make("low", path, f"Agent file links to a private file of another owner: {path}",
                    {"code": "agent-link-not-followed", "path": path,
                     "fix": "Check where the link leads. The sensor does not read the file. "
                            "Replace the link with a file, or remove it."})
    what, fix = {
        "projects": ("project cap", "Remove old folders. The sensor does not read agent files in the "
                                    "projects beyond the cap."),
        "units": ("unit cap", "Remove old unit files. The sensor does not read the units beyond the cap."),
    }.get(issue["kind"], ("file cap", "Raise agent_watch_max or reduce the number of watched skill files."))
    return make("medium", path, f"Agent watch stopped at the {what}: {path}",
                {"code": "agent-watch-capped", "path": path, "limit": limit, "fix": fix})


def _writer_data(writer: Recorder, path: str) -> tuple[dict, list[dict]]:
    """(what the event says, every process that wrote the file since the last pass)."""
    processes, reason = writer.writers(path)
    if not processes:
        return {"status": "unknown", "source": writer.source, "reason": reason}, []
    last = processes[-1]
    data = {"status": "known", "source": writer.source,
            **{k: last[k] for k in ("exe", "uid", "agent", "agent_via", "started_by", "parents")}}
    others = sorted({p["exe"] for p in processes[:-1]} - {last["exe"]})
    return data | ({"also": others} if others else {}), processes


def _owner_uid(path: str) -> int:
    try:
        return os.stat(path).st_uid
    except OSError:
        return -1


def _own_change(agent: str, role: str, path: str, old: dict, new: dict, processes: list[dict]) -> bool:
    """The agent's own program changed the agent's own settings, and no one else did."""
    owner = _owner_uid(path)
    return (role == "settings" and not old.get("unparsed") and not new.get("unparsed") and bool(processes)
            and all(p["agent"] == agent and is_agent_itself(p, owner) for p in processes))


def _by_real_file(paths: list[str]) -> list[list[str]]:
    """One skill linked into four agents is one change, not four."""
    groups: dict[str, list[str]] = {}
    for path in paths:
        groups.setdefault(os.path.realpath(path), []).append(path)
    return list(groups.values())


def _file_event(make: Callable, writer: Recorder, survey: agentcfg.Survey, change: str, paths: list[str],
                old: dict | None, comparable: bool) -> dict:
    key = paths[0]
    record = survey.files[key]
    agent, role = survey.owners.get(key, ("", ""))
    found: list[str] = []
    counts: dict = {}
    # An older sensor saved no power, and an unreadable file has none to compare.
    if old is None or (comparable and not old.get("unparsed") and not record.get("unparsed")):
        found, counts = agentselect.risks((old or {}).get("power", {}), record.get("power", {}))
    wrote, processes = _writer_data(writer, key)
    severity = "high" if "approvals-off" in found else "medium"
    if found:
        summary = f"{RISK_TITLES[found[0]]}: agent instruction or config file {change}: {key}"
    elif old is not None and comparable and _own_change(agent, role, key, old, record, processes):
        severity = "low"
        summary = f"{agent} changed its own settings: {key}"
    else:
        summary = f"Agent instruction or config file {change}: {key}"
    data = {
        "code": f"agent-config-changed-{record['sha256'][:12]}", "path": key, "change": change,
        "sha256": record["sha256"], "size": record["size"],
        # "selected": the hash covers the parts that give power, not the whole file.
        "hash_of": "selected" if record.get("selected") else "file",
        "agent": agent, "role": role, "risks": found, "power": counts, "writer": wrote, "fix": FIX,
    }
    if old is not None:
        data["previous_sha256"] = old.get("sha256", "")
    if len(paths) > 1:
        data["also_at"] = paths[1:MAX_LISTED + 1]
    return make(severity, key, summary, data)


def _listed(paths: list[str], files: dict, old_files: dict) -> list[dict]:
    return [{"path": p, "sha256": files.get(p, {}).get("sha256", ""),
             "previous_sha256": old_files.get(p, {}).get("sha256", "")} for p in paths[:MAX_LISTED]]


def _project_event(make: Callable, survey: agentcfg.Survey, project: str, paths: list[str]) -> dict:
    """A project seen for the first time is one event, not one for each file."""
    power: dict[str, dict] = {}
    for path in paths:
        for section, items in survey.files[path].get("power", {}).items():
            power.setdefault(section, {}).update(items)
    found, counts = agentselect.risks({}, power)
    severity = "high" if "approvals-off" in found else "medium" if found else "low"
    lead = f"{RISK_TITLES[found[0]]}: " if found else ""
    return make(severity, project, f"{lead}New project with {len(paths)} agent files: {project}",
                {"code": "agent-project-new", "path": project, "files": len(paths), "risks": found, "power": counts,
                 "listed": _listed(paths, survey.files, {}),
                 "fix": "Read the agent files of this project before you run an agent in it."})


def _split_groups(delta: dict, survey: agentcfg.Survey, old_files: dict) -> dict[str, list[str]]:
    """Take whole skills out of the delta: a new one, or one with many new contents."""
    groups: dict[str, list[str]] = {}
    for path in (*delta["added"], *delta["changed"]):
        if folder := survey.groups.get(path):
            groups.setdefault(folder, []).append(path)
    out = {}
    for folder, paths in groups.items():
        new = len(paths) > 1 and not any(p.startswith(f"{folder}/") for p in old_files) \
            and survey.owners[paths[0]][1] == "skills"
        if new or len(paths) > MAX_SINGLE:
            out[folder] = paths
            for change in ("added", "changed"):
                delta[change] = [p for p in delta[change] if p not in paths]
    return out


def _same_folders(groups: dict[str, list[str]]) -> list[tuple[list[str], list[str]]]:
    """[(folders, files)]: one skill that is linked into several places is one item."""
    out = []
    for folders in _by_real_file(sorted(groups)):
        out.append((folders, groups[folders[0]]))
    return out


def _group_event(make: Callable, writer: Recorder, survey: agentcfg.Survey, folders: list[str],
                 paths: list[str], old_files: dict) -> dict:
    folder = folders[0]
    data = {"code": "agent-folder-changed", "path": folder, "files": len(paths),
            "agent": survey.owners[paths[0]][0], "listed": _listed(paths, survey.files, old_files),
            "writer": _writer_data(writer, paths[0])[0], "fix": FIX}
    if len(folders) > 1:
        data["also_at"] = folders[1:MAX_LISTED + 1]
    return make("medium", folder, f"{len(paths)} agent files added or changed in one folder: {folder}", data)


def _top_missing(path: str) -> str:
    """The highest folder above `path` that is gone, or `path`."""
    top = path
    while (parent := os.path.dirname(top)) != top and not os.path.lexists(parent):
        top = parent
    return top


def _removed_events(make: Callable, writer: Recorder, removed: list[str], old_files: dict,
                    known: list[str]) -> list[dict]:
    """One event for each folder that is gone, and one for each other file."""
    groups: dict[str, list[str]] = {}
    for path in removed:
        groups.setdefault(_top_missing(path), []).append(path)
    events = []
    for top, paths in sorted(groups.items()):
        if len(paths) > 1 or top in known:
            project = any(p == top or p.startswith(f"{top}/") for p in known)
            events.append(make(
                "low" if project else "medium", top, f"Folder with {len(paths)} agent files removed: {top}",
                {"code": "agent-folder-removed", "path": top, "files": len(paths), "project": project,
                 "listed": _listed(paths, {}, old_files), "fix": FIX_REMOVED}))
            continue
        old = old_files[paths[0]].get("sha256", "")
        events.append(make(
            "medium", paths[0], f"Agent instruction or config file removed: {paths[0]}",
            {"code": f"agent-config-removed-{old[:12]}", "path": paths[0], "change": "removed",
             "previous_sha256": old, "writer": _writer_data(writer, paths[0])[0], "fix": FIX_REMOVED}))
    return events


def _unit_event(make: Callable, writer: Recorder, change: str, path: str, record: dict,
                old: dict | None) -> dict | None:
    severity = agentunits.severity(change, record)
    if severity is None:
        return None
    agent = record.get("agent", "")
    starts = f" that starts {agent}" if agent else ""
    data = {
        "code": "agent-unit-removed" if change == "removed" else "agent-unit-changed",
        "path": path, "change": change, "unit": record.get("unit", ""), "scope": record.get("scope", ""),
        "agent": agent, "agent_via": record.get("via", ""), "program": record.get("program", ""),
        "enabled": bool(record.get("enabled")), "previous_sha256": (old or {}).get("sha256", ""), "fix": FIX_UNIT,
        "writer": _writer_data(writer, path)[0],
    }
    if change != "removed":
        data["sha256"] = record["sha256"]
    return make(severity, path, f"systemd unit{starts} {change}: {path}", data)


def _file_events(make: Callable, writer: Recorder, survey: agentcfg.Survey, old_files: dict,
                 same_scope: bool, known: list[str], homes: list[Path], result: Result) -> None:
    delta = agentcfg.diff(old_files, survey.files)
    if not same_scope:
        # The sensor now watches other files than at the last run (an upgrade
        # or a new cap). Files it had not watched before are the new baseline,
        # not additions. Changes still report, unless the old hash was made in
        # another way.
        result.rebaselined = len(delta["added"])
        delta["added"] = []
        reread = {p for p in delta["changed"] if agentcfg.hashed_another_way(old_files[p], survey.files[p])}
        result.rebaselined += len(reread)
        delta["changed"] = [p for p in delta["changed"] if p not in reread]
    result.delta = {key: len(value) for key, value in delta.items()}

    # A home that is not there now (not mounted) was not checked. Its files
    # stay in the baseline and are not reported as removed.
    here = [f"{home}/" for home in homes]
    away = [p for p in delta["removed"] if not p.startswith("/etc/") and not p.startswith(tuple(here))]
    survey.files.update({p: old_files[p] for p in away})
    result.away = len(away)
    delta["removed"] = [p for p in delta["removed"] if p not in away]

    new_projects = {p: [] for p in sorted(set(survey.projects) - set(known), key=len, reverse=True)}
    single = []
    for path in delta["added"]:
        project = next((p for p in new_projects if path.startswith(f"{p}/")), None)
        (single if project is None else new_projects[project]).append(path)
    delta["added"] = single
    for folders, paths in _same_folders(_split_groups(delta, survey, old_files)):
        result.events.append(_group_event(make, writer, survey, folders, paths, old_files))
    for project, paths in sorted(new_projects.items()):
        if paths:
            result.events.append(_project_event(make, survey, project, paths))
    for paths in _by_real_file(delta["added"]):
        result.events.append(_file_event(make, writer, survey, "added", paths, None, True))
    for paths in _by_real_file(delta["changed"]):
        result.events.append(
            _file_event(make, writer, survey, "changed", paths, old_files[paths[0]], same_scope))
    result.events.extend(_removed_events(make, writer, delta["removed"], old_files, known))


def observe(cfg, make: Callable, writer: Recorder | None = None) -> Result:
    """One pass. `make(severity, target, summary, data)` builds an event."""
    writer = writer or Recorder(cfg.proc_root)
    began = time.time()
    state_dir = Path(cfg.state_dir)
    known, old_units = agentcfg.load_extra(state_dir)
    survey = agentcfg.survey(cfg, known=known)
    result = Result(files=survey.files, projects=len(survey.projects), error=survey.error)

    units: dict[str, dict] | None = None
    capped = False
    # Units matter on a machine with agents. On another one a unit in a user's
    # folder is not this sensor's business.
    homes = agentcfg.homes(cfg)
    if cfg.agent_units and (survey.files or old_units):
        units, folders, capped = agentunits.scan(homes, Path(cfg.systemd_root))
        result.units = len(units)
        survey.dirs.update(dict.fromkeys(folders))
        if capped:
            survey.issues.append({"kind": "units", "path": str(cfg.systemd_root), "limit": agentunits.MAX_UNITS})
    result.events.extend(_issue_event(make, issue) for issue in survey.issues)

    scope = agentcfg.scope(cfg)
    previous = agentcfg.load(state_dir)
    if previous is not None:
        old_files, old_scope = previous
        _file_events(make, writer, survey, old_files, old_scope == scope, known, homes, result)
        if units is not None and old_units is not None:
            for change, path, record in agentunits.diff(old_units, units):
                if old_scope != scope and change == "added":
                    result.rebaselined += 1
                    continue
                event = _unit_event(make, writer, change, path, record, old_units.get(path))
                result.events.extend([event] if event else [])
    try:
        agentcfg.save(state_dir, survey.files, scope, survey.projects, units if units is not None else old_units)
    except OSError as exc:
        result.error = str(exc)[:120]

    writer.forget(began)
    writer.watch(survey.dirs)
    result.writer = {"source": writer.source, "folders": len(getattr(writer, "marked", {})),
                     "folders_failed": getattr(writer, "unmarked", 0), "error": writer.error}
    return result
