"""Everything on this host that starts by itself, and whether it needs a model.

A job that wakes a model once a night is not running when a scanner looks. Its
schedule is there all day. So this module reads the schedules, follows each one
to its code (`aisigns`) and answers three questions apart from each other:

- What starts it: a timer, cron, an agent's own scheduler, or always on.
- `ai_use`: does it need a model each time it runs?
- `built_with`: are there signs that an agent helped to write it? A missing
  sign is "no record", never "a person wrote it".

A record holds the unit, the schedule, the path of the script and the signs.
It never holds a command line, an argument, a prompt or a value.
"""
import hashlib
import json
import os
import pwd
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import agentunits, aisigns

MAX_RECORDS = 400
_CRON_LINE = re.compile(r"^\s*(@\w+|(?:[\d*/,\-A-Za-z]+\s+){4}[\d*/,\-A-Za-z?#L]+)\s+(.+)$")
_CRON_DIRS = ("hourly", "daily", "weekly", "monthly")
_AGENT_FILES = ("CLAUDE.md", "AGENTS.md", "GEMINI.md", ".claude", ".codex", ".cursor", ".cursorrules",
                ".github/copilot-instructions.md", ".windsurf", ".kiro")


@dataclass
class Result:
    records: list = field(default_factory=list)
    checked: list = field(default_factory=list)      # sources that were read
    not_checked: list = field(default_factory=list)  # {"source","why"}
    capped: bool = False


def _owner(path: Path) -> str:
    try:
        return pwd.getpwuid(path.stat().st_uid).pw_name[:64]
    except (OSError, KeyError):
        return ""


def _values(text: str, name: str) -> list[str]:
    return [m.strip() for m in re.findall(rf"^\s*{name}\s*=[ \t]*(.*)$", text, re.M) if m.strip()]


def _built_with(files: list[str], home: Path | None) -> list[str]:
    """Agent files at the top of the repository that holds the script."""
    if not files:
        return []
    folder = Path(os.path.realpath(files[0])).parent
    for _ in range(8):
        if folder == home or folder == folder.parent:
            return []
        if (folder / ".git").exists():
            return [name for name in _AGENT_FILES if (folder / name).exists()]
        folder = folder.parent
    return []


def _digest(signs: aisigns.Signs) -> str:
    """One hash of all code that was read, so a changed job is visible."""
    pairs = sorted(zip(signs.files, signs.hashes, strict=True))
    return hashlib.sha256(json.dumps(pairs).encode()).hexdigest() if pairs else ""


def _record(kind: str, name: str, source: str, schedule: str, enabled: bool, owner: str, home: Path | None,
            signs: aisigns.Signs) -> dict:
    return {
        "id": hashlib.sha256(f"{kind}\0{source}\0{name}".encode()).hexdigest()[:20],
        "trigger": kind, "name": name[:128], "source": source[:256], "schedule": schedule[:120],
        "enabled": enabled, "owner": owner,
        "program": (signs.files[0] if signs.files else "")[:256],
        "ai_use": signs.use, "routes": signs.routes, "signs": signs.found,
        "open_permissions": signs.open_permissions,
        "built_with": _built_with(signs.files, home),
        "files_read": len(signs.files), "unread": signs.unread[:5], "capped": signs.capped,
        "code_sha256": _digest(signs),
    }


# ---- systemd

def _systemd(homes: list[Path], root: Path) -> list[dict]:
    places = [("user", home, [home / n for n in agentunits.USER_DIRS]) for home in homes]
    places.append(("system", None, [root / p for s, p in agentunits.SYSTEM_DIRS if s == "admin" and "/user" not in p]))
    places.append(("all users", None, [root / p for s, p in agentunits.SYSTEM_DIRS if s == "admin" and "/user" in p]))
    out = []
    for scope, home, folders in places:
        texts: dict[str, list[str]] = {}
        paths: dict[str, Path] = {}
        enabled: set[str] = set()
        for folder in (f for f in folders if f.is_dir()):
            enabled |= agentunits._enabled(folder)
            for path in agentunits._files(folder):
                raw = agentunits._read(path, agentunits.MAX_UNIT_BYTES, home)
                if raw is None:
                    continue
                unit = path.parent.name.removesuffix(".d") if path.suffix == ".conf" else path.name
                texts.setdefault(unit, []).append(raw.decode("utf-8", "replace"))
                if path.suffix != ".conf":
                    paths.setdefault(unit, path)
        starters: dict[str, list[str]] = {}
        for unit in paths:
            stem, _, suffix = unit.rpartition(".")
            if suffix in ("timer", "path", "socket"):
                named = _values("\n".join(texts[unit]), "Unit" if suffix != "socket" else "Service")
                starters.setdefault(named[-1] if named else f"{stem}.service", []).append(unit)
        for unit, path in paths.items():
            if not unit.endswith(".service"):
                continue
            text = re.sub(r"\\\n", " ", "\n".join(texts[unit]))
            by = [s for s in starters.get(unit, ()) if s in enabled] or starters.get(unit, [])
            kind, schedule = "always-on", ""
            if by:
                starter = "\n".join(texts[by[0]])
                kind = {"timer": "timer", "path": "file-change", "socket": "connection"}[by[0].rpartition(".")[2]]
                schedule = ", ".join(v for key in ("OnCalendar", "OnUnitActiveSec", "OnBootSec", "OnActiveSec")
                                     for v in _values(starter, key))
            cwd = next((Path(v.lstrip("-").replace("%h", str(home or "/root"))) for v in
                        _values(text, "WorkingDirectory")[-1:] if not v.startswith("~")), None)
            reader = aisigns.Reader(home, cwd, root)
            for command in _values(text, r"ExecStart(?:Pre|Post)?"):
                reader.follow(command.lstrip("-@:+!|"), str(path))
            reader._text("\n".join(f"{k}=" for k in re.findall(r"\b([A-Z][A-Z0-9_]{3,40})=", text)), str(path))
            on = any(s in enabled for s in by) if by else unit in enabled
            if not on and reader.out.use in ("none", "unknown"):
                continue  # a unit that nothing starts
            out.append(_record(kind, unit.removesuffix(".service"), str(path), schedule,
                               on, _owner(path), home, reader.out))
    return out


# ---- cron

def _cron_text(text: str, path: Path, with_user: bool, homes: list[Path], root: Path) -> list[dict]:
    out = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#") or not (m := _CRON_LINE.match(line)):
            continue
        schedule, command = " ".join(m.group(1).split()), m.group(2)
        user = path.name
        if with_user:
            user, _, command = command.partition(" ")
        home = next((h for h in homes if h.name == user), root / "root" if user == "root" else None)
        # % ends the command: the rest is standard input.
        signs = aisigns.Reader(home, home, root)
        signs.follow("sh -c " + "'" + re.split(r"(?<!\\)%", command)[0].replace("'", "'\\''") + "'", str(path), number)
        name = os.path.basename(signs.out.files[0]) if signs.out.files else f"line {number}"
        out.append(_record("cron", f"{name} ({schedule})", str(path), schedule, True, user[:64], home, signs.out))
    return out


def _cron(homes: list[Path], root: Path, result: Result) -> list[dict]:
    out = []
    tables = [(root / "etc/crontab", True), *((p, True) for p in sorted(root.glob("etc/cron.d/*")))]
    spools = [root / "var/spool/cron/crontabs", root / "var/spool/cron"]
    for spool in spools:
        try:
            tables.extend((p, False) for p in sorted(spool.iterdir()) if p.is_file())
        except FileNotFoundError:
            continue
        except OSError:
            result.not_checked.append({"source": "users' crontabs", "why": "the sensor cannot read them; run it as root"})
            break
    for path, with_user in tables:
        raw = agentunits._read(path, agentunits.MAX_UNIT_BYTES)
        if raw is not None and not path.name.startswith(".") and path.name != "0hourly":
            out.extend(_cron_text(raw.decode("utf-8", "replace"), path, with_user, homes, root))
    for period in _CRON_DIRS:
        for path in sorted(root.glob(f"etc/cron.{period}/*")):
            if path.is_file() and not path.name.startswith("."):
                signs = aisigns.Reader(None, None, root)
                signs.follow(str(path), str(path))
                out.append(_record("cron", path.name, str(path), period, os.access(path, os.X_OK), _owner(path),
                                   None, signs.out))
    return out


# ---- schedulers inside agents. Paths from the vendors' docs, 2026-12-23.

def _agent_schedules(homes: list[Path]) -> list[dict]:
    out = []

    def add(home: Path, agent: str, name: str, path: Path, schedule: str, enabled: bool) -> None:
        signs = aisigns.Signs()
        signs.add("agent", agent, "", str(path), 0)
        out.append(_record("agent-schedule", name, str(path), schedule, enabled, _owner(path), home, signs))

    for home in homes:
        for path in sorted(home.glob(".claude/scheduled-tasks/*/SKILL.md")):
            # The file holds the prompt. Its schedule is in the app, not here.
            add(home, "Claude Code", path.parent.name, path, "set in the app", True)
        for path in (home / ".hermes/cron/jobs.json", *sorted(home.glob(".hermes/profiles/*/cron/jobs.json"))):
            raw = agentunits._read(path, 1024 * 1024, home)
            try:
                data = json.loads(raw) if raw else {}
            except (ValueError, RecursionError):
                continue
            jobs = data.get("jobs") if isinstance(data, dict) else data
            for job in jobs if isinstance(jobs, list) else ():
                if isinstance(job, dict):
                    # The id only: Hermes makes the name from the prompt.
                    add(home, "Hermes", str(job.get("id") or "job"), path, str(job.get("schedule_display") or ""),
                        job.get("enabled") is not False)
    return out


def scan(homes: list[Path], root: Path = Path("/")) -> Result:
    result = Result()
    for source, read in (("systemd", lambda: _systemd(homes, root)),
                         ("cron", lambda: _cron(homes, root, result)),
                         ("agent schedulers", lambda: _agent_schedules(homes))):
        try:
            result.records.extend(read())
            result.checked.append(source)
        except (OSError, ValueError, RecursionError) as exc:
            result.not_checked.append({"source": source, "why": type(exc).__name__})
    result.not_checked.extend((
        {"source": "containers", "why": "schedules and code inside containers are not read"},
        {"source": "CI and git servers", "why": "a workflow runs on another machine"},
        {"source": "cloud agents", "why": "they leave nothing on this host"},
    ))
    if len(result.records) > MAX_RECORDS:
        # Keep what matters: jobs that need a model come first.
        order = ("agent", "calls", "serves", "mentions", "unknown", "none")
        result.records.sort(key=lambda r: order.index(r["ai_use"]))
        del result.records[MAX_RECORDS:]
        result.capped = True
    return result


# ---- what one pass reports

REFRESH_S = 86400  # each record again once a day, so the hub's copy outlives its retention
_NEEDS = ("agent", "calls")
_UNATTENDED = ("timer", "cron", "agent-schedule", "file-change")
CODE = "ai-automation"


def target_of(record: dict) -> str:
    return f"{record['trigger']}/{record['name']}/{record['id'][:6]}"


def _severity(record: dict) -> str:
    if record["ai_use"] == "agent" and record["open_permissions"]:
        return "high"
    return "medium" if record["trigger"] in _UNATTENDED else "low"


def _title(record: dict) -> str:
    names = sorted({s["name"] for s in record["signs"] if s["sign"] == "agent"})
    does = f"can start {' or '.join(names[:2])}" if record["ai_use"] == "agent" else "can call an AI model"
    when = f" ({record['schedule']})" if record["schedule"] and record["trigger"] != "always-on" else ""
    kind = {"always-on": "Always-on service", "connection": "Service started by a connection",
            "file-change": "Job started by a file change"}.get(record["trigger"], "Scheduled job")
    lead = "Agent permission prompts are off: " if _severity(record) == "high" else ""
    return f"{lead}{kind} {record['name']} {does}{when}"


def _load(path: Path) -> dict:
    try:
        state = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def observe(cfg, make, make_finding, homes: list[Path], now: float) -> tuple[list[dict], dict, list[str] | None]:
    """(events, the summary for the inventory, targets of open findings).

    A record is sent when it is new, when it changed and once a day. The third
    value is None when the list is not complete: the hub then closes nothing."""
    result = scan(homes, Path(cfg.systemd_root))
    path = Path(cfg.state_dir) / "automations.json"
    sent, kept, events, targets = _load(path), {}, [], []
    for record in result.records:
        body = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
        old = sent.get(record["id"]) if isinstance(sent.get(record["id"]), dict) else {}
        target = target_of(record)
        news = old.get("sha256") != body or not 0 <= now - float(old.get("sent") or 0) < REFRESH_S
        finding = record["enabled"] and record["ai_use"] in _NEEDS
        if finding:
            targets.append(target)
        if news:
            changed = bool(old) and old.get("code") != record["code_sha256"]
            events.append(make("info", target, f"automation: {record['name']}", {**record, "code_changed": changed}))
            if finding:
                events.append(make_finding(_severity(record), target, _title(record), {
                    "code": CODE, **{k: record[k] for k in (
                        "trigger", "name", "source", "schedule", "owner", "program", "ai_use", "routes", "signs",
                        "open_permissions")},
                    "fix": "Find out who owns this job, which account pays for the model and what the job may "
                           "change. Accept it with that answer as the reason, or turn it off.",
                }))
        kept[record["id"]] = {"sha256": body, "sent": now if news else old["sent"], "code": record["code_sha256"]}
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_suffix(".part")
    part.write_text(json.dumps(kept))
    part.replace(path)
    summary = {"ids": [r["id"] for r in result.records], "checked": result.checked,
               "not_checked": result.not_checked, "capped": result.capped}
    complete = not result.capped and {"systemd", "cron"} <= set(result.checked)
    return events, summary, targets if complete else None
