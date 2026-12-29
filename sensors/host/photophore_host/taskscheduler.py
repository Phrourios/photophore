"""Windows Task Scheduler job XML as automation records.

This module reads exported Task Scheduler XML (one `<Task>` document) and
reports the facts the Automations page needs: task name and XML path, account,
enabled state, trigger schedule facts, the executable path and code signs
from `aisigns`. Arguments are scanned for signs and are never stored; nor are
descriptions, prompts, working directory values or other XML content.

The parser is bounded: file bytes, XML depth, element count, string length,
triggers, actions and the command text scanned. Malformed or oversized input
raises `TaskXmlError`; the scan helpers skip such a file and keep the rest.

The module is not called by the default host sensor pass yet. The host sensor
runs on Linux today; a Windows pass can call `scan` or `default_paths` later.
"""
import os
import re
from pathlib import Path

from . import aisigns, automations
from .agentunits import _read
from .xmlbounded import Element, XmlError, parse_xml

MAX_XML_BYTES = 512 * 1024
MAX_XML_DEPTH = 24
MAX_XML_ELEMENTS = 4000
MAX_XML_STRING = 4096
MAX_XML_TOTAL_TEXT = 256 * 1024
MAX_SCAN_TEXT = 16 * 1024
MAX_TRIGGERS = 64
MAX_ACTIONS = 32
MAX_SCHEDULE_FACTS = 12
MAX_RECORDS = 400
MAX_PATHS = 1000

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_BOUNDARY_RE = re.compile(r"^[0-9T:.+\-Z ]{1,40}$")
_DURATION_RE = re.compile(r"^[A-Za-z0-9.]{1,32}$")
_EXE_RE = re.compile(r"(?i)\.(?:exe|cmd|bat|com)(?=[\s\"']|$)")
_DAYS = frozenset(("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"))
_MONTHS = frozenset(("January", "February", "March", "April", "May", "June", "July", "August",
                     "September", "October", "November", "December"))


class TaskXmlError(ValueError):
    """A Task Scheduler XML document is malformed or larger than its bounds."""


def _clean(value: str, limit: int) -> str:
    return _CONTROL_RE.sub("", value).strip()[:limit]


def _leaf(node: Element | None, name: str) -> str | None:
    if node is None:
        return None
    child = node.child(name)
    if child is None:
        return None
    if child.has_children():
        raise TaskXmlError(f"{name} must hold text only")
    return child.value.strip()


def _bool_leaf(node: Element | None, name: str, default: bool) -> bool:
    text = _leaf(node, name)
    if text is None:
        return default
    if text.lower() == "true":
        return True
    if text.lower() == "false":
        return False
    raise TaskXmlError(f"{name} is not a boolean")


def _int_leaf(node: Element, name: str, low: int, high: int, default: int) -> int:
    text = _leaf(node, name)
    if text is None:
        return default
    if len(text) > 6 or not text.isdigit():
        raise TaskXmlError(f"{name} is not an integer")
    value = int(text)
    if not low <= value <= high:
        raise TaskXmlError(f"{name} is out of range")
    return value


def _boundary(node: Element) -> str:
    text = _leaf(node, "StartBoundary")
    if not text:
        return ""
    if not _BOUNDARY_RE.fullmatch(text):
        raise TaskXmlError("StartBoundary is malformed")
    return text


def _repetition(node: Element) -> str:
    repetition = node.child("Repetition")
    if repetition is None:
        return ""
    parts = []
    for name in ("Interval", "Duration"):
        value = _leaf(repetition, name)
        if value:
            if not _DURATION_RE.fullmatch(value):
                raise TaskXmlError(f"Repetition {name} is malformed")
            parts.append(f"{name}={value}")
    return "Repetition " + " ".join(parts) if parts else ""


def _named_children(node: Element, allowed: frozenset, label: str) -> list[str]:
    names = []
    for child in node.children:
        if child.tag not in allowed or child.has_children():
            raise TaskXmlError(f"{label} holds an unknown value")
        names.append(child.tag)
    return names


def _calendar_fact(node: Element) -> str:
    parts = ["CalendarTrigger"]
    start = _boundary(node)
    if start:
        parts.append(f"StartBoundary={start}")
    by_day = node.child("ScheduleByDay")
    by_week = node.child("ScheduleByWeek")
    by_month = node.child("ScheduleByMonth")
    if by_day is not None:
        days = _int_leaf(by_day, "DaysInterval", 1, 365, 1)
        parts.append(f"every {days} day" + ("" if days == 1 else "s"))
    if by_week is not None:
        weeks = _int_leaf(by_week, "WeeksInterval", 1, 52, 1)
        days_node = by_week.child("DaysOfWeek")
        days = _named_children(days_node, _DAYS, "DaysOfWeek") if days_node is not None else []
        parts.append(f"every {weeks} week" + ("" if weeks == 1 else "s"))
        if days:
            parts.append("on " + ", ".join(days))
    if by_month is not None:
        months_node = by_month.child("Months")
        if months_node is not None:
            months = _named_children(months_node, _MONTHS, "Months")
            if months:
                parts.append("months " + ", ".join(months))
        days_node = by_month.child("DaysOfMonth")
        if days_node is not None:
            days = []
            for day in days_node.children:
                if day.tag != "Day" or day.has_children():
                    raise TaskXmlError("DaysOfMonth holds an unknown value")
                value = day.value.strip()
                if len(value) > 2 or not value.isdigit() or not 1 <= int(value) <= 31:
                    raise TaskXmlError("DaysOfMonth day is out of range")
                days.append(value)
            if days:
                parts.append("days " + ", ".join(days))
    repeat = _repetition(node)
    if repeat:
        parts.append(repeat)
    return " ".join(parts)


def _time_fact(node: Element) -> str:
    parts = ["TimeTrigger"]
    start = _boundary(node)
    if start:
        parts.append(f"StartBoundary={start}")
    repeat = _repetition(node)
    if repeat:
        parts.append(repeat)
    return " ".join(parts)


def _trigger_facts(root: Element) -> list[str]:
    triggers = root.child("Triggers")
    if triggers is None:
        return []
    if len(triggers.children) > MAX_TRIGGERS:
        raise TaskXmlError(f"task holds more than {MAX_TRIGGERS} triggers")
    facts = []
    for trigger in triggers.children:
        if not _bool_leaf(trigger, "Enabled", True):
            continue
        tag = trigger.tag
        if tag == "CalendarTrigger":
            fact = _calendar_fact(trigger)
        elif tag == "TimeTrigger":
            fact = _time_fact(trigger)
        elif tag in ("BootTrigger", "LogonTrigger", "IdleTrigger", "EventTrigger",
                     "RegistrationTrigger", "SessionStateChangeTrigger"):
            fact = tag
            repeat = _repetition(trigger)
            if repeat:
                fact = f"{fact} {repeat}"
        elif re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", tag):
            fact = tag
        else:
            raise TaskXmlError("trigger name is malformed")
        if len(facts) < MAX_SCHEDULE_FACTS:
            facts.append(fact)
    return facts


def _actions(root: Element) -> list[dict]:
    actions_node = root.child("Actions")
    if actions_node is None:
        raise TaskXmlError("task has no Actions element")
    if len(actions_node.children) > MAX_ACTIONS:
        raise TaskXmlError(f"task holds more than {MAX_ACTIONS} actions")
    execs = actions_node.children_named("Exec")
    if not execs:
        raise TaskXmlError("task has no Exec action")
    actions = []
    for node in execs:
        command = _leaf(node, "Command")
        if not command:
            raise TaskXmlError("Exec action has no Command")
        actions.append({
            "command": _clean(command, 1024),
            "arguments": _clean(_leaf(node, "Arguments") or "", MAX_XML_STRING),
            "working_directory": _clean(_leaf(node, "WorkingDirectory") or "", 1024),
        })
    return actions


def parse_task(raw: bytes) -> dict:
    """Parse a bounded Task Scheduler XML document.

    The returned dictionary is an intermediate value. Its action arguments are
    scanned for signs by `record_from_task` and must not be stored.
    """
    try:
        root = parse_xml(
            raw,
            max_bytes=MAX_XML_BYTES,
            max_depth=MAX_XML_DEPTH,
            max_elements=MAX_XML_ELEMENTS,
            max_string=MAX_XML_STRING,
            max_total_text=MAX_XML_TOTAL_TEXT,
            allowed_doctype=None,
        )
    except XmlError as exc:
        raise TaskXmlError(str(exc).replace("XML", "task XML")) from exc
    if root.tag != "Task":
        raise TaskXmlError("task XML root is not a Task element")
    name = ""
    info = root.child("RegistrationInfo")
    if info is not None:
        uri = _leaf(info, "URI")
        if uri:
            name = _clean(uri.replace("/", "\\").rsplit("\\", 1)[-1], 128)
    owner = ""
    principals = root.child("Principals")
    if principals is not None:
        if len(principals.children) > 16:
            raise TaskXmlError("task holds too many principals")
        for principal in principals.children_named("Principal"):
            user = _leaf(principal, "UserId")
            if user:
                owner = _clean(user, 64)
                break
    settings = root.child("Settings")
    enabled = _bool_leaf(settings, "Enabled", True)
    schedule = "; ".join(_trigger_facts(root))[:120]
    return {"name": name, "owner": owner, "enabled": enabled, "schedule": schedule,
            "actions": _actions(root)}


def _scan_text(command: str, arguments: str) -> str:
    text = f"{command} {arguments}" if arguments else command
    text = text.replace("\\", "/")
    return _EXE_RE.sub("", text)


def record_from_task(data: dict, source: str | Path, home: Path | None = None,
                      root: Path = Path("/")) -> dict:
    """One automation record for a parsed task. Never includes arguments or XML text."""
    source_text = str(source)
    name = _clean(data.get("name") if isinstance(data.get("name"), str) else "", 128)
    if not name:
        name = _clean(Path(source_text).stem, 128) or "task"
    owner = _clean(data.get("owner") if isinstance(data.get("owner"), str) else "", 64)
    enabled = data.get("enabled", True)
    if not isinstance(enabled, bool):
        raise TaskXmlError("enabled is not a boolean")
    schedule = _clean(data.get("schedule") if isinstance(data.get("schedule"), str) else "", 120)
    actions = data.get("actions")
    if not isinstance(actions, list) or not 1 <= len(actions) <= MAX_ACTIONS:
        raise TaskXmlError("task has no bounded action list")
    reader = aisigns.Reader(home, home or root, root)
    first_command = ""
    for action in actions:
        if not isinstance(action, dict):
            raise TaskXmlError("task action is not a dictionary")
        command = action.get("command") if isinstance(action.get("command"), str) else ""
        arguments = action.get("arguments") if isinstance(action.get("arguments"), str) else ""
        working = action.get("working_directory") if isinstance(action.get("working_directory"), str) else ""
        if not command.strip():
            raise TaskXmlError("task action has no Command")
        scan = _scan_text(command, arguments)
        if len(scan) > MAX_SCAN_TEXT:
            raise TaskXmlError("action command is longer than the scan bound")
        reader.cwd = Path(_clean(working, 1024)) if working.strip() else (home or root)
        reader.follow(scan, source_text)
        if not first_command:
            first_command = _clean(command, 256)
    record = automations._record("task-scheduler", name, source_text, schedule, enabled, owner, home, reader.out)
    record["program"] = (reader.out.files[0] if reader.out.files else first_command)[:256]
    return record


def read_task(path: str | Path, home: Path | None = None, root: Path = Path("/")) -> dict:
    """Read one Task Scheduler XML file. Raises TaskXmlError for a bad or oversized file."""
    path = Path(path)
    raw = _read(path, MAX_XML_BYTES, home)
    if raw is None:
        raise TaskXmlError("task XML is unreadable or too large")
    return record_from_task(parse_task(raw), str(path), home=home, root=root)


def scan(paths, home: Path | None = None, root: Path = Path("/"), limit: int = MAX_RECORDS) -> list[dict]:
    """Records for the readable task XML files. Malformed or oversized files are skipped."""
    records = []
    for path in paths:
        if len(records) >= limit:
            break
        try:
            records.append(read_task(Path(path), home=home, root=root))
        except (OSError, ValueError, RecursionError):
            continue
    return records


def default_paths(root: Path = Path("/")) -> list[Path]:
    """Task Scheduler XML files under the system Tasks folder, bounded, for a Windows pass."""
    base = Path(root) / "Windows" / "System32" / "Tasks"
    paths = []
    try:
        for current, dirs, files in os.walk(base):
            dirs.sort()
            files.sort()
            for filename in files:
                if filename.lower().endswith(".xml"):
                    paths.append(Path(current) / filename)
                    if len(paths) >= MAX_PATHS:
                        return paths
    except OSError:
        return paths
    return paths
