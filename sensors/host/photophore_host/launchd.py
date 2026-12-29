"""macOS launchd job plists as automation records.

A launchd job is an XML or binary property list. This module reads only the
facts the Automations page needs: label, plist path, account, schedule,
entrypoint path and code signs from `aisigns`. It never stores arguments,
environment values, script contents or any other property list value.

The parser is bounded: file bytes, property list depth, entry count, string
length and total text. Malformed or oversized input raises `PlistError`; the
scan helpers skip such a file and keep the rest of the pass.

The module is not called by the default host sensor pass yet. The host sensor
runs on Linux today; a macOS pass can call `scan` or `default_paths` later.
"""
import datetime
import plistlib
import re
import shlex
from pathlib import Path

from . import aisigns, automations
from .agentunits import _read
from .xmlbounded import XmlError, parse_xml

MAX_PLIST_BYTES = 512 * 1024
MAX_PLIST_DEPTH = 12
MAX_PLIST_ELEMENTS = 2000
MAX_PLIST_ENTRIES = 1000
MAX_PLIST_STRING = 4096
MAX_PLIST_TOTAL_TEXT = 256 * 1024
MAX_ARGS = 64
MAX_ENV_NAMES = 200
MAX_CALENDAR_ITEMS = 64
MAX_SCHEDULE_FACTS = 12
MAX_SCAN_TEXT = 16 * 1024
MAX_RECORDS = 400
MAX_PATHS = 1000

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_INTEGER_RE = re.compile(r"^[+-]?\d{1,20}$")
_REAL_RE = re.compile(r"^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$")
_CALENDAR_KEYS = (("Month", 1, 12), ("Day", 1, 31), ("Weekday", 0, 7), ("Hour", 0, 23), ("Minute", 0, 59))


class PlistError(ValueError):
    """A plist is malformed, unsupported or larger than its bounds."""


def _clean(value: str, limit: int) -> str:
    return _CONTROL_RE.sub("", value).strip()[:limit]


def _validate_value(value, depth: int, counter: list, where: str) -> None:
    if depth > MAX_PLIST_DEPTH:
        raise PlistError(f"plist is deeper than {MAX_PLIST_DEPTH}")
    if isinstance(value, dict):
        counter[0] += len(value)
        if counter[0] > MAX_PLIST_ENTRIES:
            raise PlistError(f"plist holds more than {MAX_PLIST_ENTRIES} entries")
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > MAX_PLIST_STRING:
                raise PlistError(f"{where} has an invalid or oversized key")
            _validate_value(item, depth + 1, counter, where)
    elif isinstance(value, list):
        counter[0] += len(value)
        if counter[0] > MAX_PLIST_ENTRIES:
            raise PlistError(f"plist holds more than {MAX_PLIST_ENTRIES} entries")
        for item in value:
            _validate_value(item, depth + 1, counter, where)
    elif isinstance(value, str):
        if len(value) > MAX_PLIST_STRING:
            raise PlistError(f"{where} string is longer than {MAX_PLIST_STRING} characters")
    elif isinstance(value, (bytes, bytearray)):
        if len(value) > MAX_PLIST_STRING:
            raise PlistError(f"{where} data is longer than {MAX_PLIST_STRING} bytes")
    elif isinstance(value, (bool, int, float, datetime.datetime)):
        return
    else:
        raise PlistError(f"{where} has an unsupported value type")


def _leaf(element, where: str) -> str:
    if element.children:
        raise PlistError(f"{where} has child elements")
    return element.value


def _value_of(element, depth: int, counter: list):
    if depth > MAX_PLIST_DEPTH:
        raise PlistError(f"plist is deeper than {MAX_PLIST_DEPTH}")
    tag = element.tag
    if tag == "plist":
        if element.value.strip():
            raise PlistError("plist has text outside its value")
        children = element.children
        if len(children) != 1:
            raise PlistError("plist must hold one value")
        return _value_of(children[0], depth + 1, counter)
    if tag == "dict":
        if element.value.strip():
            raise PlistError("dict has text outside its entries")
        children = element.children
        if len(children) % 2:
            raise PlistError("dict has a key without a value")
        if len(children) // 2 > MAX_PLIST_ENTRIES:
            raise PlistError(f"plist holds more than {MAX_PLIST_ENTRIES} entries")
        out = {}
        for index in range(0, len(children), 2):
            key_element = children[index]
            if key_element.tag != "key":
                raise PlistError("dict entry does not start with a key")
            key = _clean(_leaf(key_element, "key"), MAX_PLIST_STRING)
            if not key:
                raise PlistError("dict has an empty key")
            if key in out:
                raise PlistError("dict repeats a key")
            counter[0] += 1
            if counter[0] > MAX_PLIST_ENTRIES:
                raise PlistError(f"plist holds more than {MAX_PLIST_ENTRIES} entries")
            out[key] = _value_of(children[index + 1], depth + 1, counter)
        return out
    if tag == "array":
        if element.value.strip():
            raise PlistError("array has text outside its values")
        if len(element.children) > MAX_PLIST_ENTRIES:
            raise PlistError(f"plist holds more than {MAX_PLIST_ENTRIES} entries")
        return [_value_of(child, depth + 1, counter) for child in element.children]
    if tag in ("string", "date", "data"):
        return _leaf(element, tag)
    if tag == "integer":
        text = _leaf(element, tag).strip()
        if not _INTEGER_RE.fullmatch(text):
            raise PlistError("integer value is malformed")
        return int(text)
    if tag == "real":
        text = _leaf(element, tag).strip()
        if len(text) > 64 or not _REAL_RE.fullmatch(text):
            raise PlistError("real value is malformed")
        return float(text)
    if tag in ("true", "false"):
        if _leaf(element, tag).strip():
            raise PlistError(f"{tag} must be empty")
        return tag == "true"
    raise PlistError(f"unsupported plist element: {tag}")


def parse_plist(raw: bytes) -> dict:
    """Parse a bounded launchd property list. The result stays in memory."""
    if len(raw) > MAX_PLIST_BYTES:
        raise PlistError(f"plist is larger than {MAX_PLIST_BYTES} bytes")
    if raw.startswith(b"bplist"):
        if not raw.startswith(b"bplist00"):
            raise PlistError("unsupported binary plist format")
        try:
            value = plistlib.loads(raw, fmt=plistlib.FMT_BINARY)
        except Exception as exc:
            raise PlistError("malformed binary plist") from exc
        _validate_value(value, 0, [0], "plist")
    else:
        try:
            root = parse_xml(
                raw,
                max_bytes=MAX_PLIST_BYTES,
                max_depth=MAX_PLIST_DEPTH + 2,
                max_elements=MAX_PLIST_ELEMENTS,
                max_string=MAX_PLIST_STRING,
                max_total_text=MAX_PLIST_TOTAL_TEXT,
                allowed_doctype="plist",
            )
        except XmlError as exc:
            raise PlistError(str(exc)) from exc
        if root.tag != "plist":
            raise PlistError("XML root is not a plist element")
        try:
            value = _value_of(root, 0, [0])
        except RecursionError as exc:
            raise PlistError("plist is too deep") from exc
    if not isinstance(value, dict):
        raise PlistError("plist root is not a dictionary")
    return value


def _optional_string(data: dict, key: str) -> str | None:
    if key not in data:
        return None
    value = data[key]
    if not isinstance(value, str):
        raise PlistError(f"{key} is not a string")
    return value


def _calendar_fact(entry) -> str:
    if not isinstance(entry, dict):
        raise PlistError("StartCalendarInterval is not a dictionary")
    parts = []
    allowed = {key for key, _, _ in _CALENDAR_KEYS}
    extra = set(entry) - allowed
    if extra:
        raise PlistError("StartCalendarInterval has an unknown field")
    for key, low, high in _CALENDAR_KEYS:
        if key not in entry:
            continue
        value = entry[key]
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise PlistError(f"StartCalendarInterval {key} is out of range")
        parts.append(f"{key}={value}")
    if not parts:
        raise PlistError("StartCalendarInterval is empty")
    return "StartCalendarInterval " + " ".join(parts)


def _schedule(data: dict) -> str:
    facts = []
    if "StartCalendarInterval" in data:
        value = data["StartCalendarInterval"]
        entries = value if isinstance(value, list) else [value]
        if not entries or len(entries) > MAX_CALENDAR_ITEMS:
            raise PlistError("StartCalendarInterval has too many entries")
        parsed = [_calendar_fact(entry) for entry in entries]
        facts.extend(parsed[:MAX_SCHEDULE_FACTS])
    if "StartInterval" in data:
        value = data["StartInterval"]
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 10**9:
            raise PlistError("StartInterval is out of range")
        facts.append(f"StartInterval {value}s")
    return "; ".join(facts)[:120]


def _argv(data: dict) -> list[str]:
    program = _optional_string(data, "Program")
    raw_args = data.get("ProgramArguments")
    if raw_args is not None:
        if not isinstance(raw_args, list) or len(raw_args) > MAX_ARGS:
            raise PlistError("ProgramArguments is not a bounded string array")
        if any(not isinstance(item, str) for item in raw_args):
            raise PlistError("ProgramArguments holds a non-string item")
        args = list(raw_args)
    else:
        args = []
    if program:
        if not args or args[0] != program:
            args = [program, *args]
    if not args or not _clean(args[0], 256):
        raise PlistError("launchd job has no program")
    return args


def record_from_plist(data: dict, source: str | Path, home: Path | None = None,
                      root: Path = Path("/")) -> dict:
    """One automation record for a parsed launchd job. Never includes arguments
    or environment values."""
    source_text = str(source)
    label = _optional_string(data, "Label")
    name = _clean(label, 128) if label else ""
    if not name:
        name = _clean(Path(source_text).stem, 128) or "job"
    if "Disabled" in data and not isinstance(data["Disabled"], bool):
        raise PlistError("Disabled is not a boolean")
    enabled = not bool(data.get("Disabled", False))
    schedule = _schedule(data)
    argv = _argv(data)
    command_path = _clean(argv[0], 256)
    command = shlex.join(argv)
    if len(command) > MAX_SCAN_TEXT:
        raise PlistError("program command is longer than the scan bound")
    working = _optional_string(data, "WorkingDirectory")
    cwd = Path(_clean(working, 1024)) if working and working.strip() else (home or root)
    reader = aisigns.Reader(home, cwd, root)
    reader.follow(command, source_text)

    env = data.get("EnvironmentVariables")
    if env is not None:
        if not isinstance(env, dict):
            raise PlistError("EnvironmentVariables is not a dictionary")
        names = []
        for key in env:
            if isinstance(key, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", key) and key not in names:
                names.append(key)
                if len(names) >= MAX_ENV_NAMES:
                    break
        if names:
            reader._text("\n".join(f"{key}=" for key in sorted(names))[:MAX_SCAN_TEXT],
                         f"launchd:{name}/env")

    declared = _optional_string(data, "UserName")
    owner = _clean(declared, 64) if declared else ""
    if not owner:
        owner = automations._owner(Path(source_text))
    record = automations._record("launchd", name, source_text, schedule, enabled, owner, home, reader.out)
    record["program"] = (reader.out.files[0] if reader.out.files else command_path)[:256]
    return record


def read_plist(path: str | Path, home: Path | None = None, root: Path = Path("/")) -> dict:
    """Read one launchd plist file. Raises PlistError for a bad or oversized file."""
    path = Path(path)
    raw = _read(path, MAX_PLIST_BYTES, home)
    if raw is None:
        raise PlistError("plist is unreadable or too large")
    return record_from_plist(parse_plist(raw), str(path), home=home, root=root)


def scan(paths, home: Path | None = None, root: Path = Path("/"), limit: int = MAX_RECORDS) -> list[dict]:
    """Records for the readable launchd plists. Malformed or oversized files are skipped."""
    records = []
    for path in paths:
        if len(records) >= limit:
            break
        try:
            records.append(read_plist(Path(path), home=home, root=root))
        except (OSError, ValueError, RecursionError):
            continue
    return records


def default_paths(homes: list[Path], root: Path = Path("/")) -> list[Path]:
    """The standard macOS launchd plist locations, bounded, for a platform pass."""
    folders = []
    for relative in ("Library/LaunchDaemons", "Library/LaunchAgents",
                     "System/Library/LaunchDaemons", "System/Library/LaunchAgents"):
        folders.append(root / relative)
    for home in homes:
        folders.append(Path(home) / "Library/LaunchAgents")
    paths = []
    for folder in folders:
        try:
            paths.extend(sorted(path for path in folder.glob("*.plist") if path.is_file()))
        except OSError:
            continue
        if len(paths) >= MAX_PATHS:
            break
    return paths[:MAX_PATHS]
