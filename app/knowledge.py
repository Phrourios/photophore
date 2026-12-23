"""Vulnerability knowledge from the operator: the parser and its rules.

Any notes folder, wiki or tracker can write one pair of files to
`knowledge/<name>/` in the data folder: `vuln-knowledge.jsonl` and
`vuln-knowledge.manifest.json`. The manifest names the producer and the SHA-256
of the records, and nothing is parsed before that hash matches.

RECORD_SCHEMA is the rule set. It is a JSON Schema (draft 2020-12), the parser
below reads it, and docs/schemas/vuln-knowledge-1.0.json is the same document,
so the published schema and the parser cannot drift apart.

A record holds references and paths. The hub shows them as text and never opens
one. This module reads files and holds no database code.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

SCHEMA_VERSION = "1.0"
SCHEMA_MAJOR = "1"
FOLDER = "knowledge"
RECORDS_FILE = "vuln-knowledge.jsonl"
MANIFEST_FILE = "vuln-knowledge.manifest.json"
MAX_LEDGERS = 32
MAX_MANIFEST_BYTES = 64 * 1024
MAX_RECORDS_BYTES = 32 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
MAX_RECORDS = 100_000
MAX_TEXT = 500
MAX_LIST = 20
MAX_REASONS = 5
# An export older than this still shows, but it no longer moves a severity.
MAX_AGE_S = 90 * 86400
MAX_FUTURE_S = 86400
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")

_TEXT = {"type": "string", "pattern": "\\S"}  # at least one visible character
_STAMP = {"type": "string", "format": "date-time",
          "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?(Z|[+]00:00)$"}
_DATE = {"type": "string", "format": "date", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"}
_DAY = {"anyOf": [_DATE, _STAMP]}
_POINTER = [{"required": ["ref"]}, {"required": ["path"]}]

RECORD_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://photophore.dev/schemas/vuln-knowledge-1.0.json",
    "title": "Photophore vulnerability knowledge record 1.0",
    "description": "One line of vuln-knowledge.jsonl. Unknown fields are ignored. "
                   "Records carry references and paths, never file contents.",
    "type": "object",
    "required": ["type"],
    "oneOf": [{"$ref": "#/$defs/cve"}, {"$ref": "#/$defs/context"}],
    "$defs": {
        "cve": {
            "type": "object",
            "required": ["type", "cve", "verdict", "verdict_date", "verdict_by", "summary", "updated_at"],
            "properties": {
                "type": {"const": "cve"},
                "cve": {"type": "string", "pattern": "^CVE-[0-9]{4}-[0-9]+$"},
                "verdict": {"enum": ["unvetted", "vetted", "dropped"]},
                "verdict_date": _DAY,
                "verdict_by": _TEXT,
                "summary": _TEXT,
                "updated_at": _STAMP,
                "affected": {"type": "string"},
                "fixed_in": {"type": "array", "items": {"type": "string"}},
                "exploit": {
                    "type": "object", "anyOf": _POINTER,
                    "properties": {"ref": _TEXT, "path": _TEXT, "note": {"type": "string"}}},
                "scanner": {
                    "type": "object", "required": ["safe"], "anyOf": _POINTER,
                    "properties": {"ref": _TEXT, "path": _TEXT, "safe": {"type": "boolean"},
                                   "note": {"type": "string"}}},
                "detection": {"type": "array", "items": {
                    "type": "object", "required": ["kind"], "anyOf": _POINTER,
                    "properties": {"kind": {"enum": ["sigma", "suricata", "modsecurity", "yara", "other"]},
                                   "ref": _TEXT, "path": _TEXT}}},
                "mitigation": {
                    "type": "object",
                    "properties": {"note": {"type": "string"}, "path": {"type": "string"}}},
                "source": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "notes": {"type": "string"},
            },
        },
        "context": {
            "type": "object",
            "required": ["type", "target", "declaration", "reason", "author", "declared_at", "expires_at"],
            "properties": {
                "type": {"const": "context"},
                "target": {"type": "string", "pattern": "^[0-9A-Za-z]([0-9A-Za-z_.:-]{0,252})$|^::[0-9A-Fa-f:.]*$"},
                "declaration": {"enum": ["decoy", "known_device", "intentional"]},
                "reason": _TEXT,
                "author": _TEXT,
                "declared_at": _DAY,
                "expires_at": {"anyOf": [{"type": "null"}, _DATE, _STAMP]},
                "applies_to": {"anyOf": [{"type": "null"}, {"type": "array", "items": _TEXT}]},
            },
        },
    },
}

_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _format_ok(name: str, value: str) -> bool:
    try:
        if name == "date":
            date.fromisoformat(value)
        else:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def problem(value, rule: dict, where: str = "") -> str:
    """Why `value` breaks `rule`, or "". Reads the JSON Schema words that
    RECORD_SCHEMA uses and no others; a test checks that list."""
    name = where or "record"
    if "type" in rule and not isinstance(value, _TYPES[rule["type"]]):
        return f"{name} is not of type {rule['type']}"
    if "const" in rule and value != rule["const"]:
        return f"{name} is not {rule['const']}"
    if "enum" in rule and (not isinstance(value, str) or value not in rule["enum"]):
        return f"{name} is not one of {', '.join(rule['enum'])}"
    if isinstance(value, str):
        if "pattern" in rule and not re.search(rule["pattern"].replace("$", r"\Z"), value):
            return f"{name} has the wrong form"
        if "format" in rule and not _format_ok(rule["format"], value):
            return f"{name} is not a real {rule['format']}"
    if isinstance(value, dict):
        for key in rule.get("required", ()):
            if key not in value:
                return f"{where + '.' if where else ''}{key} is missing"
        for key, sub in rule.get("properties", {}).items():
            if key in value and (why := problem(value[key], sub, f"{where}.{key}" if where else key)):
                return why
    if isinstance(value, list) and "items" in rule:
        for item in value:
            if why := problem(item, rule["items"], f"{name} item"):
                return why
    if "anyOf" in rule:
        reasons = [problem(value, sub, where) for sub in rule["anyOf"]]
        if all(reasons):
            return " or ".join(dict.fromkeys(reasons))
    return ""


def record_problem(value) -> str:
    """Why one parsed line is not a valid record, or ""."""
    if not isinstance(value, dict):
        return "not a JSON object"
    kind = value.get("type")
    if kind not in ("cve", "context"):
        return "type is not cve or context"
    return problem(value, RECORD_SCHEMA["$defs"][kind])


def clean(value, limit: int = MAX_TEXT) -> str:
    """One line of plain text. Control and direction characters go, because this
    text sits beside our own on the page."""
    return _CTRL_RE.sub(" ", str(value or "")).strip()[:limit]


def _clean_tree(value, depth: int = 0):
    if isinstance(value, str):
        return clean(value)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, list) and depth < 3:
        return [_clean_tree(v, depth + 1) for v in value[:MAX_LIST]]
    if isinstance(value, dict) and depth < 3:
        return {clean(k, 60): _clean_tree(v, depth + 1) for k, v in list(value.items())[:MAX_LIST]}
    return ""


def _known_fields(record: dict) -> dict:
    """The fields the contract names, cleaned. Unknown fields are dropped."""
    fields = RECORD_SCHEMA["$defs"][record["type"]]["properties"]
    return {key: _clean_tree(record[key]) for key in fields if key in record}


def epoch(value) -> float | None:
    """Seconds for a UTC time or a date, or None. A date counts from its start."""
    try:
        parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()


def is_expired(expires_at, now: float) -> bool:
    """A date is valid until the end of that day in UTC."""
    if not expires_at:
        return False
    end = epoch(expires_at)
    if end is None:
        return True
    if len(str(expires_at)) == 10:
        end += timedelta(days=1).total_seconds()
    return now >= end


@dataclass
class Ledger:
    """One export. `state` is ok or refused, and `why` says the reason in words."""
    folder: str
    state: str = "refused"
    why: str = ""
    source: str = ""
    generated_at: str = ""
    sha256: str = ""
    cves: dict[str, dict] = field(default_factory=dict)
    contexts: list[dict] = field(default_factory=list)
    skipped: int = 0
    reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def read_capped(path: Path, limit: int) -> bytes:
    """The file's bytes. ValueError when it is larger than `limit`: the size is
    read again after the open, because a file can grow."""
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"{path.name} is larger than {limit} bytes")
    return raw


def _manifest(raw: bytes) -> dict:
    """The checked manifest. ValueError with a plain reason when it is not usable."""
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):
        raise ValueError(f"{MANIFEST_FILE} is not readable JSON") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{MANIFEST_FILE} is not a JSON object")
    version = doc.get("schema_version")
    if not isinstance(version, str) or version.split(".")[0] != SCHEMA_MAJOR:
        raise ValueError(f"schema_version is {clean(version, 20) or 'missing'}; this hub reads {SCHEMA_MAJOR}.x")
    producer = doc.get("producer")
    if not isinstance(producer, dict) or not isinstance(producer.get("name"), str) or not clean(producer["name"]):
        raise ValueError(f"{MANIFEST_FILE} names no producer")
    if problem(doc.get("generated_at"), _STAMP):
        raise ValueError("generated_at is not a UTC time")
    if not isinstance(doc.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", doc["sha256"]):
        raise ValueError(f"{MANIFEST_FILE} holds no SHA-256")
    return doc


def _parse_records(ledger: Ledger, raw: bytes, counts) -> None:
    contexts: dict[tuple, dict] = {}
    seen = {"cve": 0, "context": 0}

    def skip(number: int, why: str) -> None:
        ledger.skipped += 1
        if len(ledger.reasons) < MAX_REASONS:
            ledger.reasons.append(f"line {number}: {why}"[:200])

    for number, line in enumerate(raw.split(b"\n"), 1):
        if not line.strip():
            continue
        if number > MAX_RECORDS:
            ledger.notes.append(f"only the first {MAX_RECORDS} lines were read")
            break
        if len(line) > MAX_LINE_BYTES:
            skip(number, "longer than the line limit")
            continue
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            skip(number, "not readable JSON")
            continue
        if why := record_problem(value):
            skip(number, why)
            continue
        record = _known_fields(value)
        seen[record["type"]] += 1
        if record["type"] == "cve":
            old = ledger.cves.get(record["cve"])
            if old is None or epoch(record["updated_at"]) > epoch(old["updated_at"]):
                ledger.cves[record["cve"]] = record
            continue
        record["target"] = record["target"].lower()
        kinds = record.setdefault("applies_to", None)
        key = (record["target"], tuple(sorted(kinds)) if kinds is not None else None)
        old = contexts.get(key)
        if old is None or epoch(record["declared_at"]) >= epoch(old["declared_at"]):
            contexts[key] = record
    ledger.contexts = list(contexts.values())
    for kind, valid in seen.items():
        told = counts.get(kind) if isinstance(counts, dict) else None
        if isinstance(told, int) and told != valid:
            ledger.notes.append(f"the manifest counts {told} {kind} records and {valid} are valid")


def read_ledger(folder: Path, now: float | None = None) -> Ledger:
    """One export folder. Never raises: a bad export is a Ledger with a reason."""
    now = time.time() if now is None else now
    ledger = Ledger(folder=clean(folder.name, 80))
    try:
        manifest = _manifest(read_capped(folder / MANIFEST_FILE, MAX_MANIFEST_BYTES))
        ledger.source = clean(manifest["producer"]["name"], 80)
        ledger.generated_at = manifest["generated_at"]
        raw = read_capped(folder / RECORDS_FILE, MAX_RECORDS_BYTES)
        ledger.sha256 = hashlib.sha256(raw).hexdigest()
        if ledger.sha256 != manifest["sha256"]:
            raise ValueError(f"{RECORDS_FILE} does not match the SHA-256 in the manifest")
        made = epoch(ledger.generated_at) or 0.0
        if made > now + MAX_FUTURE_S:
            raise ValueError("generated_at is in the future")
    except FileNotFoundError as exc:
        ledger.why = f"{Path(exc.filename or MANIFEST_FILE).name} is missing"
        return ledger
    except OSError as exc:
        ledger.why = f"not readable: {type(exc).__name__}"
        return ledger
    except ValueError as exc:
        ledger.why = clean(exc, 200)
        return ledger
    _parse_records(ledger, raw, manifest.get("counts"))
    ledger.state = "ok"
    return ledger
