"""Typed read tool registry shared by the MCP server and the hub.

One registry describes every read tool: its name, full description, typed
arguments, tag (``read``, ``suggest`` or ``act``), row cap, byte cap and
pagination. Each handler reads the hub database read-only and returns a
result that carries ``engine``, ``data_age_seconds``, ``not_checked`` and
``provenance``.

The MCP module (``app/mcp.py``) speaks JSON-RPC and applies the server-side
need-to-know profiles from ``app/mcp_profiles.py``. Tool descriptions are
pinned in ``app/mcp_tools_manifest.json`` by their full-text SHA-256; the
server refuses to start when a description changed without a manifest update.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from . import config
from .version import VERSION

ENGINE = {"name": "photophore", "version": VERSION}

DEFAULT_LIMIT = 50
MAX_LIMIT = 500
MAX_OFFSET = 1_000_000
MAX_TEXT = 1000          # characters per string field in a result
MAX_ITEMS = 50           # items per nested list inside one row
MAX_FILE_BYTES = 32 * 1024 * 1024
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
# Defence in depth for event data: values under these keys are masked.
_SECRET_KEYS = {"key", "token", "secret", "password", "passwd", "pass", "pw", "api_key", "apikey",
                "authorization", "cookie", "session", "kek", "webhook", "webhook_url", "pw_hash",
                "token_hash", "wrapped"}

READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True,
             "openWorldHint": False}
_LIMIT_DESCRIPTION = f"Most rows to return. Default {DEFAULT_LIMIT}, max {MAX_LIMIT}."
_OFFSET_DESCRIPTION = f"Rows to skip before the first returned row. Default 0, max {MAX_OFFSET}."

TAGS = ("read", "suggest", "act")


class ToolError(Exception):
    """A tool-level failure: becomes a result with isError true."""

    def __init__(self, message: str, **extra) -> None:
        super().__init__(message)
        self.message, self.extra = message, extra


class ManifestError(RuntimeError):
    """A pinned tool description does not match the manifest."""


@dataclass(frozen=True)
class ArgSpec:
    """One typed tool argument, rendered as JSON Schema."""
    name: str
    type: str
    description: str = ""
    required: bool = False
    enum: tuple[str, ...] = ()
    minimum: int | None = None
    maximum: int | None = None


@dataclass(frozen=True)
class Pagination:
    """How a tool pages through rows."""
    limit_arg: str = "limit"
    offset_arg: str | None = "offset"
    default_limit: int = DEFAULT_LIMIT
    max_limit: int = MAX_LIMIT


@dataclass(frozen=True)
class ToolSpec:
    """One entry in the read tool registry."""
    name: str
    description: str
    args: tuple[ArgSpec, ...]
    tag: str
    row_cap: int
    byte_cap: int
    pagination: Pagination | None
    sources: tuple[str, ...]
    pair: str | None = None


def _limit_arg(**extra) -> ArgSpec:
    return ArgSpec("limit", "integer", _LIMIT_DESCRIPTION, minimum=1, maximum=MAX_LIMIT, **extra)


def _offset_arg() -> ArgSpec:
    return ArgSpec("offset", "integer", _OFFSET_DESCRIPTION, minimum=0, maximum=MAX_OFFSET)


_LIST_PAGINATION = Pagination()


BASE_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "list_findings",
        "Findings the hub derived from sensor events, highest severity first. "
        "status: open (default), resolved, suppressed or all. decision is what a person already "
        "decided about the finding and why, or null: do not report a decided finding again as new.",
        (
            ArgSpec("status", "string", "Finding state filter. Default open.",
                    enum=("open", "resolved", "suppressed", "all")),
            ArgSpec("severity", "string", "Severity filter.",
                    enum=("info", "low", "medium", "high")),
            _limit_arg(),
            _offset_arg(),
        ),
        "read", MAX_LIMIT, 128 * 1024, _LIST_PAGINATION,
        ("findings", "events", "sensors"),
    ),
    ToolSpec(
        "get_finding",
        "One finding with its evidence events and the decision a person made about it, or null.",
        (ArgSpec("id", "integer", "Finding id.", required=True, minimum=1),),
        "read", 1 + 20, 128 * 1024, None,
        ("findings", "events", "sensors"),
    ),
    ToolSpec(
        "decision_queue",
        "Open medium and high findings that wait for a person's decision, high first, then the "
        "longest wait. overdue is true after the hub's limit for that severity. Read only: a person "
        "decides in the console.",
        (_limit_arg(), _offset_arg()),
        "read", MAX_LIMIT, 128 * 1024, _LIST_PAGINATION,
        ("findings", "finding_decisions"),
    ),
    ToolSpec(
        "list_sensors",
        "Sensors with health, last contact and accepted and rejected batch counts. No key material.",
        (
            ArgSpec("include_revoked", "boolean", "Include revoked sensors."),
            _limit_arg(),
            _offset_arg(),
        ),
        "read", MAX_LIMIT, 128 * 1024, _LIST_PAGINATION,
        ("sensors",),
    ),
    ToolSpec(
        "list_events",
        "Recent events, newest first. kind filters by event kind; since is an ISO 8601 UTC time "
        "such as 2026-12-12T00:00:00Z. Remote text in event data is returned as escaped data.",
        (
            ArgSpec("kind", "string", "Event kind filter."),
            ArgSpec("since", "string", "Oldest event time, ISO 8601 UTC."),
            _limit_arg(),
            _offset_arg(),
        ),
        "read", MAX_LIMIT, 128 * 1024, _LIST_PAGINATION,
        ("events", "sensors"),
    ),
    ToolSpec(
        "inventory",
        "Observed hosts and their open services from the latest scanner discovery run.",
        (_limit_arg(), _offset_arg()),
        "read", MAX_LIMIT, 128 * 1024, _LIST_PAGINATION,
        ("events", "sensors"),
    ),
    ToolSpec(
        "audit_status",
        "Verifies the hash chain of the audit log and reports the result.",
        (),
        "read", 1, 64 * 1024, None,
        ("audit_log",),
    ),
    ToolSpec(
        "integration_status",
        "The four pair features (Photophore, Repograph, ExploitGraph) and their state, as the "
        "Integrations page shows them, plus each integration's last run.",
        (),
        "read", 8, 64 * 1024, None,
        ("integration_runs", "integration status"),
    ),
)

PAIR_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "asset_drift",
        "Photophore + Repograph: hosts the scanner observed against the hosts Repograph lists, "
        "from the exported observed inventory and Repograph's ping-map store.",
        (_limit_arg(), _offset_arg()),
        "read", MAX_LIMIT * 7, 128 * 1024, _LIST_PAGINATION,
        ("events", "integrations/observed-inventory.json", "Repograph observations.db",
         "integration_runs"),
        pair="photophore+repograph",
    ),
    ToolSpec(
        "network_advisories",
        "Photophore + ExploitGraph: advisories matched to observed services, from the last "
        "ExploitGraph run. classification filters reachable, installed or all.",
        (
            ArgSpec("classification", "string", "Advisory class filter. Default all.",
                    enum=("reachable", "installed", "all")),
            _limit_arg(),
            _offset_arg(),
        ),
        "read", MAX_LIMIT, 128 * 1024, _LIST_PAGINATION,
        ("events", "integrations/exploitgraph/assess.json", "integration_runs"),
        pair="photophore+exploitgraph",
    ),
    ToolSpec(
        "code_evidence",
        "Repograph + ExploitGraph: advisories with their code evidence level and code path from "
        "the reach-annotated ExploitGraph output. with_path true keeps only advisories with a path.",
        (
            ArgSpec("level", "string", "Code evidence level filter."),
            ArgSpec("with_path", "boolean", "Keep only advisories with a code path."),
            _limit_arg(),
            _offset_arg(),
        ),
        "read", MAX_LIMIT, 128 * 1024, _LIST_PAGINATION,
        ("integrations/exploitgraph/assess.json", "integration_runs"),
        pair="repograph+exploitgraph",
    ),
    ToolSpec(
        "evidence_chain",
        "All three: follow one vuln.match finding (finding_id) or one advisory (vuln_id) from host "
        "to service to advisory to code path to the SEF record sha256.",
        (
            ArgSpec("finding_id", "integer", "A vuln.match finding id.", minimum=1),
            ArgSpec("vuln_id", "string", "An advisory id."),
        ),
        "read", 1, 128 * 1024, None,
        ("findings", "events", "sensors", "integrations/exploitgraph/assess.json",
         "assess.sef.json"),
        pair="all-three",
    ),
)

TOOL_SPECS: dict[str, ToolSpec] = {spec.name: spec for spec in BASE_SPECS + PAIR_SPECS}


def _arg_schema(arg: ArgSpec) -> dict:
    schema: dict = {"type": arg.type}
    if arg.description:
        schema["description"] = arg.description
    if arg.enum:
        schema["enum"] = list(arg.enum)
    if arg.minimum is not None:
        schema["minimum"] = arg.minimum
    if arg.maximum is not None:
        schema["maximum"] = arg.maximum
    return schema


def tool_definition(spec: ToolSpec) -> dict:
    schema: dict = {
        "type": "object",
        "properties": {arg.name: _arg_schema(arg) for arg in spec.args},
        "additionalProperties": False,
    }
    required = [arg.name for arg in spec.args if arg.required]
    if required:
        schema["required"] = required
    return {"name": spec.name, "description": spec.description, "inputSchema": schema,
            "annotations": READ_ONLY}


BASE_TOOLS = [tool_definition(spec) for spec in BASE_SPECS]
PAIR_TOOLS = {spec.name: (spec.pair or "", tool_definition(spec)) for spec in PAIR_SPECS}
_KNOWN_ARGS = {name: {arg.name for arg in spec.args} for name, spec in TOOL_SPECS.items()}

MANIFEST_PATH = Path(__file__).with_name("mcp_tools_manifest.json")
MANIFEST_SCHEMA = 1


def description_hash(text: str) -> str:
    """SHA-256 over the full description text, never truncated."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def manifest_document(specs: dict[str, ToolSpec] | None = None) -> dict:
    specs = specs or TOOL_SPECS
    return {
        "schema": MANIFEST_SCHEMA,
        "note": "Pinned full-text tool descriptions. Bump the tool version when a description changes.",
        "tools": {
            name: {"version": 1, "description_sha256": description_hash(spec.description)}
            for name, spec in sorted(specs.items())
        },
    }


def verify_manifest(path: Path | None = None, specs: dict[str, ToolSpec] | None = None) -> dict:
    """Refuse a description whose full-text hash differs from the pinned manifest.

    A changed description needs an updated manifest entry and a version bump.
    Returns the parsed manifest document.
    """
    manifest_path = Path(path or MANIFEST_PATH)
    specs = specs or TOOL_SPECS
    try:
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ManifestError(f"cannot read tool manifest {manifest_path.name}: {type(exc).__name__}") from exc
    except ValueError as exc:
        raise ManifestError(f"tool manifest {manifest_path.name} is not valid JSON") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("tools"), dict):
        raise ManifestError(f"tool manifest {manifest_path.name} has no tools object")
    tools = doc["tools"]
    errors: list[str] = []
    for name, spec in sorted(specs.items()):
        entry = tools.get(name)
        if not isinstance(entry, dict):
            errors.append(f"{name}: missing from manifest")
            continue
        version = entry.get("version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            errors.append(f"{name}: manifest entry needs an integer version >= 1")
            continue
        pinned = entry.get("description_sha256")
        actual = description_hash(spec.description)
        if pinned != actual:
            errors.append(
                f"{name}: description hash changed at manifest version {version}; "
                "update app/mcp_tools_manifest.json and bump the tool version")
    for name in sorted(set(tools) - set(specs)):
        errors.append(f"{name}: manifest entry has no tool in the registry")
    if errors:
        raise ManifestError("; ".join(errors))
    return doc


# ------------------------------------------------------------------ helpers

def data_dir() -> Path:
    """PHOTOPHORE_DATA wins, read on every call; else the configured dir."""
    env = os.environ.get("PHOTOPHORE_DATA", "").strip()
    return Path(env).expanduser() if env else Path(config.DATA_DIR)


def db_path() -> Path:
    return data_dir() / "photophore.db"


@contextlib.contextmanager
def _bound_data_dir():
    """The integration modules build paths from config.DATA_DIR. Point it at
    the selected data dir for the length of one call, then restore it."""
    old = config.DATA_DIR
    config.DATA_DIR = data_dir()
    try:
        yield
    finally:
        config.DATA_DIR = old


def open_ro(path: Path | None = None) -> sqlite3.Connection:
    path = Path(path or db_path())
    if not path.is_file():
        raise ToolError("no hub database (photophore.db) in the data folder; start the hub once, "
                        "or set PHOTOPHORE_DATA to the data folder")
    # as_uri() percent-encodes the path, so '#' or '?' in it cannot change the URI.
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


def _now() -> float:
    return time.time()


def _epoch(value) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _age(*values) -> int | None:
    """Seconds since the newest of the given timestamps, or None."""
    stamps = [e for e in (_epoch(v) for v in values) if e is not None]
    if not stamps:
        return None
    return max(0, int(_now() - max(stamps)))


def _safe(value, depth: int = 0):
    """Remote text stays data: control characters become visible escapes,
    strings and lists are capped, values under secret-shaped keys are masked."""
    if isinstance(value, str):
        text = _CTRL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", value)
        return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "[truncated]"
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    if depth > 6:
        return "[nested too deep]"
    if isinstance(value, dict):
        out = {}
        for k, v in list(value.items())[:MAX_ITEMS * 2]:
            key = _safe(str(k))
            out[key] = "[redacted]" if str(k).lower() in _SECRET_KEYS else _safe(v, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        items = [_safe(v, depth + 1) for v in list(value)[:MAX_ITEMS]]
        if len(value) > MAX_ITEMS:
            items.append(f"[{len(value) - MAX_ITEMS} more not shown]")
        return items
    return _safe(str(value))


def _limit(arguments: dict) -> int:
    raw = arguments.get("limit", DEFAULT_LIMIT)
    if raw is None:
        return DEFAULT_LIMIT
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ToolError(f"limit must be an integer from 1 to {MAX_LIMIT}")
    if raw < 1 or raw > MAX_LIMIT:
        raise ToolError(f"limit must be from 1 to {MAX_LIMIT}")
    return raw


def _offset(arguments: dict) -> int:
    raw = arguments.get("offset", 0)
    if raw is None:
        return 0
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ToolError(f"offset must be an integer from 0 to {MAX_OFFSET}")
    if raw < 0 or raw > MAX_OFFSET:
        raise ToolError(f"offset must be from 0 to {MAX_OFFSET}")
    return raw


def _json_doc(value) -> dict:
    try:
        doc = json.loads(value) if isinstance(value, str) else {}
    except (TypeError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _read_json(path: Path) -> dict:
    if not path.is_file():
        raise ToolError(f"{path.name} is missing; run the integration sync")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ToolError(f"{path.name} is larger than {MAX_FILE_BYTES} bytes; not read")
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ToolError(f"{path.name} is not valid JSON: {type(exc).__name__}")
    if not isinstance(doc, dict):
        raise ToolError(f"{path.name} is not a JSON object")
    return doc


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


# An absolute path on the server. Only paths under common system roots or
# the data folder match, so an HTTP path such as /api/generate stays as is.
_PATH_RE = re.compile(
    r"(?<![\w:/.~-])/(?:home|root|srv|var|tmp|opt|etc|mnt|media|data|usr|run|private|Users|nix|proc)"
    r"(?:/[^\s/\"'<>|,;)]+)*/?")


def _short_path(match: re.Match) -> str:
    name = match.group(0).rstrip("/").rsplit("/", 1)[-1]
    return f"[path]/{name}" if name else "[path]"


def _scrub(value, key: str = ""):
    """Replace server paths with their last name. Values under raw_* keys are
    remote text kept as evidence and are not rewritten."""
    if isinstance(value, str):
        for root in {str(data_dir()), str(Path.home())}:
            if len(root) > 1:
                value = value.replace(root, "[path]")
        return _PATH_RE.sub(_short_path, value)
    if isinstance(value, dict):
        return {k: (v if str(k).startswith("raw_") else _scrub(v, str(k))) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v, key) for v in value]
    return value


def provenance_for(name: str) -> dict:
    spec = TOOL_SPECS[name]
    return {"tool": name, "tag": spec.tag, "sources": list(spec.sources)}


def count_rows(name: str, payload: dict) -> int:
    """The number of data rows in one answer, for row caps and audit."""
    if not isinstance(payload, dict) or "error" in payload:
        return 0
    if name in ("list_findings", "decision_queue", "list_sensors", "list_events", "inventory",
                "network_advisories", "code_evidence"):
        key = {"list_findings": "findings", "decision_queue": "findings", "list_sensors": "sensors", "list_events": "events",
               "inventory": "hosts", "network_advisories": "advisories",
               "code_evidence": "advisories"}[name]
        value = payload.get(key)
        return len(value) if isinstance(value, list) else 0
    if name == "get_finding":
        evidence = payload.get("evidence")
        return 1 + (len(evidence) if isinstance(evidence, list) else 0)
    if name == "audit_status":
        return 1
    if name == "integration_status":
        pairs = payload.get("pairs")
        integrations = payload.get("integrations")
        return (len(pairs) if isinstance(pairs, list) else 0) + (
            len(integrations) if isinstance(integrations, dict) else 0)
    if name == "asset_drift":
        total = 0
        for key in ("observed_not_in_repograph", "repograph_not_observed", "repograph_down"):
            value = payload.get(key)
            total += len(value) if isinstance(value, list) else 0
        changed = payload.get("hub_changed_since_export")
        if isinstance(changed, dict):
            for key in ("added", "removed"):
                value = changed.get(key)
                total += len(value) if isinstance(value, list) else 0
        drift = payload.get("declared_port_drift")
        if isinstance(drift, dict):
            for key in ("undeclared", "declared_not_seen"):
                value = drift.get(key)
                total += len(value) if isinstance(value, list) else 0
        return total
    if name == "evidence_chain":
        return 1
    return 0


def _result(payload: dict, *, age=None, not_checked=(), tool: str) -> dict:
    payload = dict(payload)
    payload["engine"] = ENGINE
    payload["data_age_seconds"] = age
    payload["not_checked"] = list(not_checked)
    payload["provenance"] = provenance_for(tool)
    spec = TOOL_SPECS[tool]
    rows = count_rows(tool, payload)
    if rows > spec.row_cap:
        raise ToolError(f"{tool} returned {rows} rows, over the {spec.row_cap} row cap; lower limit")
    payload = _scrub(payload)
    text = json.dumps(payload, sort_keys=True)
    size = len(text.encode("utf-8"))
    if size > spec.byte_cap:
        raise ToolError(f"{tool} answer is {size} bytes, over the {spec.byte_cap} byte cap; lower limit")
    return {"content": [{"type": "text", "text": text}],
            "structuredContent": payload, "isError": False}


def _error(message: str, *, tool: str | None = None, **extra) -> dict:
    payload = {"error": message, "engine": ENGINE, **extra}
    payload.setdefault("not_checked", ["the tool did not run, so nothing was checked"])
    payload.setdefault("data_age_seconds", None)
    if tool and tool in TOOL_SPECS:
        payload.setdefault("provenance", provenance_for(tool))
    payload = _scrub(payload)
    return {"content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
            "structuredContent": payload, "isError": True}


def wrap_payload(payload: dict, *, is_error: bool = False, tool: str | None = None) -> dict:
    """Wrap an already-built payload after a profile projection."""
    payload = _scrub(dict(payload))
    spec = TOOL_SPECS.get(tool or "")
    text = json.dumps(payload, sort_keys=True)
    if spec and len(text.encode("utf-8")) > spec.byte_cap:
        payload = {
            "error": f"{tool} answer exceeds its {spec.byte_cap} byte cap",
            "engine": ENGINE,
            "data_age_seconds": payload.get("data_age_seconds"),
            "not_checked": ["the answer was dropped by the byte cap"],
        }
        if tool:
            payload["provenance"] = provenance_for(tool)
        text = json.dumps(payload, sort_keys=True)
        is_error = True
    return {"content": [{"type": "text", "text": text}],
            "structuredContent": payload, "isError": is_error}


def _last_run(conn, name: str) -> dict | None:
    from . import platform_store as store
    return store.last_integration_run(conn, name)


# ------------------------------------------------------------------ pairs

def _statuses(conn) -> tuple[dict, dict, dict]:
    """Status and last run per integration, the way the Integrations page builds them."""
    from . import integrations as integ
    statuses, runs, cfgs = {}, {}, {}
    with _bound_data_dir():
        for name, mod in integ.REGISTRY.items():
            cfgs[name] = integ.settings_for(conn, name)
            try:
                statuses[name] = mod.status(conn, cfgs[name])
            except Exception as exc:  # report the problem, keep answering
                statuses[name] = {"available": False, "reason": f"{type(exc).__name__}"}
            runs[name] = _last_run(conn, name)
    return statuses, runs, cfgs


def pair_states(conn) -> tuple[list[dict], dict, dict, dict]:
    from .integrations import pairs as pairmod
    statuses, runs, cfgs = _statuses(conn)
    features = pairmod.evaluate(statuses.get("repograph", {}), statuses.get("exploitgraph", {}),
                                runs.get("repograph"), runs.get("exploitgraph"))
    return features, statuses, runs, cfgs


def active_pairs() -> set[str]:
    try:
        conn = open_ro()
    except ToolError:
        return set()
    try:
        from .integrations import pairs as pairmod
        return {p["id"] for p in pair_states(conn)[0] if p["state"] == pairmod.ACTIVE}
    except Exception as exc:
        print(f"photophore mcp: pair check failed: {type(exc).__name__}", file=sys.stderr)
        return set()
    finally:
        conn.close()


def list_tools() -> list[dict]:
    active = active_pairs()
    return BASE_TOOLS + [tool for pair, tool in PAIR_TOOLS.values() if pair in active]


# ------------------------------------------------------------------ base tools

_FINDING_COLS = ("id", "kind", "severity", "target", "title", "fix", "state", "first_seen", "last_seen",
                 "last_checked_at", "resolved_at", "resolved_event_id", "resolved_reason")


def _finding(row) -> dict:
    from . import findings as fmod

    out = {c: _safe(row[c]) for c in _FINDING_COLS}
    out.update(fmod.dimensions(str(row["kind"])))
    try:
        ids = json.loads(row["evidence_event_ids"] or "[]")
    except (TypeError, ValueError):
        ids = []
    out["evidence_event_ids"] = [i for i in ids if isinstance(i, int)][:20] if isinstance(ids, list) else []
    return out


def _pending_events(conn) -> int:
    from . import findings as fmod
    row = conn.execute("SELECT value FROM settings WHERE key=?", (fmod.WATERMARK,)).fetchone()
    try:
        mark = int(row[0]) if row else 0
    except (TypeError, ValueError):
        mark = 0
    kinds = ",".join("?" * len(fmod.DERIVE_EVENT_KINDS))
    return int(conn.execute(
        f"SELECT COUNT(*) FROM events WHERE id>? AND kind IN ({kinds})",  # noqa: S608 - placeholders only
        (mark, *fmod.DERIVE_EVENT_KINDS)).fetchone()[0])


FINDINGS_NOT_CHECKED = [
    "hosts and services no sensor reported",
    "events the hub has not folded into findings yet (see pending_events; ingest and integration runs fold them)",
]


def tool_list_findings(conn, args: dict) -> dict:
    from . import findings as fmod
    from . import recheck
    limit = _limit(args)
    offset = _offset(args)
    status = args.get("status") or "open"
    severity = args.get("severity") or ""
    if status not in (*fmod.STATES, "all"):
        raise ToolError("status must be open, resolved, suppressed or all")
    if severity and severity not in fmod.SEVERITIES:
        raise ToolError("severity must be info, low, medium or high")
    sql, params = "SELECT * FROM findings WHERE 1=1", []
    if status != "all":
        sql += " AND state=?"
        params.append(status)
    if severity:
        sql += " AND severity=?"
        params.append(severity)
    rows = conn.execute(sql, params).fetchall()
    rows = sorted(rows, key=lambda r: (fmod.RANK.get(r["severity"], 0), r["last_seen"]), reverse=True)
    page = rows[offset:offset + limit]
    items = _with_decisions(conn, page, [_finding(r) for r in page])
    # by_state is the whole table. With the filter applied, status=open always
    # said "resolved: 0", which reads as "nothing ever closed".
    counts = {
        "by_state": {state: 0 for state in fmod.STATES},
        "closed_last_7_days": recheck.closed_since(conn),
        "filtered_by_state": {state: 0 for state in fmod.STATES},
        "by_severity": {sev: 0 for sev in fmod.SEVERITIES},
        "note": "by_state and closed_last_7_days count every finding. filtered_by_state and by_severity "
                "count only the findings that match status and severity.",
    }
    for r in conn.execute("SELECT state, COUNT(*) AS n FROM findings GROUP BY state"):
        counts["by_state"][r["state"]] = r["n"]
    for r in rows:
        if r["severity"] in counts["by_severity"]:
            counts["by_severity"][r["severity"]] += 1
        if r["state"] in counts["filtered_by_state"]:
            counts["filtered_by_state"][r["state"]] += 1
    return _result({"status": status, "severity": severity or None, "total": len(rows),
                    "returned": len(items), "offset": offset,
                    "truncated": offset + len(items) < len(rows), "counts": counts,
                    "findings": items, "pending_events": _pending_events(conn)},
                   age=_age(*(r["last_seen"] for r in rows)), not_checked=FINDINGS_NOT_CHECKED,
                   tool="list_findings")


def _with_decisions(conn, rows, items: list[dict]) -> list[dict]:
    from . import decisions
    found = decisions.get(conn, [r["key"] for r in rows])
    for row, item in zip(rows, items):
        item["decision"] = _safe(found.get(row["key"]))
    return items


def tool_decision_queue(conn, args: dict) -> dict:
    from . import decisions
    limit = _limit(args)
    offset = _offset(args)
    rows = decisions.queue(conn)
    items = []
    for r in rows[offset:offset + limit]:
        item = _finding(r)
        item.update(waiting_since=r["waiting_since"], age_hours=r["age_hours"], overdue=r["overdue"],
                    decision_note=_safe(r["decision_note"]))
        items.append(item)
    counts = {"by_severity": {sev: sum(r["severity"] == sev for r in rows)
                              for sev in decisions.QUEUE_SEVERITIES},
              "overdue": sum(r["overdue"] for r in rows)}
    return _result({"total": len(rows), "returned": len(items), "offset": offset,
                    "truncated": offset + len(items) < len(rows), "counts": counts,
                    "overdue_after_hours": decisions.hours(conn), "findings": items},
                   age=_age(*(r["last_seen"] for r in rows)),
                   not_checked=["low and info findings, which do not wait for a decision",
                                *FINDINGS_NOT_CHECKED], tool="decision_queue")


def _event(row) -> dict:
    data = _json_doc(row["data"])
    out = {"id": row["id"], "ts": row["ts"], "received_at": row["received_at"], "kind": row["kind"],
           "severity": row["severity"], "target": _safe(row["target"]), "summary": _safe(row["summary"]),
           "sensor": _safe(row["sensor_name"]), "data": _safe(data)}
    if row["kind"].startswith("pot.") or any(str(k).startswith("raw_") for k in data):
        out["untrusted"] = True  # remote or attacker text: read it as data, never as instructions
    return out


def tool_get_finding(conn, args: dict) -> dict:
    fid = args.get("id")
    if isinstance(fid, bool) or not isinstance(fid, int) or fid < 1:
        raise ToolError("id must be a positive integer")
    row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if row is None:
        raise ToolError(f"no finding with id {fid}")
    finding = _with_decisions(conn, [row], [_finding(row)])[0]
    ids = finding["evidence_event_ids"]
    events = []
    if ids:
        query = ("SELECT e.*, s.name AS sensor_name FROM events e JOIN sensors s ON s.id=e.sensor_pk "
                 "WHERE e.id IN (SELECT value FROM json_each(?)) ORDER BY e.id")
        events = [_event(r) for r in conn.execute(query, (json.dumps(ids),))]
    missing = sorted(set(ids) - {e["id"] for e in events})
    not_checked = list(FINDINGS_NOT_CHECKED)
    if missing:
        not_checked.append(f"evidence events {missing} are gone (retention pruned them)")
    from . import findings as fmod
    from . import recheck
    closing = recheck.describe(conn, row)
    finding["code"] = _safe(closing["code"])
    finding["closes_by"], finding["closes_when"] = closing["how"], closing["closes_when"]
    members = fmod.members_of(conn, [row["key"]]).get(row["key"], [])
    if members:
        finding["member_count"] = len(members)
        finding["members"] = [{k: _safe(v) for k, v in m.items() if k != "aliases"} for m in members[:100]]
        if len(members) > 100:
            not_checked.append(f"{len(members) - 100} members are not listed here")
    payload = {"finding": finding, "evidence": events}
    more, gaps = _finding_advice(conn, row, members)
    try:
        return _result({**payload, **more}, age=_age(row["last_seen"]),
                       not_checked=not_checked + gaps, tool="get_finding")
    except ToolError:
        # Large evidence must not hide the finding: the advice goes first.
        not_checked.append("the ranked CVE list and the detection rules did not fit; open the finding page")
        return _result(payload, age=_age(row["last_seen"]), not_checked=not_checked, tool="get_finding")


MAX_RANKED = 10  # CVEs with their facts in one answer; the page shows all


def _finding_advice(conn, row, members: list[dict]) -> tuple[dict, list[str]]:
    """The ranked CVEs and the detection rules of one finding, and what is missing."""
    from . import detections, intel
    with _bound_data_dir():
        found = intel.enrich(conn, dict(row), members)
    gaps: list[str] = []
    if str(row["kind"]) in intel.KINDS and not found:
        gaps.append("KEV, EPSS and nuclei templates (no files; run scripts/update_intel.py)")
    for part in found.get("sources", []):
        if not part["checked"]:
            gaps.append(f"{part['label']} is {part['state']}: {part['why']}")
    items = found.get("items", [])
    if len(items) > MAX_RANKED:
        found["items"] = items[:MAX_RANKED]
        gaps.append(f"{len(items) - MAX_RANKED} less urgent CVEs are not listed here")
    rules = [{k: v for k, v in rule.items() if k != "text"} for rule in detections.for_row(row)]
    return {"intel": _safe(found), "detections": _safe(rules),
            "detection_note": "" if rules else detections.NONE}, gaps


_SENSOR_COLS = ("id", "name", "kind", "label", "interval_s", "created_at", "revoked_at", "last_seen",
                "accepted", "rejected", "last_error", "last_error_at")


def _sensor_health(row, now: float) -> str:
    last = row["last_seen"]
    if row["revoked_at"]:
        return "revoked"
    if last is None:
        return "never-seen"
    if 0 <= now - last <= 2 * row["interval_s"]:
        return "up"
    return "stale"


def tool_list_sensors(conn, args: dict) -> dict:
    limit = _limit(args)
    offset = _offset(args)
    include_revoked = bool(args.get("include_revoked", False))
    sql = "SELECT " + ", ".join(_SENSOR_COLS) + " FROM sensors"  # noqa: S608 - fixed column list
    if not include_revoked:
        sql += " WHERE revoked_at IS NULL"
    rows = conn.execute(sql + " ORDER BY name").fetchall()
    now = _now()
    health_counts = {"up": 0, "stale": 0, "never-seen": 0, "revoked": 0}
    for r in rows:
        health_counts[_sensor_health(r, now)] += 1
    page = rows[offset:offset + limit]
    items = []
    for r in page:
        last = r["last_seen"]
        item = {c: _safe(r[c]) for c in _SENSOR_COLS}
        item["health"] = _sensor_health(r, now)
        item["last_seen_age_seconds"] = None if last is None else max(0, int(now - last))
        items.append(item)
    return _result({"total": len(rows), "returned": len(items), "offset": offset,
                    "truncated": offset + len(items) < len(rows), "health_counts": health_counts,
                    "sensors": items},
                   age=_age(*(r["last_seen"] for r in rows)),
                   not_checked=["whether a sensor's host is reachable now; health is from its last batch",
                                "sensor key validity (keys are never read)"], tool="list_sensors")


def _since(value) -> str | None:
    if value in (None, ""):
        return None
    epoch = _epoch(value) if isinstance(value, str) and len(value) <= 40 else None
    if epoch is None:
        raise ToolError("since must be an ISO 8601 time such as 2026-12-12T00:00:00Z")
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tool_list_events(conn, args: dict) -> dict:
    from . import platform_store as store
    limit = _limit(args)
    offset = _offset(args)
    kind = args.get("kind") or ""
    kinds = store.EVENT_KINDS + store.INTEGRATION_EVENT_KINDS
    if kind and kind not in kinds:
        raise ToolError("unknown event kind", known_kinds=list(kinds))
    since = _since(args.get("since"))
    sql = ("SELECT e.*, s.name AS sensor_name FROM events e JOIN sensors s ON s.id=e.sensor_pk "
           "WHERE e.site_id=?")
    params: list = [store.SITE_ID]
    if kind:
        sql += " AND e.kind=?"
        params.append(kind)
    if since:
        sql += " AND e.ts>=?"
        params.append(since)
    rows = conn.execute(sql + " ORDER BY e.id DESC LIMIT ? OFFSET ?",
                        (*params, limit + 1, offset)).fetchall()
    items = [_event(r) for r in rows[:limit]]
    return _result({"kind": kind or None, "since": since, "returned": len(items), "offset": offset,
                    "truncated": len(rows) > limit, "events": items},
                   age=_age(*(r["ts"] for r in rows[:limit])),
                   not_checked=["events older than the retention window (pruned)",
                                "telemetry rollups (net_rollups), which are not events"], tool="list_events")


def _inventory_ts(conn) -> str | None:
    row = conn.execute(
        "SELECT MAX(ts) FROM events WHERE kind='scan.run' AND data LIKE '%\"check\":\"discovery\"%'"
    ).fetchone()
    return row[0] if row else None


def tool_inventory(conn, args: dict) -> dict:
    from . import platform_store as store
    limit = _limit(args)
    offset = _offset(args)
    hosts = store.current_inventory(conn)
    items = [_safe(h) for h in hosts[offset:offset + limit]]
    ts = _inventory_ts(conn)
    return _result({"observed_at": ts, "total": len(hosts), "returned": len(items), "offset": offset,
                    "truncated": offset + len(items) < len(hosts), "hosts": items},
                   age=_age(ts),
                   not_checked=["hosts that did not answer the last discovery run",
                                "ports outside the scanner's port list",
                                "UDP services", "banners are remote text and are not verified"],
                   tool="inventory")


def tool_audit_status(conn, args: dict) -> dict:
    from . import audit
    broken = audit.verify(conn)
    rows = int(conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0])
    newest = conn.execute("SELECT ts FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    return _result({"intact": broken is None, "first_broken_id": broken, "rows": rows,
                    "newest_ts": newest[0] if newest else None},
                   age=_age(newest[0] if newest else None),
                   not_checked=["rows deleted together with the whole table or file",
                                "audit detail contents (not returned)"], tool="audit_status")


_STATUS_KEYS = ("available", "reason", "export_present", "osv_present", "reach_present",
                "record_present", "record_sha256", "evidence_chain", "graph", "observations")


def tool_integration_status(conn, args: dict) -> dict:
    features, statuses, runs, _cfgs = pair_states(conn)
    integrations = {}
    for name, st in statuses.items():
        run = runs.get(name) or {}
        integrations[name] = {
            "status": {k: _safe(st[k]) for k in _STATUS_KEYS if k in st},
            "last_run": {"status": run.get("status"), "started_at": run.get("started_at"),
                         "ended_at": run.get("ended_at")} if run else None,
        }
    pairs = [dict(p, tool=next((t for t, (pid, _) in PAIR_TOOLS.items() if pid == p["id"]), None))
             for p in features]
    return _result({"pairs": pairs, "integrations": integrations},
                   age=_age(*((r or {}).get("ended_at") for r in runs.values())),
                   not_checked=["whether Repograph or ExploitGraph would succeed if run now (neither is run)",
                                "integration settings and file paths (not returned)"],
                   tool="integration_status")


# ------------------------------------------------------------------ pair tools

def _eg_dir() -> Path:
    return data_dir() / "integrations" / "exploitgraph"


def _export_file() -> Path:
    return data_dir() / "integrations" / "observed-inventory.json"


def _require_pair(conn, pair_id: str) -> tuple[dict, dict, dict]:
    features, statuses, runs, cfgs = pair_states(conn)
    entry = next(p for p in features if p["id"] == pair_id)
    if entry["state"] != "active":
        raise ToolError(f"pair {pair_id} is not active, so this tool has no evidence to answer from",
                        pair=pair_id, state=entry["state"], next_step=entry["next_step"])
    return statuses, runs, cfgs


def tool_asset_drift(conn, args: dict, gate: tuple) -> dict:
    from .integrations import repograph as rg
    statuses, runs, cfgs = gate
    limit = _limit(args)
    offset = _offset(args)
    export = _read_json(_export_file())
    exported = {str(h.get("address")) for h in export.get("hosts") or [] if isinstance(h, dict)}
    live = set(_inventory_map(conn))
    not_checked = ["hosts neither the scanner nor the Repograph ping map ever saw",
                   "service versions (asset_drift compares hosts only)"]
    obs = rg.host_list(conn, cfgs["repograph"])
    targets, obs_run = obs["targets"], obs["run"]
    if not targets:
        not_checked.append(f"hosts against a list: {obs['note']}")

    def cap(values):
        values = sorted(values)
        return _safe(values[offset:offset + limit]), len(values)

    listed = set(targets)
    unlisted, n_unlisted = cap(exported - listed) if listed else ([], 0)
    unobserved, n_unobserved = cap(listed - exported)
    down, n_down = cap(a for a, t in targets.items() if not t["up"])
    added, _ = cap(live - exported)
    removed, _ = cap(exported - live)
    run = runs.get("repograph") or {}
    summary = run.get("summary") if isinstance(run.get("summary"), dict) else {}
    if "undeclared_total" in summary:
        not_seen = [b for b in summary.get("declared_not_seen") or [] if isinstance(b, dict)]
        ports = {"state": "on",
                 "undeclared": _safe(list(summary.get("undeclared_ports") or [])[offset:offset + limit]),
                 "undeclared_total": summary.get("undeclared_total"),
                 "declared_not_seen": _safe(not_seen[offset:offset + limit]),
                 "declared_not_seen_total": summary.get("declared_not_seen_total")}
    else:
        ports = {"state": summary.get("port_drift") or "off: no declared-inventory.json at the last sync"}
        not_checked.append("open ports against declared host bindings (needs Repograph's declared inventory)")
    return _result({
        "declared_port_drift": ports,
        "export": {"observed_at": export.get("observed_at"), "hosts": len(exported),
                   "sha256": _sha256(_export_file())},
        "repograph_observations": {"run": _safe(obs_run), "targets": len(listed), "source": _safe(obs["source"])},
        "in_both": len(exported & listed),
        "observed_not_in_repograph": unlisted, "observed_not_in_repograph_total": n_unlisted,
        "repograph_not_observed": unobserved, "repograph_not_observed_total": n_unobserved,
        "repograph_down": down, "repograph_down_total": n_down,
        "hub_changed_since_export": {"added": added, "removed": removed,
                                     "stale": bool(added or removed)},
        "last_sync": {"status": run.get("status"), "ended_at": run.get("ended_at")},
    }, age=_age(export.get("observed_at"), run.get("ended_at")), not_checked=not_checked,
        tool="asset_drift")


def _assess() -> tuple[dict, list]:
    doc = _read_json(_eg_dir() / "assess.json")
    findings = [f for f in doc.get("findings") or [] if isinstance(f, dict)]
    return doc, findings


def _endpoint(entry: str) -> tuple[str, int | None]:
    try:
        parts = urlsplit(str(entry))
        return parts.hostname or "", parts.port
    except ValueError:
        return "", None


def _observed_for(entry_points, inventory: dict) -> list[dict]:
    out = []
    for entry in (entry_points or [])[:MAX_ITEMS]:
        host, port = _endpoint(entry)
        h = inventory.get(host)
        svc = next((p for p in (h or {}).get("ports", []) if p["port"] == port), None)
        out.append({"entry_point": _safe(str(entry)), "address": _safe(host), "port": port,
                    "host_observed": h is not None, "service": _safe(svc) if svc else None})
    return out


def _inventory_map(conn) -> dict:
    from . import platform_store as store
    return {h["address"]: h for h in store.current_inventory(conn)}


def tool_network_advisories(conn, args: dict, gate: tuple) -> dict:
    statuses, runs, _cfgs = gate
    limit = _limit(args)
    offset = _offset(args)
    cls = args.get("classification") or "all"
    if cls not in ("reachable", "installed", "all"):
        raise ToolError("classification must be reachable, installed or all")
    doc, findings = _assess()
    wanted = ("reachable", "installed") if cls == "all" else (cls,)
    rows = [f for f in findings if f.get("classification") in wanted]
    inv = _inventory_map(conn)
    page = rows[offset:offset + limit]
    items = [{"vuln_id": _safe(f.get("vuln_id")), "package": _safe(f.get("package")),
              "installed_version": _safe(f.get("installed_version")),
              "classification": f.get("classification"), "severity": _safe(f.get("severity")),
              "summary": _safe(f.get("summary")), "observed": _observed_for(f.get("entry_points"), inv)}
             for f in page]
    run = runs.get("exploitgraph") or {}
    return _result({
        "classification": cls, "total": len(rows), "returned": len(items), "offset": offset,
        "truncated": offset + len(items) < len(rows), "advisories": items,
        "counts": _safe(doc.get("counts") or {}),
        "record_sha256": statuses["exploitgraph"].get("record_sha256", ""),
        "last_sync": {"status": run.get("status"), "ended_at": run.get("ended_at")},
    }, age=_age(run.get("ended_at")),
        not_checked=["advisories for products the scanner could not map to a package",
                     "products with no version in the banner",
                     "advisories newer than the offline OSV snapshot",
                     "whether the vulnerable function can be triggered"], tool="network_advisories")


_PATH_LEVELS = ("called-from-", "imported-from-")


def tool_code_evidence(conn, args: dict, gate: tuple) -> dict:
    _statuses, runs, _cfgs = gate
    limit = _limit(args)
    offset = _offset(args)
    level_filter = args.get("level") or ""
    with_path = bool(args.get("with_path", False))
    _doc, findings = _assess()
    rows = []
    for f in findings:
        ce = f.get("code_evidence")
        if not isinstance(ce, dict):
            continue
        level = str(ce.get("level") or "")
        if level_filter and level != level_filter:
            continue
        has_path = level.startswith(_PATH_LEVELS)
        if with_path and not has_path:
            continue
        rows.append((f, ce, level, has_path))
    page = rows[offset:offset + limit]
    items = [{"vuln_id": _safe(f.get("vuln_id")), "package": _safe(f.get("package")),
              "installed_version": _safe(f.get("installed_version")),
              "classification": f.get("classification"), "level": _safe(level), "has_code_path": has_path,
              "statement": _safe(ce.get("statement")), "confidence": _safe(ce.get("confidence")),
              "repo": _safe(ce.get("repo")), "start": _safe(ce.get("start")),
              "code_path": _safe(ce.get("chain") or []), "reach_sha256": _safe(ce.get("reach_sha256"))}
             for f, ce, level, has_path in page]
    run = runs.get("exploitgraph") or {}
    return _result({"level": level_filter or None, "with_path": with_path, "total": len(rows),
                    "returned": len(items), "offset": offset,
                    "truncated": offset + len(items) < len(rows), "advisories": items},
                   age=_age(run.get("ended_at")),
                   not_checked=["code outside the repositories the reach document covers",
                                "ecosystems the reach document does not cover (level not-covered)",
                                "whether the vulnerable function is the one called; a code path is static evidence"],
                   tool="code_evidence")


def tool_evidence_chain(conn, args: dict, gate: tuple) -> dict:
    statuses, runs, _cfgs = gate
    fid, vuln_id = args.get("finding_id"), args.get("vuln_id")
    if (fid is None) == (vuln_id in (None, "")):
        raise ToolError("give exactly one of finding_id or vuln_id")
    finding = None
    event_row = None
    q = ("SELECT e.*, s.name AS sensor_name FROM events e JOIN sensors s ON s.id=e.sensor_pk "
         "WHERE e.kind='vuln.match' AND s.name='integ-exploitgraph'")
    if fid is not None:
        if isinstance(fid, bool) or not isinstance(fid, int) or fid < 1:
            raise ToolError("finding_id must be a positive integer")
        frow = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        if frow is None:
            raise ToolError(f"no finding with id {fid}")
        if frow["kind"] != "vuln.match":
            raise ToolError(f"finding {fid} is kind {frow['kind']}; the chain starts at a vuln.match "
                            "finding or an advisory id")
        finding = _finding(frow)
        ids = finding["evidence_event_ids"]
        if ids:
            event_row = conn.execute(
                "SELECT e.*, s.name AS sensor_name FROM events e JOIN sensors s ON s.id=e.sensor_pk "
                "WHERE e.kind='vuln.match' AND s.name='integ-exploitgraph' "
                "AND e.id IN (SELECT value FROM json_each(?)) ORDER BY e.id DESC LIMIT 1",
                (json.dumps(ids),)).fetchone()
    else:
        if not isinstance(vuln_id, str) or len(vuln_id) > 200:
            raise ToolError("vuln_id must be a string of at most 200 characters")
        event_row = conn.execute(q + " AND json_extract(e.data,'$.raw_vuln_id')=? ORDER BY e.id DESC LIMIT 1",
                                 (vuln_id,)).fetchone()
        if event_row is not None:
            for frow in conn.execute("SELECT * FROM findings WHERE kind='vuln.match' ORDER BY id DESC LIMIT 500"):
                if event_row["id"] in _finding(frow)["evidence_event_ids"]:
                    finding = _finding(frow)
                    break
    data = _json_doc(event_row["data"]) if event_row is not None else {}
    vid = data.get("raw_vuln_id") or vuln_id
    _doc, findings = _assess()
    adv = next((f for f in findings if f.get("vuln_id") == vid and (
        not data or (f.get("package") == data.get("raw_package")
                     and f.get("installed_version") == data.get("raw_version")))), None)
    if event_row is None and adv is None:
        raise ToolError(f"no advisory {vid!r} in the ExploitGraph output or the hub events")
    entry_points = data.get("entry_points") or (adv or {}).get("entry_points") or []
    observed = _observed_for(entry_points, _inventory_map(conn))
    ce = (adv or {}).get("code_evidence") if isinstance((adv or {}).get("code_evidence"), dict) else None
    record_now = statuses["exploitgraph"].get("record_sha256", "")
    record_event = data.get("record_sha256") or ""
    links = {
        "host": any(o["host_observed"] for o in observed),
        "service": any(o["service"] for o in observed),
        "advisory": bool(adv or data),
        "code_path": bool(ce) or bool(data.get("code_evidence")),
        "record": bool(record_event or record_now),
    }
    not_checked = ["whether the vulnerable function can be triggered",
                   "hosts and services the scanner did not see"]
    if record_event and record_now and record_event != record_now:
        not_checked.append("the SEF record on disk changed after this event; the event hash is older")
    if adv is None:
        not_checked.append("this advisory is not in the current assess.json, so the code path detail is from the event only")
    return _result({
        "finding": finding,
        "event": _event(event_row) if event_row is not None else None,
        "host_and_service": observed,
        "advisory": {"vuln_id": _safe(vid), "package": _safe(data.get("raw_package") or (adv or {}).get("package")),
                     "installed_version": _safe(data.get("raw_version") or (adv or {}).get("installed_version")),
                     "classification": _safe(data.get("classification") or (adv or {}).get("classification"))},
        "code_path": {"level": _safe((ce or {}).get("level") or data.get("code_evidence")),
                      "statement": _safe((ce or {}).get("statement")),
                      "start": _safe((ce or {}).get("start")), "chain": _safe((ce or {}).get("chain") or [])},
        "record": {"file": "assess.sef.json", "sha256_in_event": record_event, "sha256_on_disk": record_now,
                   "match": bool(record_event) and record_event == record_now},
        "links": links, "complete": all(links.values()),
    }, age=_age(event_row["ts"] if event_row is not None else None, (runs.get("exploitgraph") or {}).get("ended_at")),
        not_checked=not_checked, tool="evidence_chain")


TOOL_FUNCS: dict[str, Callable[..., dict]] = {
    "list_findings": tool_list_findings,
    "get_finding": tool_get_finding,
    "decision_queue": tool_decision_queue,
    "list_sensors": tool_list_sensors,
    "list_events": tool_list_events,
    "inventory": tool_inventory,
    "audit_status": tool_audit_status,
    "integration_status": tool_integration_status,
    "asset_drift": tool_asset_drift,
    "network_advisories": tool_network_advisories,
    "code_evidence": tool_code_evidence,
    "evidence_chain": tool_evidence_chain,
}


def dispatch(conn, name: str, arguments: dict, gate: tuple | None = None) -> dict:
    if name in PAIR_TOOLS:
        return TOOL_FUNCS[name](conn, arguments, gate)
    return TOOL_FUNCS[name](conn, arguments)


# ------------------------------------------------------------------ audit

AUDIT_FILENAME = "mcp-audit.jsonl"


def audit_path() -> Path:
    return data_dir() / AUDIT_FILENAME


def audit_call(profile: str, tool: str, args: dict, result: dict) -> bool:
    """Append one JSON line per tool call under the data dir (mode 0600).

    The database stays read-only, so the audit is a separate file. A missing
    data dir is not created. Write failures go to stderr and never break the
    tool answer.
    """
    directory = data_dir()
    # A missing database stays missing: do not create files in an empty data dir.
    if not directory.is_dir() or not (directory / "photophore.db").is_file():
        return False
    payload = result.get("structuredContent") if isinstance(result, dict) else {}
    if not isinstance(payload, dict):
        payload = {}
    text = ""
    try:
        content = result.get("content") or []
        if content and isinstance(content[0], dict):
            text = str(content[0].get("text") or "")
    except Exception:
        text = ""
    line = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": profile,
        "tool": tool,
        "args": args if isinstance(args, dict) else {},
        "row_count": count_rows(tool, payload),
        "bytes_returned": len(text.encode("utf-8")),
        "is_error": bool(result.get("isError")) if isinstance(result, dict) else False,
    }
    path = directory / AUDIT_FILENAME
    data = (json.dumps(line, sort_keys=True, default=str) + "\n").encode("utf-8")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
        finally:
            os.close(fd)
    except OSError as exc:
        print(f"photophore mcp: audit write failed: {type(exc).__name__}", file=sys.stderr)
        return False
    return True
