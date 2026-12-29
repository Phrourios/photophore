"""Learning period and baseline for a site.

A new install starts in learning mode for 14 days (a setting from 7 to 30).
During learning every event and finding is stored and shown, but only the
never-normal classes in NEVER_NORMAL raise a real alert. Other findings are
recorded with delivery "learning" (the local inbox only, no channel send).

At the end of learning, or when an admin ends it early, the hub builds a
baseline from the events and findings of the period: known hosts, known
host:port:service entries with versions, known listeners and processes per
host sensor, and known first-seen DNS and flow pairs. The admin reviews it
and presses "Start production". In production a change from the baseline
is a trigger, and accepted items stay quiet unless they change.

Learning reduces false positives. It cannot tell an attacker who was
already present during learning from normal traffic. The review page exists
so a person can check the high and medium findings of the period before
production starts.

All state lives in the settings table as JSON values. The module takes an
optional clock argument so tests can simulate a full period.
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable

from . import audit as audit_mod
from . import platform_store as store

MODE_LEARNING = "learning"
MODE_PRODUCTION = "production"
MODES = (MODE_LEARNING, MODE_PRODUCTION)

DEFAULT_DAYS = 14
MIN_DAYS = 7
MAX_DAYS = 30

SET_MODE = "learning.mode"
SET_START = "learning.started_at"
SET_END = "learning.planned_end"
SET_CHANGED_BY = "learning.changed_by"
SET_DAYS = "learning.days"
SET_ENDED_EARLY = "learning.ended_early"
SET_BASELINE = "learning.baseline"
SET_MARKS = "learning.marks"
SET_NEVER = "learning.never_keys"
SET_DECISIONS = "learning.decisions"
SET_WATERMARK = "learning.last_event_id"
SET_AUDIT_ALARM = "learning.audit_alarm"
SET_SENSOR_ALARM = "learning.sensor_alarm"
SET_PRODUCTION_START = "learning.production_started_at"

# Event kinds that findings.derive folds into findings and alerts. The
# learning tick skips their never-normal check to avoid a second alert.
FINDING_EVENT_KINDS = (
    "scan.diff", "ai.exposure", "web.exposure", "vuln.match", "vuln.clear", "vuln.validated",
    "pot.hit", "host.exposure", "ext.finding", "ext.clear", "hub.tls",
    "ai.request", "ai.model_event",
)

# The one table of classes that always alert, in learning and production.
# Each entry has a name, a plain reason, the kinds it applies to ("*" means
# any) and a match function over (kind, code, data).
def _match_internet(kind: str, code: str, data: dict) -> bool:
    exposure = str(data.get("exposure", "")).strip().lower()
    return exposure == "internet" or code in (
        "internet-exposed", "exposure-internet", "internet-exposure")


def _match_web_secret(kind: str, code: str, data: dict) -> bool:
    return code in ("git-exposed", "env-exposed", "backup-exposed")


def _match_ai_no_auth(kind: str, code: str, data: dict) -> bool:
    return code in ("no-auth", "mcp-no-auth", "flag:features.auth", "auth-lost")


def _match_pot_hit(kind: str, code: str, data: dict) -> bool:
    return kind == "pot.hit"


def _match_validated(kind: str, code: str, data: dict) -> bool:
    return kind == "vuln.validated"


_SENSOR_CODES = {
    "key-failure", "key_failure", "key-failed", "signature-failed",
    "signature-invalid", "bad-signature", "signal-invalid", "tamper",
    "nonce-reused", "key-revoked", "auth-failed", "source-denied",
}


def _match_sensor_key(kind: str, code: str, data: dict) -> bool:
    if kind in ("sensor.tamper", "sensor.key_failure", "sensor.key-failure"):
        return True
    outcome = (code or str(data.get("code") or data.get("status") or "")).lower()
    if outcome in _SENSOR_CODES:
        return True
    if data.get("tamper") is True:
        return True
    return bool(str(data.get("key_error") or "").strip())


def _match_audit_chain(kind: str, code: str, data: dict) -> bool:
    return kind in ("audit.chain", "audit.chain_broken", "audit.chain-broken") and code in (
        "broken", "chain-broken", "")


def _match_findings_paused(kind: str, code: str, data: dict) -> bool:
    return kind == "hub.findings"


NEVER_NORMAL: tuple[dict[str, Any], ...] = (
    {
        "name": "exposure.internet",
        "why": "A service answers from the internet.",
        "kinds": ("*",),
        "match": _match_internet,
    },
    {
        "name": "web.secret-exposed",
        "why": "A secret, .env, .git or backup file is readable over HTTP.",
        "kinds": ("web.exposure",),
        "match": _match_web_secret,
    },
    {
        "name": "ai.no-auth",
        "why": "An AI endpoint or MCP server answers without authentication on the LAN.",
        "kinds": ("ai.exposure", "scan.diff"),
        "match": _match_ai_no_auth,
    },
    {
        "name": "pot.hit",
        "why": "Someone touched a decoy.",
        "kinds": ("pot.hit",),
        "match": _match_pot_hit,
    },
    {
        "name": "vuln.validated",
        "why": "A proof validated a vulnerability against a real target.",
        "kinds": ("vuln.validated",),
        "match": _match_validated,
    },
    {
        "name": "sensor.key-failure",
        "why": "A sensor key failed, or a sensor reported tamper.",
        "kinds": ("sensor.health", "sensor.tamper", "sensor.key_failure", "sensor.key-failure"),
        "match": _match_sensor_key,
    },
    {
        "name": "audit.chain-broken",
        "why": "The audit log hash chain does not verify.",
        "kinds": ("audit.chain", "audit.chain_broken", "audit.chain-broken"),
        "match": _match_audit_chain,
    },
    {
        "name": "findings.paused",
        "why": "Derivation rules changed and findings stopped folding until a rebuild.",
        "kinds": ("hub.findings",),
        "match": _match_findings_paused,
    },
)

# Optional clock override for tests. It is called with no argument and
# returns Unix seconds.
_CLOCK: Callable[[], float] | None = None


def _now(now: float | None = None) -> float:
    if now is not None:
        return float(now)
    if _CLOCK is not None:
        return float(_CLOCK())
    return time.time()


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: Any) -> float | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None


def _get(conn, key: str) -> str | None:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None


def _put(conn, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )


def _get_json(conn, key: str, default):
    raw = _get(conn, key)
    if not raw:
        return default
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return default
    return value if isinstance(value, type(default)) else default


def _put_json(conn, key: str, value) -> None:
    _put(conn, key, json.dumps(value, sort_keys=True, separators=(",", ":")))


def _get_int(conn, key: str, default: int = 0) -> int:
    try:
        return int(_get(conn, key) or default)
    except (TypeError, ValueError):
        return default


def _data(raw: Any) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _event_code(data: dict) -> str:
    return str(data.get("finding") or data.get("change") or data.get("code") or "").strip()


def never_normal_rule(kind: str, code: str = "", data: dict | None = None) -> str:
    """The name of the never-normal rule that matches, or an empty string."""
    name = str(kind or "")
    outcome = str(code or "")
    payload = data if isinstance(data, dict) else {}
    for rule in NEVER_NORMAL:
        kinds = rule["kinds"]
        if "*" not in kinds and name not in kinds:
            continue
        if rule["match"](name, outcome, payload):
            return str(rule["name"])
    return ""


def is_never_normal(kind: str, code: str = "", data: dict | None = None) -> bool:
    return bool(never_normal_rule(kind, code, data))


def learnable_class(kind: str, code: str = "", data: dict | None = None) -> str:
    """The learnable class for a finding, or empty when it is never normal."""
    if is_never_normal(kind, code, data):
        return ""
    name = str(kind or "")
    if name == "scan.diff":
        return "host" if code == "host-new" else "service"
    if name in ("ai.exposure", "web.exposure", "ai.request", "ai.model_event"):
        return "service"
    if name == "host.exposure":
        return "listener"
    if name in ("vuln.match", "ext", "ext.finding"):
        return "integration"
    return ""


def mode_of(conn) -> str:
    value = _get(conn, SET_MODE)
    return value if value in MODES else MODE_LEARNING


def _configured_days(conn) -> int:
    try:
        days = int(_get(conn, SET_DAYS) or DEFAULT_DAYS)
    except (TypeError, ValueError):
        return DEFAULT_DAYS
    return days if MIN_DAYS <= days <= MAX_DAYS else DEFAULT_DAYS


def _max_event_id(conn) -> int:
    row = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()
    return int(row[0] or 0) if row else 0


UPGRADE_AGE_S = 86400


def _oldest_event(conn) -> float | None:
    row = conn.execute("SELECT MIN(received_at) FROM events").fetchone()
    return _parse_iso(row[0]) if row and row[0] else None


def _ensure(conn, now: float) -> None:
    mode = _get(conn, SET_MODE)
    if mode in MODES and _get(conn, SET_START) and _get(conn, SET_END):
        return
    oldest = _oldest_event(conn)
    if mode is None and oldest is not None and now - oldest > UPGRADE_AGE_S:
        # An upgrade, not a new install: the hub already alerted on this data.
        # Starting it in learning would silently stop its alerts. It goes to
        # production with a baseline of everything it has seen, and the admin
        # can start a learning period from Settings.
        _put(conn, SET_MODE, MODE_LEARNING)
        _put(conn, SET_START, _iso(oldest))
        _put(conn, SET_END, _iso(now))
        _put(conn, SET_DAYS, str(_configured_days(conn)))
        _put(conn, SET_ENDED_EARLY, "1")
        _put(conn, SET_WATERMARK, "0")
        conn.commit()
        start_production(conn, "system (upgrade)", now)
        return
    days = _configured_days(conn)
    # A young hub may already hold some hours of events. Learning starts at
    # the oldest one, so the baseline includes what the hub saw before the
    # first page load, not only what came after it.
    start = _parse_iso(_get(conn, SET_START)) or (min(oldest, now) if oldest is not None else now)
    _put(conn, SET_MODE, mode if mode in MODES else MODE_LEARNING)
    _put(conn, SET_START, _iso(start))
    _put(conn, SET_END, _iso(start + days * 86400))
    _put(conn, SET_DAYS, str(days))
    if not _get(conn, SET_CHANGED_BY):
        _put(conn, SET_CHANGED_BY, "system")
    if _get(conn, SET_ENDED_EARLY) is None:
        _put(conn, SET_ENDED_EARLY, "0")
    if _get(conn, SET_WATERMARK) is None:
        _put(conn, SET_WATERMARK, "0")
    conn.commit()


def state(conn, now: float | None = None) -> dict:
    """The site's learning state. A new install starts in learning for 14 days."""
    current = _now(now)
    _ensure(conn, current)
    mode = mode_of(conn)
    days = _configured_days(conn)
    start = _parse_iso(_get(conn, SET_START)) or current
    end = _parse_iso(_get(conn, SET_END)) or (start + days * 86400)
    ended_early = _get(conn, SET_ENDED_EARLY) == "1"
    expired = current >= end
    day = int(min(max(current - start, 0.0), days * 86400) // 86400) + 1
    day = max(1, min(days, day))
    review_ready = mode == MODE_LEARNING and (ended_early or expired)
    return {
        "mode": mode,
        "started_at": _iso(start),
        "planned_end": _iso(end),
        "days": days,
        "day": day,
        "expired": expired,
        "ended_early": ended_early,
        "review_ready": review_ready,
        "changed_by": _get(conn, SET_CHANGED_BY) or "system",
        "production_started_at": _get(conn, SET_PRODUCTION_START) or "",
        "now": current,
    }


def learned_keys(conn) -> dict:
    """Finding keys marked learned during learning, mapped to their class."""
    marks = _get_json(conn, SET_MARKS, {})
    return {str(k): str(v) for k, v in marks.items()} if isinstance(marks, dict) else {}


def never_keys(conn) -> dict:
    value = _get_json(conn, SET_NEVER, {})
    return {str(k): True for k in value} if isinstance(value, dict) else {}


def note_finding(conn, key: str, kind: str, code: str, target: str, ts: str | None = None,
                 exposure: str = "", data: dict | None = None) -> None:
    """Remember a finding's never-normal class or learned class.

    Called from findings._upsert inside the derive transaction. It does not
    commit; the caller does.
    """
    payload = dict(data or {})
    if exposure:
        payload["exposure"] = exposure
    if is_never_normal(kind, code, payload):
        never = _get_json(conn, SET_NEVER, {})
        if not isinstance(never, dict):
            never = {}
        if not never.get(key):
            never[key] = True
            _put_json(conn, SET_NEVER, never)
        return
    if mode_of(conn) != MODE_LEARNING:
        return
    cls = learnable_class(kind, code, payload)
    if not cls:
        return
    marks = _get_json(conn, SET_MARKS, {})
    if not isinstance(marks, dict):
        marks = {}
    if marks.get(key) != cls:
        marks[key] = cls
        _put_json(conn, SET_MARKS, marks)


def _host_port(target: str) -> tuple[str, str]:
    from urllib.parse import urlsplit

    text = str(target or "").strip()
    if not text:
        return "", ""
    if "://" in text:
        try:
            parts = urlsplit(text)
            host = (parts.hostname or "").lower()
            return host, str(parts.port or "")
        except ValueError:
            return "", ""
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            rest = text[end + 1:]
            return text[1:end].lower(), rest[1:] if rest.startswith(":") and rest[1:].isdigit() else ""
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        if port.isdigit():
            return host.lower(), port
    return text.lower(), ""


def _service_key(host: str, port: str, service: str) -> str:
    return f"{host}:{port}:{service or 'unknown'}"


def _inventory_entries(host: str, data: dict) -> list[tuple[str, str, str, str]]:
    """(key, port, service, version) from a scan.host event's raw_services.

    Nmap writes "tcpwrapped" for a port that accepts a connection and closes
    before any banner. That is not a service, so it stays out of the service
    baseline and never looks like a new service.
    """
    entries: list[tuple[str, str, str, str]] = []
    raw_services = str(data.get("raw_services") or "")
    for line in raw_services.splitlines():
        parts = line.split("\t")
        if len(parts) != 4 or not parts[0].isdigit():
            continue
        port = parts[0]
        service = (parts[1] or "").strip()[:80]
        if service.lower() == "tcpwrapped":
            continue
        service = service or "unknown"
        version = " ".join(x for x in (parts[2].strip(), parts[3].strip()) if x)[:160]
        entries.append((_service_key(host, port, service), port, service, version))
    if not entries and not raw_services.strip():
        ports = data.get("ports")
        if isinstance(ports, list):
            for port in ports:
                if str(port).isdigit():
                    entries.append((_service_key(host, str(port), "unknown"), str(port), "unknown", ""))
    return entries


def _port_known(mem: dict, host: str, port: str) -> bool:
    """True when the baseline already knows this host and port, under any label."""
    prefix = f"{host}:{port}:"
    return any(key.startswith(prefix) for key in mem["services"])


def _lines(value: Any) -> list[str]:
    return [line.strip() for line in str(value or "").splitlines() if line.strip()]


# A baseline entry names what runs, not which run it was. The PID changes on
# every restart, so it is never part of the identity. A program that listens on
# a kernel-assigned loopback port gets a new number each time; the program and
# the address are the identity there. A listener other hosts can reach keeps
# its port, so a new one always counts as new.
EPHEMERAL_PORTS = range(32768, 61000)  # Linux ip_local_port_range default
_LISTENER_RE = re.compile(r"^(tcp6?) (\S+):(\d+)(?: pid=(?:\d+|-))?(?: (.*))?$")
_PROCESS_RE = re.compile(r"^\d+ uid=(\d+) (\S+)(?: listen=\S+)?(?: (.*))?$")
_MODEL_FLAGS = ("-m", "--model", "--model-path", "-hf", "--hf-repo")


def listener_identity(line: str) -> str:
    """A raw_listeners line without its PID. Idempotent."""
    match = _LISTENER_RE.match(line)
    if not match:
        return line
    protocol, address, port, process = match.groups()
    if (address.startswith("127.") or address == "::1") and int(port) in EPHEMERAL_PORTS:
        port = "ephemeral"
    return f"{protocol} {address}:{port} {process or '-'}"


def process_identity(line: str) -> str:
    """A raw_processes line as user, program and model. Idempotent.

    The other arguments hold ports and slots that a model gateway picks per
    start. A new model file is a new identity on purpose.
    """
    match = _PROCESS_RE.match(line)
    if not match:
        return line
    uid, pattern, argv = match.groups()
    tokens = (argv or "").split()
    model = ""
    for i, token in enumerate(tokens):
        name, sep, value = token.partition("=")
        if name in _MODEL_FLAGS:
            model = value if sep else (tokens[i + 1] if i + 1 < len(tokens) else "")
            break
    return f"uid={uid} {pattern} {tokens[0] if tokens else '-'}" + (f" model={model}" if model else "")


def _more(items: list) -> str:
    return f" (and {len(items) - 1} more)" if len(items) > 1 else ""


# Agent instruction and config files. A tool that rewrites its own file on a
# timer is learned as routine; any other file alerts when its content is new,
# at most once a day per file.
AGENT_FILE_ROUTINE_CHANGES = 5
AGENT_FILE_ROUTINE_DAYS = 3
AGENT_FILE_ALERT_GAP_S = 86400
AGENT_FILE_MAX_HASHES = 50


def _agent_file_change(kind: str, data: dict) -> tuple[str, str] | None:
    """(path, sha256) for an agent file event, else None. Empty hash: removed."""
    if kind != "host.exposure" or not str(data.get("code") or "").startswith(
            ("agent-config-changed", "agent-config-removed")):
        return None
    path = str(data.get("path") or "")
    return (path, str(data.get("sha256") or "")) if path else None


def _note_agent_file(files: dict, sensor: str, path: str, digest: str, day: str) -> dict:
    entry = files.setdefault(f"{sensor}|{path}", {"changes": 0, "days": [], "hashes": []})
    entry["changes"] = int(entry.get("changes") or 0) + 1
    if day not in entry["days"]:
        entry["days"] = (entry["days"] + [day])[-AGENT_FILE_ROUTINE_DAYS:]
    if digest and digest not in entry["hashes"]:
        entry["hashes"] = (entry["hashes"] + [digest])[-AGENT_FILE_MAX_HASHES:]
    return entry


def _note_mac(macs: dict, data: dict, host: str) -> list[str]:
    """Record a host's MAC. Returns the other addresses that MAC had before."""
    mac = str(data.get("mac") or "").strip().lower()
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) or mac == "00:00:00:00:00:00":
        return []
    known = macs.setdefault(mac, [])
    before = [ip for ip in known if ip != host]
    if host not in known:
        macs[mac] = (known + [host])[-20:]
    return before


def _pair_key(kind: str, target: str, data: dict) -> str:
    dim = data.get("dim") if isinstance(data.get("dim"), dict) else {}
    client = str(dim.get("client") or target or "")[:128]
    if kind in ("net.flow.rollup", "ai.egress"):
        dest = str(dim.get("dest") or "")[:256]
        return f"flow:{client}->{dest}" if client and dest else ""
    if kind == "net.dns.rollup":
        domain = str(dim.get("domain") or "")[:256]
        return f"dns:{client}->{domain}" if client and domain else ""
    return ""


def build_baseline(conn, now: float | None = None) -> dict:
    """Build the baseline from the events and findings of the learning period."""
    current = _now(now)
    st = state(conn, current)
    start = _parse_iso(st["started_at"]) or current
    since = _iso(start)
    until = _iso(current)
    hosts: set[str] = set()
    services: set[str] = set()
    versions: dict[str, str] = {}
    listeners: dict[str, set[str]] = {}
    processes: dict[str, set[str]] = {}
    pairs: set[str] = set()
    agent_files: dict[str, dict] = {}
    macs: dict[str, list[str]] = {}

    rows = conn.execute(
        "SELECT e.id, e.ts, e.kind, e.target, e.data, s.name AS sensor_name "
        "FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        "WHERE e.site_id=? AND e.ts>=? AND e.ts<=? ORDER BY e.id",
        (store.SITE_ID, since, until),
    ).fetchall()
    for row in rows:
        kind = str(row["kind"])
        target = str(row["target"] or "")
        data = _data(row["data"])
        sensor = str(row["sensor_name"] or "")
        if kind == "scan.host":
            host = target.strip().lower()
            if not host:
                continue
            hosts.add(host)
            _note_mac(macs, data, host)
            for key, _port, _service, version in _inventory_entries(host, data):
                services.add(key)
                if version:
                    versions[key] = version
        elif kind == "scan.diff":
            change = str(data.get("change") or "")
            if change == "host-new":
                host = target.strip().lower()
                if host:
                    hosts.add(host)
            elif change == "port-open":
                host, port = _host_port(target)
                service = str(data.get("service") or "unknown")[:80] or "unknown"
                if host:
                    hosts.add(host)
                    key = _service_key(host, port, service)
                    services.add(key)
                    version = " ".join(
                        x for x in (str(data.get("raw_product") or "").strip(),
                                    str(data.get("raw_version") or "").strip()) if x)
                    if version:
                        versions[key] = version[:160]
            elif change == "service-changed":
                host, port = _host_port(target)
                after = str(data.get("raw_after") or "").strip()[:160]
                if host and after:
                    for key in list(services):
                        if key.startswith(f"{host}:{port}:"):
                            versions[key] = after
        elif kind == "ai.exposure":
            service = str(data.get("service") or "unknown")[:80] or "unknown"
            host, port = _host_port(target)
            if host:
                hosts.add(host)
                key = _service_key(host, port, service)
                services.add(key)
                raw_version = str(data.get("raw_version") or "").strip()
                if raw_version:
                    versions[key] = " ".join(x for x in (service, raw_version) if x)[:160]
        elif kind == "host.inventory":
            if sensor:
                listeners.setdefault(sensor, set()).update(
                    map(listener_identity, _lines(data.get("raw_listeners"))))
                processes.setdefault(sensor, set()).update(
                    map(process_identity, _lines(data.get("raw_processes"))))
        elif (change := _agent_file_change(kind, data)) is not None:
            _note_agent_file(agent_files, sensor, *change, str(row["ts"])[:10])
        else:
            key = _pair_key(kind, target, data)
            if key:
                pairs.add(key)

    for entry in agent_files.values():
        entry["routine"] = (entry["changes"] >= AGENT_FILE_ROUTINE_CHANGES
                            and len(entry["days"]) >= AGENT_FILE_ROUTINE_DAYS)

    marks = learned_keys(conn)
    decisions = _get_json(conn, SET_DECISIONS, {})
    if not isinstance(decisions, dict):
        decisions = {}
    findings_map: dict[str, dict] = {}
    review: list[dict] = []
    frows = conn.execute(
        "SELECT * FROM findings ORDER BY id"
    ).fetchall()
    for f in frows:
        entry = {
            "id": int(f["id"]), "key": str(f["key"]), "kind": str(f["kind"]),
            "severity": str(f["severity"]), "target": str(f["target"]),
            "title": str(f["title"]), "state": str(f["state"]),
            "first_seen": str(f["first_seen"]), "last_seen": str(f["last_seen"]),
            "learned": str(f["key"]) in marks,
        }
        findings_map[entry["key"]] = entry
        first = _parse_iso(entry["first_seen"])
        if first is None or not (start <= first <= current):
            continue
        if entry["severity"] not in ("medium", "high"):
            continue
        decision = decisions.get(entry["key"]) if isinstance(decisions.get(entry["key"]), dict) else {}
        row = dict(entry)
        row["decision"] = str(decision.get("decision") or "")
        row["reason"] = str(decision.get("reason") or "")
        review.append(row)
    review.sort(key=lambda r: (
        {"high": 2, "medium": 1}.get(r["severity"], 0), r["first_seen"], r["id"]), reverse=True)
    counts = {
        "hosts": len(hosts),
        "services": len(services),
        "listeners": sum(len(v) for v in listeners.values()),
        "processes": sum(len(v) for v in processes.values()),
        "pairs": len(pairs),
        "findings": len(review),
    }
    return {
        "since": since, "until": until, "built_at": _iso(current),
        "hosts": sorted(hosts), "services": sorted(services),
        "versions": dict(sorted(versions.items())),
        "listeners": {k: sorted(v) for k, v in sorted(listeners.items())},
        "processes": {k: sorted(v) for k, v in sorted(processes.items())},
        "pairs": sorted(pairs), "agent_files": dict(sorted(agent_files.items())),
        "macs": dict(sorted(macs.items())),
        "counts": counts, "findings": findings_map, "review": review,
    }


def _audit(conn, actor: str, action: str, target: str, detail: dict, ip: str) -> None:
    audit_mod.record(conn, actor or "system", action, target, detail, ip)


def extend(conn, days: int, actor: str, now: float | None = None, ip: str = "") -> dict:
    """Add days to the current learning period. Total stays 7 to 30 days."""
    current = _now(now)
    st = state(conn, current)
    if st["mode"] != MODE_LEARNING:
        raise ValueError("the site is in production; go back to learning first")
    if st["ended_early"]:
        raise ValueError("the learning period already ended early; start production or re-learn")
    try:
        added = int(days)
    except (TypeError, ValueError):
        raise ValueError("days must be a whole number") from None
    if added < 1:
        raise ValueError("days must be 1 or more")
    total = int(st["days"]) + added
    if total > MAX_DAYS:
        raise ValueError(f"the learning period cannot exceed {MAX_DAYS} days")
    end = _parse_iso(st["planned_end"]) or current
    new_end = end + added * 86400
    _put(conn, SET_END, _iso(new_end))
    _put(conn, SET_DAYS, str(total))
    _put(conn, SET_CHANGED_BY, actor or "system")
    conn.commit()
    _audit(conn, actor, "learning.extended", "site",
           {"days_added": added, "total_days": total, "planned_end": _iso(new_end)}, ip)
    return state(conn, current)


def end_early(conn, actor: str, now: float | None = None, ip: str = "") -> dict:
    """End the learning period now. The site stays in learning for review."""
    current = _now(now)
    st = state(conn, current)
    if st["mode"] != MODE_LEARNING:
        raise ValueError("the site is not in learning")
    if st["ended_early"]:
        return st
    start = _parse_iso(st["started_at"]) or current
    end = max(start, current)
    _put(conn, SET_END, _iso(end))
    _put(conn, SET_ENDED_EARLY, "1")
    _put(conn, SET_CHANGED_BY, actor or "system")
    conn.commit()
    _audit(conn, actor, "learning.ended_early", "site",
           {"planned_end": _iso(end), "day": st["day"]}, ip)
    return state(conn, current)


def set_length_days(conn, days: int, actor: str, now: float | None = None, ip: str = "") -> dict:
    """Set the planned length of the next or current learning period (7 to 30)."""
    current = _now(now)
    st = state(conn, current)
    try:
        value = int(days)
    except (TypeError, ValueError):
        raise ValueError("days must be a whole number") from None
    if not MIN_DAYS <= value <= MAX_DAYS:
        raise ValueError(f"learning length must be {MIN_DAYS} to {MAX_DAYS} days")
    _put(conn, SET_DAYS, str(value))
    if st["mode"] == MODE_LEARNING and not st["ended_early"]:
        start = _parse_iso(st["started_at"]) or current
        _put(conn, SET_END, _iso(start + value * 86400))
    _put(conn, SET_CHANGED_BY, actor or "system")
    conn.commit()
    _audit(conn, actor, "learning.length_changed", "site",
           {"days": value, "previous_days": st["days"]}, ip)
    return state(conn, current)


def relearn(conn, actor: str, now: float | None = None, ip: str = "") -> dict:
    """Go back to learning: a new period, a new baseline, old findings kept."""
    current = _now(now)
    st = state(conn, current)
    old_mode = st["mode"]
    days = int(st["days"]) if MIN_DAYS <= int(st["days"]) <= MAX_DAYS else DEFAULT_DAYS
    _put(conn, SET_MODE, MODE_LEARNING)
    _put(conn, SET_START, _iso(current))
    _put(conn, SET_END, _iso(current + days * 86400))
    _put(conn, SET_DAYS, str(days))
    _put(conn, SET_ENDED_EARLY, "0")
    _put(conn, SET_CHANGED_BY, actor or "system")
    _put(conn, SET_MARKS, "{}")
    _put(conn, SET_DECISIONS, "{}")
    _put(conn, SET_BASELINE, "{}")
    _put(conn, SET_PRODUCTION_START, "")
    _put(conn, SET_WATERMARK, "0")
    conn.commit()
    _audit(conn, actor, "learning.relearn_started", "site",
           {"from": old_mode, "to": MODE_LEARNING, "days": days}, ip)
    return state(conn, current)


def decide(conn, key: str, action: str, reason: str, actor: str,
           now: float | None = None, ip: str = "") -> dict:
    """Record one review decision: accept as normal (suppress), keep or later."""
    from . import decisions as decisions_mod
    from . import findings as findings_mod

    current = _now(now)
    state(conn, current)
    if action not in ("accept", "keep", "later"):
        raise ValueError("decision must be accept, keep or later")
    row = conn.execute("SELECT * FROM findings WHERE key=?", (key,)).fetchone()
    if row is None:
        raise ValueError("no such finding")
    note = str(reason or "").strip()[:200]
    if action == "accept":
        if not note:
            note = "Accepted as normal during learning"
        findings_mod.set_state(conn, int(row["id"]), findings_mod.STATE_SUPPRESSED)
    elif row["state"] == findings_mod.STATE_SUPPRESSED:
        findings_mod.set_state(conn, int(row["id"]), findings_mod.STATE_OPEN)
    decisions = _get_json(conn, SET_DECISIONS, {})
    if not isinstance(decisions, dict):
        decisions = {}
    decisions[key] = {"decision": action, "reason": note, "by": actor or "system",
                      "ts": _iso(current)}
    _put_json(conn, SET_DECISIONS, decisions)
    # The queue and the agents read one table, so a review here is not asked again.
    if action == "accept":
        decisions_mod.note(conn, key, decisions_mod.ACCEPTED, note, actor, current)
    elif row["state"] != findings_mod.STATE_RESOLVED:
        decisions_mod.note(conn, key, decisions_mod.REVIEWED, note or (
            "Kept as a finding in the learning review" if action == "keep"
            else "Marked to fix later in the learning review"), actor, current)
    conn.commit()
    _audit(conn, actor, "learning.decision", key,
           {"decision": action, "finding_pk": int(row["id"]), "reason": note}, ip)
    return decisions[key]


def start_production(conn, actor: str, now: float | None = None, ip: str = "") -> dict:
    """Accept the baseline and switch the site to production."""
    current = _now(now)
    st = state(conn, current)
    if st["mode"] != MODE_LEARNING:
        raise ValueError("the site is already in production")
    if not st["review_ready"]:
        raise ValueError("end learning early or wait for the period to end first")
    base = build_baseline(conn, current)
    decisions = _get_json(conn, SET_DECISIONS, {})
    if not isinstance(decisions, dict):
        decisions = {}
    base["decisions"] = decisions
    base["accepted"] = sorted(k for k, v in decisions.items()
                              if isinstance(v, dict) and v.get("decision") == "accept")
    _put_json(conn, SET_BASELINE, base)
    _put(conn, SET_MODE, MODE_PRODUCTION)
    _put(conn, SET_CHANGED_BY, actor or "system")
    _put(conn, SET_PRODUCTION_START, _iso(current))
    _put(conn, SET_WATERMARK, str(_max_event_id(conn)))
    conn.commit()
    _audit(conn, actor, "learning.production_started", "site", {
        "from": MODE_LEARNING, "to": MODE_PRODUCTION,
        "counts": base["counts"], "accepted": len(base["accepted"]), "days": st["days"],
    }, ip)
    return base


def review(conn, now: float | None = None) -> dict:
    """State, baseline and review rows for the learning page."""
    current = _now(now)
    st = state(conn, current)
    if st["mode"] == MODE_PRODUCTION:
        stored = _get_json(conn, SET_BASELINE, {})
        base = stored if isinstance(stored, dict) and stored else build_baseline(conn, current)
    else:
        base = build_baseline(conn, current)
    decisions = _get_json(conn, SET_DECISIONS, {})
    if not isinstance(decisions, dict):
        decisions = {}
    marks = learned_keys(conn)
    rows = []
    for item in base.get("review") or []:
        row = dict(item)
        row["learned"] = row.get("key") in marks or bool(row.get("learned"))
        decision = decisions.get(row.get("key")) if isinstance(decisions, dict) else None
        if isinstance(decision, dict):
            row["decision"] = str(decision.get("decision") or "")
            row["reason"] = str(decision.get("reason") or "")
        else:
            row["decision"] = ""
            row["reason"] = ""
        rows.append(row)
    base = dict(base)
    base["review"] = rows
    return {"state": st, "baseline": base, "findings": rows,
            "counts": base.get("counts") or {}, "mode": st["mode"]}


# ---------------------------------------------------------------- tick

# A request refused only for its timestamp is a clock out of sync, as after a
# laptop wakes from sleep. It stays refused and shows as the sensor's last
# error, but it is not a key failure or tamper and raises no alert.
_KEY_ERRORS = (
    "bad signature", "bad timestamp", "bad nonce", "nonce reused",
    "is not on the allow list",
)


def _alert(conn, kind: str, severity: str, target: str, title: str,
           finding_id: int | None = None, delivery: str | None = None) -> bool:
    from . import alerts as alerts_mod

    alert_id = alerts_mod.record_alert(
        conn, kind=kind, severity=severity, target=target, title=title,
        finding_id=finding_id, delivery=delivery)
    return alert_id is not None


def _check_audit_alarm(conn, notify: bool) -> bool:
    broken = audit_mod.verify(conn)
    if broken is None:
        if _get(conn, SET_AUDIT_ALARM):
            conn.execute("DELETE FROM settings WHERE key=?", (SET_AUDIT_ALARM,))
        return False
    marker = str(broken)
    if _get(conn, SET_AUDIT_ALARM) == marker:
        return False
    _put(conn, SET_AUDIT_ALARM, marker)
    if not notify:
        return False
    return _alert(conn, "audit.chain", "high", "audit_log",
                  f"Audit log hash chain is broken at row {broken}")


def _check_sensor_alarms(conn, notify: bool) -> bool:
    alarms = _get_json(conn, SET_SENSOR_ALARM, {})
    if not isinstance(alarms, dict):
        alarms = {}
    changed = False
    wrote = False
    rows = conn.execute(
        "SELECT id, name, last_error, last_error_at FROM sensors "
        "WHERE last_error IS NOT NULL AND last_error_at IS NOT NULL"
    ).fetchall()
    for row in rows:
        reason = str(row["last_error"] or "")
        if not any(part in reason for part in _KEY_ERRORS):
            continue
        stamp = str(row["last_error_at"] or "")
        key = str(row["id"])
        if alarms.get(key) == stamp:
            continue
        alarms[key] = stamp
        changed = True
        if notify:
            wrote = _alert(conn, "sensor.health", "high", str(row["name"]),
                           f"Sensor key failure or tamper: {reason[:160]}") or wrote
    if changed:
        _put_json(conn, SET_SENSOR_ALARM, alarms)
    return wrote


def _mem_from_base(base: dict) -> dict:
    return {
        "hosts": set(base.get("hosts") or []),
        "services": set(base.get("services") or []),
        "versions": dict(base.get("versions") or {}),
        # A baseline stored before 2026-12-21 holds raw lines with PIDs.
        "listeners": {str(k): set(map(listener_identity, v or []))
                      for k, v in (base.get("listeners") or {}).items()},
        "processes": {str(k): set(map(process_identity, v or []))
                      for k, v in (base.get("processes") or {}).items()},
        "pairs": set(base.get("pairs") or []),
        "agent_files": dict(base.get("agent_files") or {}),
        "macs": dict(base.get("macs") or {}),
        "findings": dict(base.get("findings") or {}),
    }


def _base_from_mem(base: dict, mem: dict) -> dict:
    out = dict(base)
    out["hosts"] = sorted(mem["hosts"])
    out["services"] = sorted(mem["services"])
    out["versions"] = dict(sorted(mem["versions"].items()))
    out["listeners"] = {k: sorted(v) for k, v in sorted(mem["listeners"].items())}
    out["processes"] = {k: sorted(v) for k, v in sorted(mem["processes"].items())}
    out["pairs"] = sorted(mem["pairs"])
    out["macs"] = dict(sorted(mem["macs"].items()))
    out["agent_files"] = dict(sorted(mem["agent_files"].items()))
    out["findings"] = mem["findings"]
    return out


def _version_change(conn, mem: dict, kind: str, target: str, before: str, after: str,
                    notify: bool, handled: set[str]) -> bool:
    from . import findings as findings_mod

    host, port = _host_port(target)
    prefix = f"{host}:{port}:"
    matched = [k for k in mem["services"] if k.startswith(prefix)]
    changed = False
    for key in matched:
        old = str(mem["versions"].get(key) or "")
        if after and old and old != after:
            # The stored baseline already differs from both sides; treat the
            # new value as the change so one event yields one alert.
            mem["versions"][key] = after
            changed = True
        elif after and not old:
            mem["versions"][key] = after  # a version first learned is not a change
    if not matched and after and before != after:
        changed = True
    handled.add(findings_mod.key_for(kind, target, "service-changed"))
    handled.add(findings_mod.key_for(kind, target, "ai-version"))
    if changed and notify:
        return _alert(conn, kind, "medium", f"{host}:{port}" if port else target,
                      f"Version changed on {host}:{port}: {before or 'before'} to {after}")
    return False


def _production_event(conn, mem: dict, row, handled: set[str], notify: bool) -> bool:
    from . import findings as findings_mod

    kind = str(row["kind"])
    target = str(row["target"] or "")
    data = _data(row["data"])
    sensor = str(row["sensor_name"] or "")
    code = _event_code(data)
    wrote = False
    if kind in FINDING_EVENT_KINDS and is_never_normal(kind, code, data):
        return False

    if kind == "scan.host":
        host = target.strip().lower()
        if not host:
            return False
        entries = _inventory_entries(host, data)
        moved_from = _note_mac(mem["macs"], data, host)
        if host not in mem["hosts"] and moved_from:
            # A known device with a new address. What it already ran is not
            # new; anything else falls through and alerts as a new service.
            mem["hosts"].add(host)
            for old_ip in moved_from:
                for old in [k for k in mem["services"] if k.startswith(f"{old_ip}:")]:
                    key = host + old[len(old_ip):]
                    mem["services"].add(key)
                    if old in mem["versions"]:
                        mem["versions"].setdefault(key, mem["versions"][old])
        if host not in mem["hosts"]:
            mem["hosts"].add(host)
            for key, _port, _service, version in entries:
                mem["services"].add(key)
                if version:
                    mem["versions"][key] = version
            if notify:
                wrote = _alert(conn, kind, "medium", host,
                               f"New host {host} after learning") or wrote
            return wrote
        for key, port, service, version in entries:
            if key not in mem["services"]:
                known_port = _port_known(mem, host, port)
                mem["services"].add(key)
                if version:
                    mem["versions"][key] = version
                if notify and not known_port:
                    wrote = _alert(conn, kind, "medium", f"{host}:{port}",
                                   f"New service on {host}:{port}: {service}") or wrote
            else:
                old = str(mem["versions"].get(key) or "")
                if version and old and old != version:
                    mem["versions"][key] = version
                    if notify:
                        wrote = _alert(conn, kind, "medium", f"{host}:{port}",
                                       f"Version changed on {host}:{port}: {old} to {version}") or wrote
                elif version and not old:
                    mem["versions"][key] = version
        return wrote

    if kind == "scan.diff":
        change = str(data.get("change") or "").lower()
        if change == "host-new":
            host = target.strip().lower()
            if host and host not in mem["hosts"]:
                mem["hosts"].add(host)
                if notify:
                    wrote = _alert(conn, kind, "medium", host,
                                   f"New host {host} after learning") or wrote
            handled.add(findings_mod.key_for(kind, target, "host-new"))
        elif change == "port-open":
            host, port = _host_port(target)
            service = str(data.get("service") or "unknown")[:80] or "unknown"
            key = _service_key(host, port, service)
            version = " ".join(
                x for x in (str(data.get("raw_product") or "").strip(),
                            str(data.get("raw_version") or "").strip()) if x)[:160]
            if host and service.lower() != "tcpwrapped":
                if host not in mem["hosts"]:
                    mem["hosts"].add(host)
                    mem["services"].add(key)
                    if version:
                        mem["versions"][key] = version
                    if notify:
                        wrote = _alert(conn, kind, "medium", host,
                                       f"New host {host} after learning") or wrote
                elif key not in mem["services"]:
                    known_port = _port_known(mem, host, port)
                    mem["services"].add(key)
                    if version:
                        mem["versions"][key] = version
                    if notify and not known_port:
                        wrote = _alert(conn, kind, "medium", f"{host}:{port}",
                                       f"New service on {host}:{port}: {service}") or wrote
                elif version:
                    old = str(mem["versions"].get(key) or "")
                    if old and old != version:
                        mem["versions"][key] = version
                        if notify:
                            wrote = _alert(conn, kind, "medium", f"{host}:{port}",
                                           f"Version changed on {host}:{port}: {old} to {version}") or wrote
            handled.add(findings_mod.key_for(kind, target, str(data.get("finding") or "port-open")))
        elif change == "service-changed":
            before = str(data.get("raw_before") or "").strip()[:160]
            after = str(data.get("raw_after") or "").strip()[:160]
            if after:
                wrote = _version_change(conn, mem, kind, target, before, after, notify, handled) or wrote
        elif change == "ai-version":
            before = str(data.get("raw_before") or "").strip()[:160]
            after = str(data.get("raw_after") or "").strip()[:160]
            if after:
                wrote = _version_change(conn, mem, kind, target, before, after, notify, handled) or wrote
        return wrote

    if kind == "ai.exposure":
        service = str(data.get("service") or "unknown")[:80] or "unknown"
        host, port = _host_port(target)
        key = _service_key(host, port, service)
        raw_version = str(data.get("raw_version") or "").strip()
        version = " ".join(x for x in (service, raw_version) if x)[:160]
        if host and host not in mem["hosts"]:
            mem["hosts"].add(host)
            mem["services"].add(key)
            if version:
                mem["versions"][key] = version
            if notify:
                wrote = _alert(conn, kind, "medium", host,
                               f"New host {host} after learning") or wrote
        elif host and key not in mem["services"]:
            mem["services"].add(key)
            if version:
                mem["versions"][key] = version
            if notify:
                wrote = _alert(conn, kind, "medium", target,
                               f"New service on {target}: {service}") or wrote
        elif key in mem["services"] and version:
            old = str(mem["versions"].get(key) or "")
            if old and old != version:
                mem["versions"][key] = version
                if notify:
                    wrote = _alert(conn, kind, "medium", target,
                                   f"Version changed on {target}: {old} to {version}") or wrote
            elif not old:
                mem["versions"][key] = version
        finding_code = str(data.get("finding") or "")
        if finding_code:
            handled.add(findings_mod.key_for(kind, target, finding_code))
        return wrote

    if kind == "host.inventory":
        if not sensor:
            return False
        known_l = mem["listeners"].setdefault(sensor, set())
        new_l = [line for line in dict.fromkeys(
            map(listener_identity, _lines(data.get("raw_listeners")))) if line not in known_l]
        if new_l:
            known_l.update(new_l)
            if notify:
                wrote = _alert(conn, kind, "medium", sensor,
                               f"New listener on {sensor}: {new_l[0][:120]}{_more(new_l)}") or wrote
        known_p = mem["processes"].setdefault(sensor, set())
        new_p = [line for line in dict.fromkeys(
            map(process_identity, _lines(data.get("raw_processes")))) if line not in known_p]
        if new_p:
            known_p.update(new_p)
            if notify:
                wrote = _alert(conn, kind, "medium", sensor,
                               f"New process on {sensor}: {new_p[0][:120]}{_more(new_p)}") or wrote
        return wrote

    change = _agent_file_change(kind, data)
    if change is not None:
        path, digest = change
        files = mem["agent_files"]
        # This function owns the alert; the findings pass must not add one.
        target = findings_mod.scoped_target(kind, sensor, target)
        raw_code = str(data.get("code") or "")
        finding_key = findings_mod.key_for(kind, target, findings_mod.stable_code(kind, raw_code))
        handled.add(finding_key)
        known = digest and digest in (files.get(f"{sensor}|{path}") or {}).get("hashes", [])
        entry = _note_agent_file(files, sensor, path, digest, str(row["ts"])[:10])
        now = _now()
        # One file reached through three names is one change, not three.
        same = digest and any(
            digest in e.get("hashes", []) and now - float(e.get("alerted") or 0) < AGENT_FILE_ALERT_GAP_S
            for k, e in files.items() if k.startswith(f"{sensor}|"))
        # An agent that writes its own settings is a low event: a finding, no alert.
        severity = findings_mod._severity(row["severity"])
        if (notify and severity != "low" and not known and not same and not entry.get("routine")
                and now - float(entry.get("alerted") or 0) >= AGENT_FILE_ALERT_GAP_S):
            finding = conn.execute(
                "SELECT id FROM findings WHERE key=?",
                (finding_key,)).fetchone()
            entry["alerted"] = now
            wrote = _alert(conn, kind, "high" if severity == "high" else "medium", target,
                           str(row["summary"] or "Agent file changed"),
                           finding_id=int(finding["id"]) if finding else None) or wrote
        return wrote

    key = _pair_key(kind, target, data)
    if key:
        if key not in mem["pairs"]:
            mem["pairs"].add(key)
            if notify:
                _, _, body = key.partition(":")
                client, _, dest = body.partition("->")
                title = (f"New flow pair {client} to {dest}"
                         if key.startswith("flow:") else
                         f"New DNS name {dest} for {client}")
                wrote = _alert(conn, kind, "medium", target, title) or wrote
        return wrote

    if is_never_normal(kind, code, data):
        label = never_normal_rule(kind, code, data)
        if notify:
            wrote = _alert(conn, kind, row["severity"] if row["severity"] in ("medium", "high") else "high",
                           target, f"{label}: {row['summary'] or kind}") or wrote
    return wrote


def _production_findings(conn, mem: dict, handled: set[str], notify: bool) -> bool:
    """Triggers from the findings table: new findings and severity changes."""
    base_findings: dict = mem["findings"]
    never = never_keys(conn)
    marks = learned_keys(conn)
    wrote = False
    rank = {sev: i for i, sev in enumerate(store.SEVERITIES)}
    rows = conn.execute("SELECT * FROM findings ORDER BY id").fetchall()
    for f in rows:
        key = str(f["key"])
        sev = str(f["severity"])
        prev = base_findings.get(key)
        if not isinstance(prev, dict):
            base_findings[key] = {
                "id": int(f["id"]), "key": key, "kind": str(f["kind"]),
                "severity": sev, "target": str(f["target"]), "title": str(f["title"]),
                "state": str(f["state"]), "learned": key in marks,
            }
            if key in handled or never.get(key) or f["state"] == "suppressed":
                continue  # suppressed here: a decision for the whole address covers it
            if sev in ("medium", "high") and notify:
                wrote = _alert(conn, str(f["kind"]), sev, str(f["target"]),
                               f"New finding: {f['title']}", finding_id=int(f["id"])) or wrote
            continue
        old_sev = str(prev.get("severity") or "")
        prev["state"] = str(f["state"])
        if old_sev and old_sev != sev:
            prev["severity"] = sev
            old_rank = rank.get(old_sev, 0)
            new_rank = rank.get(sev, 0)
            alert_sev = old_sev if old_rank >= new_rank else sev
            if alert_sev in ("medium", "high") and notify:
                wrote = _alert(conn, str(f["kind"]), alert_sev, str(f["target"]),
                               f"Finding severity changed: {f['title']} ({old_sev} to {sev})",
                               finding_id=int(f["id"])) or wrote
    return wrote


def tick(conn, notify: bool = True) -> dict:
    """Fold new events into the learning state or the production baseline.

    Called at the end of findings.derive, so ingest and every admin page
    keep the state current even when nobody is looking.
    """
    st = state(conn)
    wrote = False
    wrote = _check_audit_alarm(conn, notify) or wrote
    wrote = _check_sensor_alarms(conn, notify) or wrote
    last = _get_int(conn, SET_WATERMARK, 0)
    rows = conn.execute(
        "SELECT e.id, e.ts, e.kind, e.severity, e.target, e.summary, e.data, "
        "s.name AS sensor_name FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        "WHERE e.site_id=? AND e.id>? ORDER BY e.id",
        (store.SITE_ID, last),
    ).fetchall()

    if st["mode"] == MODE_LEARNING:
        for row in rows:
            if str(row["kind"]) in FINDING_EVENT_KINDS:
                continue
            data = _data(row["data"])
            code = _event_code(data)
            label = never_normal_rule(str(row["kind"]), code, data)
            if label and notify:
                sev = row["severity"] if row["severity"] in ("medium", "high") else "high"
                wrote = _alert(conn, str(row["kind"]), sev, str(row["target"]),
                               f"{label}: {row['summary'] or row['kind']}") or wrote
        if rows:
            _put(conn, SET_WATERMARK, str(rows[-1]["id"]))
        conn.commit()
        if wrote:
            from . import outbox
            outbox.publish()
        return {"mode": MODE_LEARNING, "events": len(rows), "alerts": int(wrote)}

    base = _get_json(conn, SET_BASELINE, {})
    if not isinstance(base, dict) or not base:
        base = {"hosts": [], "services": [], "versions": {}, "listeners": {},
                "processes": {}, "pairs": [], "counts": {}, "findings": {}, "review": []}
    mem = _mem_from_base(base)
    handled: set[str] = set()
    for row in rows:
        wrote = _production_event(conn, mem, row, handled, notify) or wrote
    wrote = _production_findings(conn, mem, handled, notify) or wrote
    _put_json(conn, SET_BASELINE, _base_from_mem(base, mem))
    if rows:
        _put(conn, SET_WATERMARK, str(rows[-1]["id"]))
    conn.commit()
    if wrote:
        from . import outbox
        outbox.publish()
    return {"mode": MODE_PRODUCTION, "events": len(rows), "alerts": int(wrote)}
