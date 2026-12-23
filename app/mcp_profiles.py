"""Server-side need-to-know profiles for the MCP server.

The profile comes from the server process (CLI flag, environment variable or
the hub setting ``mcp.profile``), never from the JSON-RPC client. Profiles:

- ``local-full``: the full typed read tools, as before.
- ``observer``: counts and statuses only. Detail rows are withheld.
- ``cloud-need-to-know``: aggregate counts and only cases marked shared.
  The cases table has no shared marker yet, so no case rows are returned
  and ``not_checked`` says so. IP addresses and hostnames are
  replaced server-side by a keyed HMAC-SHA256 pseudonym. The scheme is not
  prefix-preserving.

See docs/MCP.md for the full rules.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import sqlite3
from typing import Any

from . import tools as toolsmod

PROFILES = ("local-full", "cloud-need-to-know", "observer")
DEFAULT_PROFILE = "local-full"
PROFILE_ENV = "PHOTOPHORE_MCP_PROFILE"
PROFILE_SETTING = "mcp.profile"
PSEUDONYM_ENV = "PHOTOPHORE_MCP_PSEUDONYM_KEY"
PSEUDONYM_SETTING = "mcp.pseudonym_key"


class ProfileError(ValueError):
    """An unknown profile name or an unusable profile setting."""


def validate_profile(value: str) -> str:
    name = str(value or "").strip()
    if name not in PROFILES:
        raise ProfileError(f"unknown MCP profile {name!r}; expected one of {', '.join(PROFILES)}")
    return name


def resolve_profile(conn: sqlite3.Connection | None = None, *, explicit: str | None = None,
                    env: dict | None = None) -> str:
    """Resolve the server-side profile: CLI flag, then env, then setting."""
    if explicit is not None and str(explicit).strip():
        return validate_profile(str(explicit))
    source = os.environ if env is None else env
    raw = str(source.get(PROFILE_ENV, "")).strip()
    if raw:
        return validate_profile(raw)
    if conn is not None:
        try:
            row = conn.execute("SELECT value FROM settings WHERE key=?", (PROFILE_SETTING,)).fetchone()
        except sqlite3.Error:
            row = None
        if row is not None and str(row[0] if not hasattr(row, "keys") else row["value"]).strip():
            value = str(row[0] if not hasattr(row, "keys") else row["value"]).strip()
            return validate_profile(value)
    return DEFAULT_PROFILE


# ------------------------------------------------------------------ redaction

_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_HOSTPORT_RE = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9-]{1,62})(?=:\d{1,5}(?!\d))")
_HOSTNAME_RE = re.compile(
    r"(?<![\w.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,})(?![\w.-])")
_FILE_SUFFIXES = {"json", "db", "py", "md", "sql", "txt", "log", "yml", "yaml", "toml", "cfg", "ini",
                  "csv", "xml", "html", "css", "js", "pdf", "zip", "gz", "tar"}


def pseudonym_key(conn: sqlite3.Connection | None = None) -> bytes:
    """The server-side HMAC key. Never taken from the client.

    Order: env PHOTOPHORE_MCP_PSEUDONYM_KEY, setting mcp.pseudonym_key,
    setting server_secret (random, made on the hub's first run).

    There is no fixed fallback: with a known key, anyone could reverse a
    pseudonym by hashing every private address. No key raises, and the
    cloud profile then refuses the call.
    """
    env = os.environ.get(PSEUDONYM_ENV, "").strip()
    if env:
        return env.encode("utf-8")
    if conn is not None:
        for key in (PSEUDONYM_SETTING, "server_secret"):
            try:
                row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            except sqlite3.Error:
                row = None
            if row is not None:
                value = row[0] if not hasattr(row, "keys") else row["value"]
                if value:
                    return f"{key}:{value}".encode("utf-8")
    raise LookupError("no pseudonym key: set PHOTOPHORE_MCP_PSEUDONYM_KEY or start the hub once")


def _pseudonym(kind: str, value: str, key: bytes) -> str:
    digest = hmac.new(key, f"{kind}:{value}".encode("utf-8"), hashlib.sha256).hexdigest()[:12]
    return f"{kind}-{digest}"


def _redact_ipv4(match: re.Match, key: bytes) -> str:
    value = match.group(0)
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return value
    return _pseudonym("ip", value, key)


def _redact_ipv6(match: re.Match, key: bytes) -> str:
    value = match.group(0)
    if "::" not in value and value.count(":") < 4:
        return value
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return value
    return _pseudonym("ip", value.lower(), key)


def _redact_hostport(match: re.Match, key: bytes) -> str:
    host = match.group(1)
    if host.startswith(("ip-", "host-")):
        return host
    return _pseudonym("host", host.lower(), key)


def _redact_hostname(match: re.Match, key: bytes) -> str:
    host = match.group(1)
    if host.startswith(("ip-", "host-")):
        return host
    suffix = host.rsplit(".", 1)[-1].lower()
    if suffix in _FILE_SUFFIXES:
        return host
    return _pseudonym("host", host.lower(), key)


def redact_text(value: str, key: bytes) -> str:
    """Replace IP addresses and hostnames with keyed HMAC pseudonyms."""
    out = _IPV4_RE.sub(lambda m: _redact_ipv4(m, key), value)
    out = _IPV6_RE.sub(lambda m: _redact_ipv6(m, key), out)
    out = _HOSTPORT_RE.sub(lambda m: _redact_hostport(m, key), out)
    return _HOSTNAME_RE.sub(lambda m: _redact_hostname(m, key), out)


def redact_payload(value: Any, key: bytes) -> Any:
    if isinstance(value, str):
        return redact_text(value, key)
    if isinstance(value, list):
        return [redact_payload(item, key) for item in value]
    if isinstance(value, dict):
        # Keys too: a map keyed by host or address would leak it.
        return {redact_text(k, key) if isinstance(k, str) else k: redact_payload(v, key)
                for k, v in value.items()}
    return value


# ------------------------------------------------------------------ cases

def _cases_state(conn: sqlite3.Connection | None) -> tuple[bool, int, str | None]:
    """(table exists, shared case count, not_checked note)."""
    if conn is None:
        return False, 0, "cases were not checked: no database connection"
    try:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cases'").fetchone() is not None
    except sqlite3.Error:
        return False, 0, "cases were not checked: the schema could not be read"
    if not exists:
        return False, 0, "the cases table does not exist on this schema, so no shared cases are returned"
    try:
        columns = {str(r[1]) for r in conn.execute("PRAGMA table_info(cases)")}
    except sqlite3.Error:
        return True, 0, "shared cases could not be checked"
    if "shared" not in columns:
        return True, 0, "the cases table has no shared marker, so no shared cases are returned"
    try:
        count = int(conn.execute("SELECT COUNT(*) FROM cases WHERE shared=1").fetchone()[0])
    except sqlite3.Error:
        return True, 0, "shared cases could not be checked"
    return True, count, None


def _event_total(conn: sqlite3.Connection | None, payload: dict) -> int:
    if conn is None:
        return int(payload.get("returned") or 0)
    try:
        from . import platform_store as store
        sql = ("SELECT COUNT(*) FROM events e JOIN sensors s ON s.id=e.sensor_pk WHERE e.site_id=?")
        params: list = [store.SITE_ID]
        kind = payload.get("kind")
        since = payload.get("since")
        if kind:
            sql += " AND e.kind=?"
            params.append(kind)
        if since:
            sql += " AND e.ts>=?"
            params.append(since)
        return int(conn.execute(sql, params).fetchone()[0])
    except sqlite3.Error:
        return int(payload.get("returned") or 0)


def _base_payload(payload: dict, profile: str, extra_notes: list[str]) -> dict:
    provenance = dict(payload.get("provenance") or {})
    provenance["profile"] = profile
    notes = list(payload.get("not_checked") or [])
    notes.extend(note for note in extra_notes if note)
    return {
        "profile": profile,
        "engine": payload.get("engine"),
        "data_age_seconds": payload.get("data_age_seconds"),
        "not_checked": notes,
        "provenance": provenance,
    }


def _refuse(tool: str, profile: str, message: str, payload: dict, conn: sqlite3.Connection | None,
            extra_notes: list[str]) -> dict:
    out = _base_payload(payload, profile, [message, *extra_notes])
    out["error"] = message
    if profile == "cloud-need-to-know":
        _exists, count, note = _cases_state(conn)
        out["shared_cases"] = {"total": count, "returned": 0, "items": []}
    return out


def _aggregate(tool: str, payload: dict, conn: sqlite3.Connection | None,
               profile: str, notes: list[str]) -> dict:
    """Build a counts-and-statuses-only payload for observer or cloud."""
    out = _base_payload(payload, profile, notes)
    if tool == "list_findings":
        findings = payload.get("findings") or []
        counts = payload.get("counts")
        if not isinstance(counts, dict):
            by_severity: dict[str, int] = {}
            by_state: dict[str, int] = {}
            for item in findings if isinstance(findings, list) else []:
                if isinstance(item, dict):
                    sev = str(item.get("severity") or "unknown")
                    state = str(item.get("state") or "unknown")
                    by_severity[sev] = by_severity.get(sev, 0) + 1
                    by_state[state] = by_state.get(state, 0) + 1
            counts = {"by_severity": by_severity, "by_state": by_state}
        out.update({
            "status": payload.get("status"), "severity": payload.get("severity"),
            "total": payload.get("total"), "returned": 0, "truncated": False,
            "findings": [], "pending_events": payload.get("pending_events"), "counts": counts,
        })
    elif tool == "decision_queue":
        out.update({"total": payload.get("total"), "returned": 0, "truncated": False, "findings": [],
                    "counts": payload.get("counts"),
                    "overdue_after_hours": payload.get("overdue_after_hours")})
    elif tool == "list_sensors":
        sensors = payload.get("sensors") or []
        health = payload.get("health_counts")
        if not isinstance(health, dict):
            health = {}
            for item in sensors if isinstance(sensors, list) else []:
                if isinstance(item, dict):
                    key = str(item.get("health") or "unknown")
                    health[key] = health.get(key, 0) + 1
        out.update({"total": payload.get("total"), "returned": 0, "truncated": False,
                    "health_counts": health, "sensors": []})
    elif tool == "list_events":
        out.update({"kind": payload.get("kind"), "since": payload.get("since"),
                    "total": _event_total(conn, payload), "returned": 0, "truncated": False,
                    "events": []})
    elif tool == "inventory":
        out.update({"observed_at": payload.get("observed_at"), "total": payload.get("total"),
                    "returned": 0, "truncated": False, "hosts": []})
    elif tool == "audit_status":
        out.update({key: payload.get(key) for key in ("intact", "first_broken_id", "rows", "newest_ts")})
    elif tool == "integration_status":
        out.update({"pairs": payload.get("pairs") or [],
                    "integrations": payload.get("integrations") or {}})
    elif tool == "asset_drift":
        drift = payload.get("declared_port_drift") if isinstance(payload.get("declared_port_drift"), dict) else {}
        export = payload.get("export") if isinstance(payload.get("export"), dict) else {}
        changed = payload.get("hub_changed_since_export") if isinstance(
            payload.get("hub_changed_since_export"), dict) else {}
        obs = payload.get("repograph_observations") if isinstance(
            payload.get("repograph_observations"), dict) else {}
        added = changed.get("added") if isinstance(changed.get("added"), list) else []
        removed = changed.get("removed") if isinstance(changed.get("removed"), list) else []
        out.update({
            "declared_port_drift": {"state": drift.get("state")},
            "export": {"observed_at": export.get("observed_at"), "hosts": export.get("hosts")},
            "repograph_observations": {"targets": obs.get("targets")},
            "in_both": payload.get("in_both"),
            "observed_not_in_repograph_total": payload.get("observed_not_in_repograph_total"),
            "repograph_not_observed_total": payload.get("repograph_not_observed_total"),
            "repograph_down_total": payload.get("repograph_down_total"),
            "hub_changed_since_export": {"added_total": len(added), "removed_total": len(removed),
                                         "stale": bool(changed.get("stale"))},
            "last_sync": payload.get("last_sync"),
            "returned": 0,
        })
    elif tool == "network_advisories":
        out.update({"classification": payload.get("classification"), "total": payload.get("total"),
                    "returned": 0, "truncated": False, "advisories": [],
                    "counts": payload.get("counts"), "last_sync": payload.get("last_sync")})
    elif tool == "code_evidence":
        out.update({"level": payload.get("level"), "with_path": payload.get("with_path"),
                    "total": payload.get("total"), "returned": 0, "truncated": False,
                    "advisories": []})
    return out


def apply_profile(profile: str, tool: str, result: dict, conn: sqlite3.Connection | None = None,
                  key: bytes | None = None) -> dict:
    """Apply one server-side profile to a built tool result."""
    profile = validate_profile(profile)
    if profile == DEFAULT_PROFILE:
        return result
    payload = result.get("structuredContent") if isinstance(result, dict) else {}
    if not isinstance(payload, dict):
        payload = {"error": "the tool returned no payload"}
    if key is not None:
        hmac_key = key
    elif profile == "observer":
        hmac_key = b""  # observer returns counts only and never pseudonymizes
    else:
        try:
            hmac_key = pseudonym_key(conn)
        except LookupError as exc:
            return toolsmod.wrap_payload({"error": str(exc), "profile": profile},
                                         is_error=True, tool=tool)

    if result.get("isError"):
        out = dict(payload)
        out["profile"] = profile
        notes = list(out.get("not_checked") or [])
        if tool in toolsmod.TOOL_SPECS and "provenance" not in out:
            out["provenance"] = toolsmod.provenance_for(tool)
        if profile == "observer":
            notes.append("observer profile returns counts and statuses only; detail rows are withheld")
        else:
            _exists, shared_count, case_note = _cases_state(conn)
            if case_note:
                notes.append(case_note)
            notes.append(
                "IP addresses and hostnames are replaced by a keyed HMAC pseudonym; the scheme is not prefix-preserving")
            out["shared_cases"] = {"total": shared_count, "returned": 0, "items": []}
        out["not_checked"] = notes
        if profile == "cloud-need-to-know":
            out = redact_payload(out, hmac_key)
        return toolsmod.wrap_payload(out, is_error=True, tool=tool)

    notes: list[str] = []
    extra: dict = {}
    if profile == "observer":
        notes.append("observer profile returns counts and statuses only; detail rows are withheld")
    else:
        notes.append("cloud-need-to-know returns aggregate counts and cases marked shared only")
        _exists, shared_count, case_note = _cases_state(conn)
        if case_note:
            notes.append(case_note)
        notes.append(
            "IP addresses and hostnames are replaced by a keyed HMAC pseudonym; the scheme is not prefix-preserving")
        extra["shared_cases"] = {"total": shared_count, "returned": 0, "items": []}

    if profile == "cloud-need-to-know":
        refused = {
            "get_finding": ("get_finding is not available under cloud-need-to-know: "
                            "only shared cases can be returned"),
            "evidence_chain": ("evidence_chain is not available under cloud-need-to-know: "
                               "only shared cases can be returned"),
        }
    else:
        refused = {
            "get_finding": (f"get_finding is not available under the {profile} profile: "
                            "it returns finding detail, not counts"),
            "evidence_chain": (f"evidence_chain is not available under the {profile} profile: "
                               "it returns one evidence chain"),
        }
    if tool in refused:
        out = _refuse(tool, profile, refused[tool], payload, conn, notes)
        out.update(extra)
        if profile == "cloud-need-to-know":
            out = redact_payload(out, hmac_key)
        return toolsmod.wrap_payload(out, is_error=True, tool=tool)

    out = _aggregate(tool, payload, conn, profile, notes)
    out.update(extra)
    if profile == "cloud-need-to-know":
        out = redact_payload(out, hmac_key)
    return toolsmod.wrap_payload(out, is_error=False, tool=tool)


def profile_summary() -> str:
    """A one-line description used in the server instructions."""
    return (f"Profile {DEFAULT_PROFILE} returns full read answers. observer returns counts and statuses only. "
            "cloud-need-to-know returns aggregate counts and shared cases only, with IP addresses and "
            "hostnames replaced by a keyed HMAC pseudonym.")
