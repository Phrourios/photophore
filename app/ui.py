"""Presentation helpers for the console templates.

Pure formatting lives here so pages and tests can share it: UTC stamps,
compact ages, truncated paths, alert titles, and human target labels for
asset rows. Nothing here talks to the network or trusts remote text.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from urllib.parse import urlencode

_ASSET_RE = re.compile(r"^asset:(\d+)$")
_GUEST_RE = re.compile(r"^Guest\s+(.+?)(?:\s+NIC\b|\s+is\s+on\b|\s+has\b|\s+on\b)")
_TITLE_NODE_RE = re.compile(r"\bNIC\b.*?\bon\s+([A-Za-z0-9_.-]+)")
_HOME_RE = re.compile(r"^/(?:home|Users)/([^/]+)(?=/|$)")


def parse_ts(value) -> datetime | None:
    """Parse an ISO 8601 timestamp or Unix epoch into an aware UTC datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def utc_stamp(value) -> str:
    """A clean UTC stamp without the T or offset: 2026-12-16 03:09:31."""
    stamp = parse_ts(value)
    if stamp is None:
        return str(value or "")
    return stamp.strftime("%Y-%m-%d %H:%M:%S")


def utc_clock_now(now: float | None = None) -> str:
    """The current UTC wall clock as HH:MM UTC."""
    stamp = datetime.fromtimestamp(now if now is not None else datetime.now(timezone.utc).timestamp(),
                                   timezone.utc)
    return stamp.strftime("%H:%M UTC")


def utc_now_iso(now: float | None = None) -> str:
    stamp = datetime.fromtimestamp(now if now is not None else datetime.now(timezone.utc).timestamp(),
                                   timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def _delta_s(value, now: float | None) -> float | None:
    if isinstance(value, (int, float)):
        stamp = float(value)
    else:
        parsed = parse_ts(value)
        if parsed is None:
            return None
        stamp = parsed.timestamp()
    current = now if now is not None else datetime.now(timezone.utc).timestamp()
    return max(0.0, current - stamp)


def age_compact(value, now: float | None = None) -> str:
    """A short relative age for tables: just now, 55m ago, 5h ago, 2d ago."""
    delta = _delta_s(value, now)
    if delta is None:
        return ""
    if delta < 60:
        return "just now"
    if delta < 3600:
        return f"{int(delta // 60)}m ago"
    if delta < 86400:
        return f"{int(delta // 3600)}h ago"
    return f"{int(delta // 86400)}d ago"


def interval_text(seconds) -> str:
    """How often a sensor reports: every 15 min, every 6 h, daily."""
    value = int(seconds or 0)
    if value >= 86400:
        days = round(value / 86400)
        return "daily" if days == 1 else f"every {days} days"
    if value >= 3600:
        return f"every {round(value / 3600)} h"
    return f"every {max(1, round(value / 60))} min"


KIND_LABELS = {
    "ai.exposure": "Exposed AI service", "ai.model_event": "Model change", "ai.request": "New model caller",
    "web.exposure": "Web exposure", "host.exposure": "Host exposure", "scan.diff": "Network change",
    "vuln.match": "Vulnerable version", "vuln.validated": "Validated vulnerability", "pot.hit": "Decoy activity",
    "hv.posture": "Hypervisor posture", "hub.tls": "Hub certificate", "hub.findings": "Hub state",
    "ext": "External finding", "hub.decisions": "Decision reminder", "git.exposure": "Git server",
    "automation.review": "Automation review",
    "model.artifact": "Model artifact",
}


def kind_label(kind) -> str:
    """A finding kind in words. An unknown kind shows as it is."""
    return KIND_LABELS.get(str(kind or ""), str(kind or ""))


def age_short(value, now: float | None = None) -> str:
    """A compact age for telemetry chips: now, 11m, 5h, 3d."""
    delta = _delta_s(value, now)
    if delta is None:
        return "never"
    if delta < 60:
        return "now"
    if delta < 3600:
        return f"{int(delta // 60)}m"
    if delta < 86400:
        return f"{int(delta // 3600)}h"
    return f"{int(delta // 86400)}d"


def short_path(value, max_len: int = 44) -> str:
    """Shorten a long filesystem path for a table cell, keeping head and tail."""
    text = str(value or "")
    if "/" not in text:
        return text
    host, sep, path = text.partition(" /")
    if sep and "/" not in host and " " not in host:  # "host-1 /home/u/CLAUDE.md"
        return f"{host} {short_path('/' + path, max_len)}"
    if "://" in text:
        if len(text) <= max_len:
            return text
        scheme, rest = text.split("://", 1)
        host, _, path = rest.partition("/")
        if path:
            segments = path.split("/")
            tail = "/".join(segments[-2:]) if len(segments) > 2 else path
            out = f"{scheme}://{host}/…/{tail}"
            if len(out) < len(text):
                return out
        return text[: max(1, max_len - 1)] + "…"
    text = _HOME_RE.sub("~", text)
    if len(text) <= max_len:
        return text
    parts = text.split("/")
    if text.startswith("/"):
        parts = ["", *parts[1:]]
    if len(parts) < 4:
        return text[: max(1, max_len - 1)] + "…"
    prefix_parts = [p for p in parts[:3] if p != ""] if not text.startswith("/") else parts[:4]
    prefix = ("/" if text.startswith("/") else "") + "/".join(p for p in prefix_parts if p)
    tail = "/".join(parts[-2:])
    out = f"{prefix}/…/{tail}" if prefix else f"…/{tail}"
    return out if len(out) < len(text) else text


def home_user(value) -> str:
    """The account name in /home/<user>/... or /Users/<user>/..., else empty."""
    match = _HOME_RE.match(str(value or ""))
    return match.group(1) if match else ""


def strip_target(title, target) -> str:
    """Drop a trailing ': <target>' from an alert title so the path is not printed twice."""
    text = str(title or "")
    target_text = str(target or "")
    if target_text:
        suffix = f": {target_text}"
        if text.endswith(suffix):
            return text[: -len(suffix)]
        if text == target_text:
            return ""
    return text


def query_url(path: str, **params) -> str:
    """Build a path plus query string, skipping empty values."""
    clean = {key: value for key, value in params.items() if value not in (None, "")}
    if not clean:
        return path
    return f"{path}?{urlencode(clean)}"


def _json_data(raw) -> dict:
    try:
        data = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def finding_targets(conn, rows) -> list:
    """Annotate finding dicts with target_label and an optional demoted target_code.

    Hypervisor findings use asset:<id> as target while the title and evidence
    name the node and guest. Resolve those once for the page so the console
    shows 'node-a / guest-a' and keeps asset:41 as secondary text.
    """
    items = list(rows)
    asset_ids: set[int] = set()
    event_ids: set[int] = set()
    for row in items:
        match = _ASSET_RE.match(str(row.get("target") or ""))
        if not match:
            continue
        asset_ids.add(int(match.group(1)))
        for event_id in row.get("evidence") or []:
            if isinstance(event_id, int):
                event_ids.add(event_id)

    addresses: dict[int, str] = {}
    if asset_ids:
        try:
            for asset in conn.execute(
                "SELECT id, address FROM assets "
                "WHERE id IN (SELECT value FROM json_each(?))",
                (json.dumps(sorted(asset_ids)),),
            ):
                addresses[int(asset["id"])] = str(asset["address"] or "")
        except Exception:
            addresses = {}

    evidence_data: dict[int, dict] = {}
    if event_ids:
        try:
            for event in conn.execute(
                "SELECT id, data FROM events "
                "WHERE id IN (SELECT value FROM json_each(?))",
                (json.dumps(sorted(event_ids)),),
            ):
                evidence_data[int(event["id"])] = _json_data(event["data"])
        except Exception:
            evidence_data = {}

    for row in items:
        target = str(row.get("target") or "")
        title = str(row.get("title") or "")
        row["target_label"] = target
        row["target_code"] = ""
        match = _ASSET_RE.match(target)
        if not match:
            continue
        asset_id = int(match.group(1))
        node = guest = ""
        for event_id in row.get("evidence") or []:
            data = evidence_data.get(event_id) if isinstance(event_id, int) else None
            if not data:
                continue
            node = str(data.get("node") or node)
            guest = str(data.get("guest") or guest)
            if node and guest:
                break
        if not guest:
            found = _GUEST_RE.match(title)
            if found:
                guest = found.group(1).strip()
        if not node:
            found = _TITLE_NODE_RE.search(title)
            if found:
                node = found.group(1).strip()
        address = addresses.get(asset_id, "")
        if node and guest:
            label = f"{node} / {guest}"
        elif guest:
            label = guest
        elif address:
            label = address
        else:
            label = target
        row["target_label"] = label
        row["target_code"] = target
    return items
