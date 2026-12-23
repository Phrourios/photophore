"""Cases: open, investigating, contained and closed investigations.

A case holds tagged entity ids (finding, event, alert, asset, sensor, case),
notes, and a deterministic timeline built from its items and their related
events. State changes follow one small state machine and every change is
written to the audit log.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from typing import Any

from . import audit, entities
from . import platform_store as store

STATES = ("open", "investigating", "contained", "closed")
STATE_OPEN = "open"
STATE_INVESTIGATING = "investigating"
STATE_CONTAINED = "contained"
STATE_CLOSED = "closed"

# Forward moves plus reopening a closed case. Any other move is refused.
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "open": ("investigating", "contained", "closed"),
    "investigating": ("contained", "closed"),
    "contained": ("closed",),
    "closed": ("open",),
}

MAX_TITLE = 200
MAX_NOTE = 4000
MAX_ITEM_NOTE = 1000
MAX_RELATED_EVENTS = 500

_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\b"
)
# File suffixes that look like a top-level domain but are not a network name.
_FILE_SUFFIXES = {
    "bin", "cfg", "conf", "crt", "css", "csv", "db", "env", "exe", "gguf", "gz",
    "html", "jpg", "jpeg", "js", "json", "key", "list", "log", "md", "onnx", "pem",
    "png", "py", "safetensors", "sh", "so", "sqlite", "svg", "tar", "tsv", "txt",
    "xml", "yaml", "yml", "zip",
}
# Event kinds such as pot.hit look like a domain too.
_EVENT_KINDS = frozenset(store.EVENT_KINDS + store.INTEGRATION_EVENT_KINDS + store.HUB_EVENT_KINDS)


def now_iso() -> str:
    return audit.now_iso()


def get_case(conn: sqlite3.Connection, case_id: int) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    return dict(row) if row else None


def list_cases(conn: sqlite3.Connection, state: str = "") -> list[dict[str, Any]]:
    sql = (
        "SELECT c.*, "
        "(SELECT COUNT(*) FROM case_items i WHERE i.case_id=c.id) AS item_count, "
        "(SELECT COUNT(*) FROM case_notes n WHERE n.case_id=c.id) AS note_count "
        "FROM cases c"
    )
    args: list[Any] = []
    if state in STATES:
        sql += " WHERE c.state=?"
        args.append(state)
    sql += " ORDER BY c.updated_at DESC, c.id DESC"
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


def create_case(
    conn: sqlite3.Connection, title: str, created_by: str, site_id: int = 1, ip: str = ""
) -> dict[str, Any]:
    clean = str(title or "").strip()[:MAX_TITLE]
    if not clean:
        raise ValueError("title is required")
    ts = now_iso()
    cur = conn.execute(
        "INSERT INTO cases (site_id, title, state, created_by, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?)",
        (int(site_id), clean, STATE_OPEN, created_by or "system", ts, ts),
    )
    raw_id = cur.lastrowid
    if raw_id is None:
        raise RuntimeError("case insert returned no id")
    case_id = int(raw_id)
    conn.commit()
    audit.record(
        conn, created_by or "system", "case.created", f"case:{case_id}",
        {"title": clean, "state": STATE_OPEN}, ip,
    )
    case = get_case(conn, case_id)
    if case is None:
        raise LookupError("case not found")
    return case


def set_state(
    conn: sqlite3.Connection, case_id: int, new_state: str, actor: str, ip: str = ""
) -> dict[str, Any]:
    case = get_case(conn, case_id)
    if case is None:
        raise LookupError("case not found")
    if new_state not in STATES:
        raise ValueError(f"unknown case state: {new_state}")
    old = case["state"]
    if new_state not in TRANSITIONS.get(old, ()):
        raise ValueError(f"cannot change case from {old} to {new_state}")
    ts = now_iso()
    conn.execute(
        "UPDATE cases SET state=?, updated_at=? WHERE id=?", (new_state, ts, case_id)
    )
    conn.commit()
    audit.record(
        conn, actor or "system", "case.state_changed", f"case:{case_id}",
        {"from": old, "to": new_state}, ip,
    )
    updated = get_case(conn, case_id)
    if updated is None:
        raise LookupError("case not found")
    return updated


def list_items(conn: sqlite3.Connection, case_id: int) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(
        "SELECT * FROM case_items WHERE case_id=? ORDER BY added_at, id", (case_id,)
    ).fetchall()]


def add_item(
    conn: sqlite3.Connection, case_id: int, entity_id: str,
    added_by: str, note: str = "", ip: str = "",
) -> dict[str, Any]:
    case = get_case(conn, case_id)
    if case is None:
        raise LookupError("case not found")
    text = str(entity_id or "").strip()
    if entities.resolve(conn, text) is None:
        raise ValueError("unknown entity")
    kind, pk = entities.parse_id(text)
    canonical = f"{kind}:{pk}"
    clean_note = str(note or "").strip()[:MAX_ITEM_NOTE]
    ts = now_iso()
    try:
        cur = conn.execute(
            "INSERT INTO case_items (case_id, entity_id, added_by, added_at, note) "
            "VALUES (?,?,?,?,?)",
            (case_id, canonical, added_by or "system", ts, clean_note),
        )
    except sqlite3.IntegrityError as exc:
        conn.rollback()  # the failed insert opened a transaction, which locks out every other writer
        raise ValueError("entity is already in the case") from exc
    conn.execute("UPDATE cases SET updated_at=? WHERE id=?", (ts, case_id))
    conn.commit()
    raw_item_id = cur.lastrowid
    if raw_item_id is None:
        raise RuntimeError("case item insert returned no id")
    item_id = int(raw_item_id)
    audit.record(
        conn, added_by or "system", "case.item_added", f"case:{case_id}",
        {"entity_id": canonical}, ip,
    )
    return {
        "id": item_id, "case_id": case_id, "entity_id": canonical,
        "added_by": added_by or "system", "added_at": ts, "note": clean_note,
    }


def list_notes(conn: sqlite3.Connection, case_id: int) -> list[dict[str, Any]]:
    return [dict(r) for r in conn.execute(
        "SELECT * FROM case_notes WHERE case_id=? ORDER BY ts, id", (case_id,)
    ).fetchall()]


def add_note(
    conn: sqlite3.Connection, case_id: int, author: str, body: str, ip: str = ""
) -> dict[str, Any]:
    case = get_case(conn, case_id)
    if case is None:
        raise LookupError("case not found")
    clean = str(body or "").strip()
    if not clean:
        raise ValueError("note text is required")
    clean = clean[:MAX_NOTE]
    ts = now_iso()
    cur = conn.execute(
        "INSERT INTO case_notes (case_id, author, ts, body) VALUES (?,?,?,?)",
        (case_id, author or "system", ts, clean),
    )
    raw_note_id = cur.lastrowid
    if raw_note_id is None:
        raise RuntimeError("case note insert returned no id")
    note_id = int(raw_note_id)
    conn.execute("UPDATE cases SET updated_at=? WHERE id=?", (ts, case_id))
    conn.commit()
    audit.record(
        conn, author or "system", "case.note_added", f"case:{case_id}",
        {"note_id": note_id}, ip,
    )
    return {
        "id": note_id, "case_id": case_id, "author": author or "system",
        "ts": ts, "body": clean,
    }


def _one(conn: sqlite3.Connection, table: str, pk: int) -> dict[str, Any] | None:
    sql = {
        "findings": "SELECT * FROM findings WHERE id=?",
        "events": "SELECT * FROM events WHERE id=?",
        "alerts": "SELECT * FROM alerts WHERE id=?",
        "assets": "SELECT * FROM assets WHERE id=?",
        "sensors": "SELECT * FROM sensors WHERE id=?",
    }[table]
    row = conn.execute(sql, (pk,)).fetchone()
    return dict(row) if row else None


def _event_entry(ev: dict[str, Any]) -> dict[str, Any]:
    message = f"{ev['kind']} {ev['severity']} {ev['target']}: {ev['summary']}"
    return {
        "ts": ev["ts"], "datetime": ev["ts"], "timestamp_desc": "Event time",
        "message": message, "entity_id": f"event:{ev['id']}", "kind": "event",
        "target": ev["target"],
    }


def _evidence_ids(finding: dict[str, Any]) -> list[int]:
    try:
        value = json.loads(finding.get("evidence_event_ids") or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(value, list):
        return []
    return [int(v) for v in value if isinstance(v, int) and v > 0]


def _finding_events(conn: sqlite3.Connection, finding: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for pk in _evidence_ids(finding):
        ev = _one(conn, "events", pk)
        if ev is not None:
            out.append(ev)
    return out


def timeline(conn: sqlite3.Connection, case_id: int) -> list[dict[str, Any]]:
    """Deterministic, time-ordered items and related events for one case."""
    if get_case(conn, case_id) is None:
        raise LookupError("case not found")
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(entry: dict[str, Any]) -> None:
        if entry["entity_id"] in seen:
            return
        seen.add(entry["entity_id"])
        entries.append(entry)

    for item in list_items(conn, case_id):
        entity_id = item["entity_id"]
        try:
            kind, pk = entities.parse_id(entity_id)
        except ValueError:
            add({
                "ts": item["added_at"], "datetime": item["added_at"],
                "timestamp_desc": "Item added",
                "message": f"Invalid entity id {entity_id}",
                "entity_id": entity_id, "kind": "missing", "target": "",
            })
            continue
        if kind == "event":
            ev = _one(conn, "events", pk)
            if ev is not None:
                add(_event_entry(ev))
            continue
        if kind == "finding":
            finding = _one(conn, "findings", pk)
            if finding is not None:
                add({
                    "ts": finding["first_seen"], "datetime": finding["first_seen"],
                    "timestamp_desc": "Finding first seen",
                    "message": f"{finding['severity']} {finding['title']} ({finding['target']})",
                    "entity_id": entity_id, "kind": "finding", "target": finding["target"],
                })
                for ev in _finding_events(conn, finding):
                    add(_event_entry(ev))
            continue
        if kind == "alert":
            alert = _one(conn, "alerts", pk)
            if alert is not None:
                add({
                    "ts": alert["ts"], "datetime": alert["ts"],
                    "timestamp_desc": "Alert time",
                    "message": f"{alert['severity']} {alert['title']} ({alert['target']})",
                    "entity_id": entity_id, "kind": "alert", "target": alert["target"],
                })
                if alert.get("finding_id"):
                    finding = _one(conn, "findings", int(alert["finding_id"]))
                    if finding is not None:
                        for ev in _finding_events(conn, finding):
                            add(_event_entry(ev))
            continue
        if kind == "asset":
            asset = _one(conn, "assets", pk)
            if asset is not None:
                address = asset["address"]
                add({
                    "ts": asset["first_seen"], "datetime": asset["first_seen"],
                    "timestamp_desc": "Asset first seen",
                    "message": f"Asset {address}",
                    "entity_id": entity_id, "kind": "asset", "target": address,
                })
                rows = conn.execute(
                    "SELECT * FROM events WHERE site_id=? AND (target=? OR target LIKE ?) "
                    "ORDER BY ts, id LIMIT ?",
                    (asset["site_id"], address, address + ":%", MAX_RELATED_EVENTS),
                ).fetchall()
                for row in rows:
                    add(_event_entry(dict(row)))
            continue
        if kind == "sensor":
            sensor = _one(conn, "sensors", pk)
            if sensor is not None:
                add({
                    "ts": sensor["created_at"], "datetime": sensor["created_at"],
                    "timestamp_desc": "Sensor registered",
                    "message": f"Sensor {sensor['name']} ({sensor['kind']})",
                    "entity_id": entity_id, "kind": "sensor", "target": sensor["name"],
                })
                rows = conn.execute(
                    "SELECT * FROM events WHERE sensor_pk=? ORDER BY ts, id LIMIT ?",
                    (pk, MAX_RELATED_EVENTS),
                ).fetchall()
                for row in rows:
                    add(_event_entry(dict(row)))
            continue
        if kind == "case":
            nested = get_case(conn, pk)
            if nested is not None:
                add({
                    "ts": nested["created_at"], "datetime": nested["created_at"],
                    "timestamp_desc": "Case created",
                    "message": f"Case: {nested['title']}",
                    "entity_id": entity_id, "kind": "case", "target": "",
                })
            continue
        add({
            "ts": item["added_at"], "datetime": item["added_at"],
            "timestamp_desc": "Item added",
            "message": f"Missing entity {entity_id}",
            "entity_id": entity_id, "kind": "missing", "target": "",
        })

    entries.sort(key=lambda e: (
        e["ts"] or "", e["timestamp_desc"], e["entity_id"], e["message"]
    ))
    return entries


def _entry_text(conn: sqlite3.Connection, entry: dict[str, Any]) -> str:
    parts = [entry.get("message", ""), entry.get("target", "")]
    try:
        kind, pk = entities.parse_id(entry.get("entity_id", ""))
    except ValueError:
        return " ".join(parts)
    if kind == "event":
        ev = _one(conn, "events", pk)
        if ev is not None:
            parts.extend([ev.get("summary", ""), ev.get("kind", ""), ev.get("data", "")])
    elif kind == "finding":
        row = _one(conn, "findings", pk)
        if row is not None:
            parts.extend([row.get("title", ""), row.get("target", ""), row.get("fix", "")])
    elif kind == "alert":
        row = _one(conn, "alerts", pk)
        if row is not None:
            parts.extend([row.get("title", ""), row.get("target", "")])
    elif kind == "asset":
        row = _one(conn, "assets", pk)
        if row is not None:
            parts.append(row.get("address", ""))
    return " ".join(str(p) for p in parts if p)


def extract_indicators(text: str) -> tuple[set[str], set[str]]:
    """Return (ips, domains) found in text, deterministic and validated."""
    ips: set[str] = set()
    domains: set[str] = set()
    for match in _IPV4_RE.finditer(text):
        try:
            address = ipaddress.ip_address(match.group(0))
            if not (address.is_unspecified or address.is_loopback):
                ips.add(str(address))
        except ValueError:
            pass
    for match in _IPV6_RE.finditer(text):
        try:
            address = ipaddress.ip_address(match.group(0))
            if not (address.is_unspecified or address.is_loopback):
                ips.add(str(address))
        except ValueError:
            pass
    for match in _DOMAIN_RE.finditer(text):
        value = match.group(0).strip(".").lower()
        suffix = value.rsplit(".", 1)[-1]
        if suffix in _FILE_SUFFIXES or value in _EVENT_KINDS:
            continue
        try:
            ipaddress.ip_address(value)
        except ValueError:
            domains.add(value)
    return ips, domains


def indicators(conn: sqlite3.Connection, case_id: int) -> dict[str, list[str]]:
    """IPs and domains from the case timeline, sorted."""
    entries = timeline(conn, case_id)
    corpus = "\n".join(_entry_text(conn, entry) for entry in entries)
    ips, domains = extract_indicators(corpus)
    return {"ips": sorted(ips), "domains": sorted(domains)}


def jsonl_export(conn: sqlite3.Connection, case_id: int) -> str:
    """The timeline as JSONL in Timesketch shape: message, datetime, timestamp_desc."""
    lines = []
    for entry in timeline(conn, case_id):
        lines.append(json.dumps({
            "message": entry["message"],
            "datetime": entry["ts"],
            "timestamp_desc": entry["timestamp_desc"],
        }, ensure_ascii=False))
    return "\n".join(lines) + ("\n" if lines else "")


_MD_SPECIAL = set("\\`*_{}[]()#+-.!|~")


def _md_text(value) -> str:
    """Attacker text as inert Markdown: one line, no HTML, no links or images.

    Event summaries carry banners and titles from scanned hosts. A rendered
    export must not load an image, follow a link or run HTML from them.
    """
    text = "".join(" " if (ord(c) < 32 or ord(c) == 127) else c for c in str(value))
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return "".join("\\" + c if c in _MD_SPECIAL else c for c in text)


def _md_code(value) -> str:
    """A value inside an inline code span; backticks cannot close it."""
    text = "".join(" " if ord(c) < 32 else c for c in str(value)).replace("`", "'")
    return f"`{text}`"


def markdown_export(conn: sqlite3.Connection, case_id: int) -> str:
    """The case timeline and indicator list as Markdown."""
    case = get_case(conn, case_id)
    if case is None:
        raise LookupError("case not found")
    entries = timeline(conn, case_id)
    ind = indicators(conn, case_id)
    lines = [
        f"# Case {case['id']}: {_md_text(case['title'])}",
        "",
        f"- State: {case['state']}",
        f"- Created: {_md_text(case['created_at'])} by {_md_text(case['created_by'])}",
        "",
        "## Timeline",
        "",
    ]
    if entries:
        for entry in entries:
            lines.append(
                f"- {_md_code(entry['ts'])} \\[{_md_text(entry['timestamp_desc'])}\\] "
                f"{_md_text(entry['message'])} ({_md_code(entry['entity_id'])})"
            )
    else:
        lines.append("No timeline entries.")
    lines.extend(["", "## Indicators", "", "### IPs", ""])
    lines.extend(f"- {_md_code(ip)}" for ip in ind["ips"])
    if not ind["ips"]:
        lines.append("None.")
    lines.extend(["", "### Domains", ""])
    lines.extend(f"- {_md_code(domain)}" for domain in ind["domains"])
    if not ind["domains"]:
        lines.append("None.")
    return "\n".join(lines) + "\n"
