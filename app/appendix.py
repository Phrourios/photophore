"""One finding as Markdown, for a ticket or the appendix of a report.

Titles, targets and event summaries can hold text from an attacker. Each one
goes through the escapes of app/cases.py and sits on a line that starts with
our own label, so it cannot start a heading, a list or a fence.
"""
from __future__ import annotations

import hashlib
import json

from . import decisions, engagements, findings, learning
from .cases import _md_code, _md_text
from .version import VERSION

# The stored columns that the hash covers. The row id is left out: it is this
# database's own number. The sensor name joins the event to its sender.
HASHED = ("event_id", "sensor", "ts", "received_at", "kind", "severity", "target", "summary", "data")
MAX_ITEMS = 200
_BIDI = dict.fromkeys([*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x2028, 0x2029, *range(0x80, 0xA0)], " ")


def _text(value) -> str:
    return _md_text(str(value or "").translate(_BIDI)).strip() or "none"


def _code(value) -> str:
    # An empty code span is two backticks, which opens a span of its own.
    text = str(value or "").translate(_BIDI).strip()
    return _md_code(text) if text else "none"


def event_sha256(event) -> str:
    """SHA-256 of one stored event: the HASHED columns as JSON, keys sorted,
    no spaces, UTF-8. `data` is the stored text and not a parsed value."""
    doc = {name: event[name] for name in HASHED}
    return hashlib.sha256(json.dumps(
        doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "surrogatepass")).hexdigest()


def _decision_lines(f: dict) -> list[str]:
    d = f["decision"]
    if d is None:
        lines = ["- Decision: none"]
        if f["decision_note"]:
            lines.append(f"- Note: {_text(f['decision_note'])}")
        elif f["state"] == findings.STATE_SUPPRESSED:
            lines.append("- Note: suppressed before the hub asked for a reason")
        return lines
    lines = [f"- Decision: {decisions.LABELS[d['decision']]}", f"- Reason: {_text(d['reason'])}",
             f"- Decided by: {_code(d['author'])} at {_code(d['created_at'])}",
             f"- Ends: {_code(d['expires_at']) if d['expires_at'] else 'no end date'}"]
    if d["source"] != "console":
        lines.append(f"- Proposed by ledger: {_text(d['source'])}")
    if d["scope"]:
        lines.append(f"- Covers the address: {_code(d['scope'])}")
    return lines


def markdown(conn, finding_pk: int) -> str:
    """The appendix of one finding. Raises LookupError when there is none."""
    row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_pk,)).fetchone()
    if row is None:
        raise LookupError("no such finding")
    f = findings.decorate(conn, [dict(row)])[0]
    engagements.annotate(conn, [f])
    lines = [
        f"# Finding {f['id']}: {_text(f['title'])}", "",
        f"- Target: {_code(f['target'])}", f"- Kind: {_code(f['kind'])}",
        f"- Severity: {f['severity']}", f"- State: {f['state']}",
        f"- Confidence: {f['confidence']}", f"- Coverage: {f['coverage']}",
        f"- First seen: {_code(f['first_seen'])}", f"- Last seen: {_code(f['last_seen'])}",
        f"- Finding key: {_code(f['key'])}",
        f"- Exported: {_code(learning._iso(learning._now()))} by Photophore {VERSION}",
        "", "## Fix", "", f"- {_text(f['fix'])}", "", "## Decision", "", *_decision_lines(f)]
    if f["engagements"]:
        lines += ["", "## Authorised tests", ""]
        lines += [f"- {_text(e['title'])} ({_code(e['slug'])}): "
                  f"{'first seen during the test' if e['opened'] else 'seen before the test and again during it'}"
                  for e in f["engagements"]]
    if len(f["members"]) > 1:
        lines += ["", "## Items", ""]
        lines += [f"- {_code(m['id'])} {m['severity']}: {_text(m['label'])}; fixed in {_code(m['fixed'])}"
                  for m in f["members"][:MAX_ITEMS]]
        if len(f["members"]) > MAX_ITEMS:
            lines.append(f"- {len(f['members']) - MAX_ITEMS} more are not listed")
    lines += ["", "## Evidence", "",
              "Each SHA-256 covers the stored event as JSON with sorted keys and no spaces: "
              + ", ".join(f"`{name}`" for name in HASHED) + ".", ""]
    found = conn.execute(
        "SELECT e.*, s.name AS sensor FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        "WHERE e.id IN (SELECT value FROM json_each(?)) ORDER BY e.ts, e.id",
        (json.dumps(f["evidence"]),)).fetchall()
    for e in found:
        lines += [f"- {_code(e['ts'])} {_code(e['kind'])} {e['severity']} from sensor {_code(e['sensor'])}",
                  f"  - Event: {_code(e['event_id'])} (hub event {e['id']})",
                  f"  - Summary: {_text(e['summary'])}",
                  f"  - SHA-256: {_code(event_sha256(e))}"]
    if not found:
        lines.append("- No evidence event is stored.")
    gone = len(set(f["evidence"]) - {e["id"] for e in found})
    if gone:
        lines.append(f"- {gone} older event{'' if gone == 1 else 's'} passed the retention window "
                     "and cannot be shown.")
    if len(f["evidence"]) >= findings.MAX_EVIDENCE:
        lines.append(f"- The hub keeps the last {findings.MAX_EVIDENCE} events of a finding. Older ones can exist.")
    return "\n".join(lines) + "\n"
