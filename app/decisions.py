"""What a person decided about a finding, and which findings still wait.

A decision is one row in finding_decisions, keyed by findings.key, so it
survives a rebuild. The decision column holds:

    reviewed      a person has seen it; it stays open and leaves the queue
    accepted      the condition is wanted or its risk is taken; suppressed
    known-device  the person knows this device; suppressed
    open          no decision is in force and the reason says why: a person
                  opened the finding again, or a decision ended

A row whose key is "asset:<address>" is a known-device decision for a whole
address. Each finding it covers also gets a row of its own with the same
reason, author and dates, so one lookup by finding key answers every question
and each finding ends or opens by itself. The rule adds a row to a later
finding of that address only when it is not high and not never-normal: "this
laptop is mine" does not say that its open port is fine.

A knowledge ledger proposes and never decides. An accepted proposal is a
normal row. Its author names the person, the ledger and the record, so the hub
can open the finding again when the record expires or is withdrawn.

queue(), get() and proposals() only read, so the MCP server can call them.
settle() writes and runs at the end of findings.derive().
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
from datetime import datetime, timezone

from . import audit, learning, outbox
from . import platform_store as store

REVIEWED = "reviewed"
ACCEPTED = "accepted"
KNOWN_DEVICE = "known-device"
OPEN = "open"
DECISIONS = (REVIEWED, ACCEPTED, KNOWN_DEVICE)
SUPPRESSING = (ACCEPTED, KNOWN_DEVICE)
LABELS = {REVIEWED: "Reviewed", ACCEPTED: "Accepted", KNOWN_DEVICE: "Known device"}
ASSET_PREFIX = "asset:"
HUB = "hub"

MAX_REASON = 500
MAX_EXPIRY_DAYS = 3650
HOUR = 3600
DAY = 86400

# A finding below medium does not wait for a person: it never alerts either.
QUEUE_SEVERITIES = ("high", "medium")
SET_HOURS = {"high": "decisions.high_hours", "medium": "decisions.medium_hours"}
DEFAULT_HOURS = {"high": 24, "medium": 7 * 24}
MAX_HOURS = 90 * 24
REMIND_EVERY = 7 * DAY
# At most one reminder a day for the whole hub. Findings cross the threshold
# one by one, and one message for each would be the storm this must prevent.
REMIND_GAP = DAY
REMINDER_KIND = "hub.decisions"

# A console user name has no space, so a person cannot pose as a ledger.
_VIA = " via ledger:"
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_HOST_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_.:-]{0,251}[a-z0-9_])?$")
_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
_ASSET_ID_RE = re.compile(r"^asset:(\d+)$")

DECLARATIONS = {"decoy": (ACCEPTED, "decoy"), "intentional": (ACCEPTED, "intentional"),
                "known_device": (KNOWN_DEVICE, "known device")}


def _text(value, limit: int) -> str:
    return " ".join(_CTRL_RE.sub(" ", str(value or "")).split())[:limit]


def _now(now: float | None = None) -> float:
    return learning._now(now)


def _epoch(value) -> float:
    return learning._parse_iso(value) or 0.0


def expiry(value) -> str:
    """A stored expiry time. A bare date is good until the end of that day.
    Text that is not a date raises: it must not turn into "no end"."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            text += "T23:59:59"
        stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return learning._iso(stamp.timestamp())
    except (ValueError, OverflowError, OSError) as exc:
        raise ValueError("the end date is not a date") from exc


# ---------------------------------------------------------------- rows

def _rows(conn, keys: list[str] | None = None) -> dict[str, dict]:
    sql, args = "SELECT * FROM finding_decisions", ()
    if keys is not None:
        sql += " WHERE finding_key IN (SELECT value FROM json_each(?))"
        args = (json.dumps(keys),)
    try:
        return {r["finding_key"]: dict(r) for r in conn.execute(sql, args)}
    except sqlite3.OperationalError as exc:
        # An export tool can open a database that no 0.4.1 hub has started on.
        if "no such table" in str(exc):
            return {}
        raise


def _live(row: dict | None, now: float) -> bool:
    return bool(row) and row["decision"] in DECISIONS and (
        not row["expires_at"] or _epoch(row["expires_at"]) > now)


def _put(conn, key: str, decision: str, reason: str, author: str, now: float,
         expires_at: str = "") -> None:
    conn.execute(
        "INSERT INTO finding_decisions (finding_key, decision, reason, author, created_at, expires_at) "
        "VALUES (?,?,?,?,?,?) ON CONFLICT(finding_key) DO UPDATE SET decision=excluded.decision, "
        "reason=excluded.reason, author=excluded.author, created_at=excluded.created_at, "
        "expires_at=excluded.expires_at",
        (key, decision, reason, author, learning._iso(now), expires_at))


def _origin(author: str) -> tuple[str, str, str]:
    """(person, ledger, record id) from a stored author."""
    person, sep, rest = author.partition(_VIA)
    if not sep:
        return author, "", ""
    ledger, _, record = rest.rpartition("#")
    return person, ledger, record


def _same_rule(row: dict, rule: dict) -> bool:
    return row["decision"] == KNOWN_DEVICE and all(
        row[c] == rule[c] for c in ("author", "created_at", "reason"))


def _public(row: dict, rules: list[dict]) -> dict:
    person, ledger, _record = _origin(row["author"])
    scope = next((r["finding_key"][len(ASSET_PREFIX):] for r in rules if _same_rule(row, r)), "")
    return {"decision": row["decision"], "reason": row["reason"], "author": person,
            "source": ledger or "console", "created_at": row["created_at"],
            "expires_at": row["expires_at"], "scope": scope}


def _rules(rows: dict[str, dict]) -> list[dict]:
    return [r for k, r in rows.items() if k.startswith(ASSET_PREFIX)]


def _asset_rules(conn, now: float) -> list[dict]:
    try:
        rows = conn.execute("SELECT * FROM finding_decisions WHERE substr(finding_key,1,?)=? "
                            "ORDER BY finding_key", (len(ASSET_PREFIX), ASSET_PREFIX)).fetchall()
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc):
            return []
        raise
    return [dict(r) for r in rows if _live(dict(r), now)]


def get(conn, keys: list[str], now: float | None = None) -> dict[str, dict]:
    """The decision in force for each finding key. A key with none is absent."""
    current = _now(now)
    rules = _asset_rules(conn, current)
    return {k: _public(r, rules) for k, r in _rows(conn, list(keys)).items() if _live(r, current)}


def _ended_note(row: dict) -> str:
    person, ledger, _record = _origin(row["author"])
    if ledger:
        return f"Context expired: {row['reason']} (ledger {ledger}, accepted by {person})"[:MAX_REASON]
    return (f"The decision ended on {row['expires_at'][:10]}: "
            f"{LABELS.get(row['decision'], row['decision'])} by {person}. {row['reason']}")[:MAX_REASON]


# ---------------------------------------------------------------- targets

def _address(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        return text.lower().rstrip(".")


def hosts_of(conn, rows) -> dict[str, list[str]]:
    """{finding key: names of the machine it is on}, an address first.

    A host sensor's finding names the sensor, so its address comes from the
    sensor's allow list when that holds exactly one address. A target that is
    no machine name, such as free text from an extension, gives no names.
    """
    from .findings import _asset_host

    assets = {r["id"]: r["address"] for r in conn.execute("SELECT id, address FROM assets")} \
        if any(_ASSET_ID_RE.match(str(r["target"])) for r in rows) else {}
    sensors: dict[str, str] = {}
    if any(r["kind"] == "host.exposure" for r in rows):
        for s in conn.execute("SELECT name, allowed_sources FROM sensors WHERE revoked_at IS NULL"):
            try:
                nets = [ipaddress.ip_network(str(x), strict=False) for x in json.loads(s["allowed_sources"])]
            except (TypeError, ValueError):
                continue
            if len(nets) == 1 and nets[0].num_addresses == 1 and not nets[0].is_loopback:
                sensors[s["name"]] = str(nets[0].network_address)
    out = {}
    for row in rows:
        target = str(row["target"])
        asset = _ASSET_ID_RE.match(target)
        if asset:
            names = [str(assets.get(int(asset.group(1))) or "")]
        elif row["kind"] == "host.exposure":
            sensor = target.split(" ", 1)[0]
            names = [sensors.get(sensor, ""), sensor]
        else:
            names = [_asset_host(target)]
        out[row["key"]] = [n for n in map(_address, names) if _HOST_RE.match(n)]
    return out


# ---------------------------------------------------------------- queue

def hours(conn) -> dict[str, int]:
    """After how many hours a waiting finding is overdue, by severity."""
    out = {}
    for sev, key in SET_HOURS.items():
        value = learning._get_int(conn, key, DEFAULT_HOURS[sev])
        out[sev] = value if 1 <= value <= MAX_HOURS else DEFAULT_HOURS[sev]
    return out


def address_rules(conn, now: float | None = None) -> list[dict]:
    """The decisions in force for a whole address, for the page."""
    current = _now(now)
    out = []
    for rule in _asset_rules(conn, current):
        count = conn.execute("SELECT COUNT(*) FROM finding_decisions WHERE decision=? AND author=? "
                             "AND created_at=? AND reason=? AND finding_key<>?",
                             (KNOWN_DEVICE, rule["author"], rule["created_at"], rule["reason"],
                              rule["finding_key"])).fetchone()[0]
        out.append(dict(_public(rule, []), address=rule["finding_key"][len(ASSET_PREFIX):], findings=count))
    return out


def set_hours(conn, high: int, medium: int, author: str, ip: str = "") -> None:
    for value in (high, medium):
        if not 1 <= int(value) <= MAX_HOURS:
            raise ValueError(f"hours must be from 1 to {MAX_HOURS}")
    learning._put(conn, SET_HOURS["high"], str(int(high)))
    learning._put(conn, SET_HOURS["medium"], str(int(medium)))
    audit.record(conn, author, "decisions.hours_changed", "decisions",
                 {"high": int(high), "medium": int(medium)}, ip)


def queue(conn, now: float | None = None) -> list[dict]:
    """Open medium and high findings with no decision, high first, then the
    longest wait. A finding that opened again waits from that moment."""
    current = _now(now)
    limits = hours(conn)
    found = [dict(r) for r in conn.execute(
        "SELECT * FROM findings WHERE state='open' AND severity IN ('high','medium')")]
    rows = _rows(conn, [f["key"] for f in found])
    out = []
    for f in found:
        row = rows.get(f["key"])
        if _live(row, current):
            continue
        since = _epoch(f["first_seen"])
        note = ""
        if row is not None:
            ended = row["decision"] == OPEN
            since = max(since, _epoch(row["created_at"] if ended else row["expires_at"]))
            note = row["reason"] if ended else _ended_note(row)
        age = max(0.0, current - since) / HOUR
        f.update(waiting_since=learning._iso(since), age_hours=round(age, 1), decision_note=note,
                 overdue=age >= limits[f["severity"]])
        out.append(f)
    out.sort(key=lambda f: (QUEUE_SEVERITIES.index(f["severity"]), -f["age_hours"], f["id"]))
    return out


def annotate(conn, rows: list[dict], now: float | None = None) -> list[dict]:
    """Add `decision` (in force, or None) and `decision_note` to finding dicts."""
    current = _now(now)
    keys = [r["key"] for r in rows]
    stored, live = _rows(conn, keys), get(conn, keys, current)
    for row in rows:
        saved = stored.get(row["key"])
        row["decision"] = live.get(row["key"])
        row["decision_note"] = "" if saved is None or row["decision"] else (
            saved["reason"] if saved["decision"] == OPEN else _ended_note(saved))
    return rows


# ---------------------------------------------------------------- a person decides

def _state(conn, finding, state: str, now: float) -> None:
    """Change a finding's state in the caller's transaction."""
    from . import findings

    if finding["state"] == state:
        return
    conn.execute("UPDATE findings SET state=? WHERE id=?", (state, finding["id"]))
    findings._emit(conn, finding, "state", state, learning._iso(now))


def _record(conn, finding, decision: str, reason: str, author: str, now: float, expires_at: str,
            ip: str = "", actor: str = "", **detail) -> None:
    """One decision, the finding's state and the audit row, in one commit."""
    _put(conn, finding["key"], decision, reason, author, now, expires_at)
    _state(conn, finding, "suppressed" if decision in SUPPRESSING else "open", now)
    person, ledger, _record_id = _origin(author)
    if ledger:
        detail["source"] = ledger
    audit.record(conn, actor or person,
                 "finding.suppressed" if decision in SUPPRESSING else "finding.reviewed",
                 finding["key"], {"decision": decision, "reason": reason, "expires_at": expires_at, **detail}, ip)
    outbox.publish()


def _open_again(conn, finding, note: str, now: float, action: str, author: str = HUB, ip: str = "") -> None:
    _put(conn, finding["key"], OPEN, _text(note, MAX_REASON), author, now)
    if finding["state"] == "suppressed":
        _state(conn, finding, "open", now)
    audit.record(conn, "system" if author == HUB else author, action, finding["key"],
                 {"reason": _text(note, MAX_REASON)}, ip)
    outbox.publish()


def _finding(conn, finding_pk: int):
    row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_pk,)).fetchone()
    if row is None:
        raise LookupError("no such finding")
    return row


def decide(conn, finding_pk: int, decision: str, reason: str, author: str, expires_at: str = "",
           whole_address: bool = False, ip: str = "", now: float | None = None) -> dict:
    """Record a person's decision on one finding, or on its whole address.

    Raises LookupError for an unknown finding and ValueError for a decision
    that the hub refuses.
    """
    current = _now(now)
    finding = _finding(conn, finding_pk)
    clean = _text(reason, MAX_REASON)
    if decision not in DECISIONS:
        raise ValueError("choose reviewed, accepted or known device")
    if not clean:
        raise ValueError("a decision needs a reason")
    if finding["state"] == "resolved":
        raise ValueError("this finding is resolved, so it needs no decision")
    end = expiry(expires_at)
    if end and _epoch(end) <= current:
        raise ValueError("the end date is in the past")
    if not whole_address:
        _record(conn, finding, decision, clean, author, current, end, ip)
        return {"covered": 1, "address": ""}
    if decision != KNOWN_DEVICE:
        raise ValueError("only known device can cover a whole address")
    names = hosts_of(conn, [finding])[finding["key"]]
    if not names:
        raise ValueError("this finding names no address")
    address = names[0]
    found = conn.execute("SELECT * FROM findings WHERE state='open' OR id=? ORDER BY id", (finding_pk,)).fetchall()
    where = hosts_of(conn, found)
    covered = [f for f in found if address in where[f["key"]]]
    _put(conn, ASSET_PREFIX + address, KNOWN_DEVICE, clean, author, current, end)
    audit.record(conn, author, "address.known_device", ASSET_PREFIX + address,
                 {"reason": clean, "expires_at": end, "findings": len(covered)}, ip)
    for f in covered:
        _record(conn, f, KNOWN_DEVICE, clean, author, current, end, ip, address=address)
    return {"covered": len(covered), "address": address}


def end_address(conn, address: str, author: str, ip: str = "", now: float | None = None) -> int:
    """End the decision for an address and open the findings it covered."""
    current = _now(now)
    key = ASSET_PREFIX + address
    rule = conn.execute("SELECT * FROM finding_decisions WHERE finding_key=?", (key,)).fetchone()
    if rule is None:
        raise LookupError("no decision for this address")
    conn.execute("DELETE FROM finding_decisions WHERE finding_key=?", (key,))
    audit.record(conn, author, "address.decision_ended", key, {"reason": rule["reason"]}, ip)
    count = 0
    for f in conn.execute("SELECT * FROM findings WHERE key IN (SELECT finding_key FROM finding_decisions "
                          "WHERE decision=? AND author=? AND created_at=? AND reason=?)",
                          (KNOWN_DEVICE, rule["author"], rule["created_at"], rule["reason"])).fetchall():
        _open_again(conn, f, f"{author} ended the known device decision for {address}.", current,
                    "finding.decision_ended", author, ip)
        count += 1
    return count


def release(conn, finding_key: str, author: str, now: float | None = None) -> None:
    """A person opened the finding again. The row stays, so an address
    decision does not suppress it a moment later."""
    _put(conn, finding_key, OPEN, f"{author} opened this finding again.", author, _now(now))
    conn.commit()


def forget(conn, finding_key: str) -> None:
    """A person resolved the finding: no earlier decision applies if it returns."""
    conn.execute("DELETE FROM finding_decisions WHERE finding_key=?", (finding_key,))
    conn.commit()


def note(conn, finding_key: str, decision: str, reason: str, author: str, now: float) -> None:
    """Store a decision that another page made and audited (the learning review)."""
    _put(conn, finding_key, decision, _text(reason, MAX_REASON), author or "system", now)


def move(conn, old_key: str, new_key: str) -> None:
    """A rule change gave a suppressed finding a new key. When several merge
    into one, the decision that ends first stays. The caller commits."""
    rows = _rows(conn, [old_key, new_key])
    old, new = rows.get(old_key), rows.get(new_key)
    if old is None or old_key == new_key:
        return
    if new is None or (old["expires_at"] and (not new["expires_at"] or old["expires_at"] < new["expires_at"])):
        conn.execute("DELETE FROM finding_decisions WHERE finding_key=?", (new_key,))
        conn.execute("UPDATE finding_decisions SET finding_key=? WHERE finding_key=?", (new_key, old_key))
    else:
        conn.execute("DELETE FROM finding_decisions WHERE finding_key=?", (old_key,))


# ---------------------------------------------------------------- ledger proposals

def ledger_records(conn) -> list[dict] | None:
    """The context records of every ledger, or None when they were not read.
    None is not an empty list: a failed read withdraws nothing."""
    try:
        from . import intel
    except ImportError:
        return None
    try:
        return intel.context_records(conn)
    except (OSError, ValueError):
        return None


def unread_ledgers() -> set[str]:
    """Names of the ledgers that exist and were refused. "" is one whose name
    could not be read. A refused file is not a withdrawn record."""
    try:
        from . import intel
    except ImportError:
        return set()
    return {str(led["source"]) for led in intel.status()["ledgers"] if led["state"] == "refused"}


def _digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16]


def _context(record) -> dict | None:
    """A record in the form this module uses, or None when it cannot propose."""
    if not isinstance(record, dict) or record.get("declaration") not in DECLARATIONS:
        return None
    target = _address(_text(record.get("target"), 253))
    if re.fullmatch(r"(?:[0-9a-f]{2}-){5}[0-9a-f]{2}", target):
        target = target.replace("-", ":")
    out = {"target": target, "declaration": record["declaration"],
           "reason": _text(record.get("reason"), 300), "author": _text(record.get("author"), 80),
           "source": _text(record.get("source"), 80), "declared_at": _text(record.get("declared_at"), 40)}
    kinds = record.get("applies_to")
    if not all(out[k] for k in ("target", "reason", "author", "source")) or \
            not (kinds is None or isinstance(kinds, list)):
        return None
    try:
        out["expires_at"] = expiry(record.get("expires_at"))
    except ValueError:
        return None
    out["applies_to"] = None if kinds is None else sorted({str(k) for k in kinds})
    out["expired"] = record.get("expired") is True
    # What the record is about. Its text and dates can change; a record that
    # covers something else is another record.
    out["id"] = _digest(out["source"], target, out["declaration"], out["applies_to"])
    return out


def _active(record: dict, now: float) -> bool:
    return not record["expired"] and (not record["expires_at"] or _epoch(record["expires_at"]) > now)


def proposals(conn, rows, records: list[dict] | None = None, now: float | None = None) -> dict[str, dict]:
    """{finding key: proposal} for open findings that have no decision.

    The newest record wins. `disagrees` names each other ledger that declares
    something else for the same finding.
    """
    current = _now(now)
    if records is None:
        records = ledger_records(conn) or []
    active = [r for r in map(_context, records) if r and _active(r, current)]
    rows = [r for r in rows if r["state"] == "open"]
    if not active or not rows:
        return {}
    decided = get(conn, [r["key"] for r in rows], current)
    where = hosts_of(conn, rows)
    macs: dict[str, set] = {}
    if any(_MAC_RE.match(r["target"]) for r in active):
        for host in store.current_inventory(conn):
            macs.setdefault(str(host["mac"]).lower().replace("-", ":"), set()).add(_address(host["address"]))
    by_host: dict[str, list[dict]] = {}
    for r in active:
        for name in macs.get(r["target"], ()) if _MAC_RE.match(r["target"]) else (r["target"],):
            by_host.setdefault(name, []).append(r)
    out = {}
    for row in rows:
        if row["key"] in decided:
            continue
        matches = [r for name in where[row["key"]] for r in by_host.get(name, ())
                   if r["applies_to"] is None or row["kind"] in r["applies_to"]]
        if not matches:
            continue
        best = max(matches, key=lambda r: (_epoch(r["declared_at"]), r["source"], r["id"]))
        decision, label = DECLARATIONS[best["declaration"]]
        others = sorted({f"{r['source']} says {DECLARATIONS[r['declaration']][1]}" for r in matches
                         if r["source"] != best["source"] and r["declaration"] != best["declaration"]})
        out[row["key"]] = {
            **best, "decision": decision, "label": label, "disagrees": others,
            # What the person read. The button sends it back, so a ledger that
            # changed in between cannot get another text accepted.
            "token": _digest(row["key"], best["id"], best["reason"], best["author"], best["expires_at"])}
    return out


def ledgers(conn, records: list[dict] | None = None, now: float | None = None) -> list[dict]:
    """Each ledger with the open findings its proposals cover."""
    rows = [dict(r) for r in conn.execute("SELECT * FROM findings WHERE state='open' ORDER BY id")]
    found = proposals(conn, rows, records, now)
    out: dict[str, list] = {}
    for row in rows:
        if row["key"] in found:
            out.setdefault(found[row["key"]]["source"], []).append(dict(row, proposal=found[row["key"]]))
    for items in out.values():
        items.sort(key=lambda r: -store.SEVERITIES.index(r["severity"]))
    return [{"source": source, "rows": items} for source, items in sorted(out.items())]


def accept(conn, wanted: dict[int, str], author: str, records: list[dict] | None = None,
           ip: str = "", now: float | None = None) -> dict:
    """Accept proposals: {finding id: token of the text the person read}.

    Returns the ids accepted and the ids whose proposal changed or is gone.
    """
    current = _now(now)
    rows = {r["id"]: r for r in conn.execute(
        "SELECT * FROM findings WHERE id IN (SELECT value FROM json_each(?))", (json.dumps(list(wanted)),))}
    found = proposals(conn, list(rows.values()), records, current)
    done, changed = [], []
    for finding_pk, token in wanted.items():
        row = rows.get(finding_pk)
        p = found.get(row["key"]) if row is not None else None
        if p is None or p["token"] != token:
            changed.append(finding_pk)
            continue
        reason = f"{p['label'].capitalize()}, declared by {p['author']}: {p['reason']}"
        _record(conn, row, p["decision"], reason[:MAX_REASON], f"{author}{_VIA}{p['source']}#{p['id']}",
                current, p["expires_at"], ip)
        done.append(finding_pk)
    return {"accepted": done, "changed": changed}


# ---------------------------------------------------------------- derive hooks

def snapshot(conn, now: float | None = None) -> dict[str, tuple]:
    """State, severity and members of each decided finding, before new events."""
    current = _now(now)
    keys = [k for k, r in _rows(conn).items() if _live(r, current)]
    if not keys:
        return {}
    members: dict[str, set] = {}
    for m in conn.execute("SELECT finding_key, member FROM finding_members WHERE finding_key IN "
                          "(SELECT value FROM json_each(?))", (json.dumps(keys),)):
        members.setdefault(m["finding_key"], set()).add(m["member"])
    return {f["key"]: (f["state"], f["severity"], members.get(f["key"], set())) for f in conn.execute(
        "SELECT key, state, severity FROM findings WHERE key IN (SELECT value FROM json_each(?))",
        (json.dumps(keys),))}


def supersede(conn, before: dict[str, tuple], now: float | None = None) -> list[tuple[str, str]]:
    """End each decision that new events outgrew: a person decided on what was
    there, not on a new advisory. A higher severity ends a review. It does not
    end an acceptance: that finding stays suppressed and the severity change
    alerts once, as before (learning.tick). The caller commits, so the decision
    ends together with the change. Returns (key, reason) to audit."""
    current = _now(now)
    ended = []
    for key, (state, severity, members) in before.items():
        f = conn.execute("SELECT * FROM findings WHERE key=?", (key,)).fetchone()
        if f is None or f["state"] == "resolved":
            continue
        new = [m[0] for m in conn.execute(
            "SELECT member FROM finding_members WHERE finding_key=? AND severity IN ('medium','high')", (key,))
            if m[0] not in members]
        row = _rows(conn, [key])[key]
        if row["decision"] == REVIEWED and \
                store.SEVERITIES.index(f["severity"]) > store.SEVERITIES.index(severity):
            why = f"The severity went from {severity} to {f['severity']}"
        elif new:
            why = f"New since the decision: {', '.join(sorted(new)[:3])}{' and more' if len(new) > 3 else ''}"
        elif state == "suppressed" and f["state"] == "open":
            why = "The condition changed"
        else:
            continue
        text = _text(f"{why}. The earlier decision was {LABELS[row['decision']].lower()} by "
                     f"{_origin(row['author'])[0]}: {row['reason']}", MAX_REASON)
        _put(conn, key, OPEN, text, HUB, current)
        _state(conn, f, "open", current)
        ended.append((key, text))
    return ended


def settle(conn, ended: list[tuple[str, str]] = (), records: list[dict] | None = None,
           notify: bool = True, now: float | None = None, unread: set[str] | None = None) -> dict:
    """Bring findings in line with the decisions, then remind if it is time.

    Pass `records`, and `unread` for refused ledgers, to test without a file.
    None reads the ledgers.
    """
    current = _now(now)
    for key, text in ended:
        audit.record(conn, "system", "finding.decision_ended", key, {"reason": text}, "")
    if records is None:
        records = ledger_records(conn)
        unread = unread_ledgers() if records is not None else None
    unread = unread or set()
    known = None if records is None else {r["id"]: r for r in map(_context, records) if r}
    stored = _rows(conn)
    counts = {"ended": len(ended), "suppressed": 0, "alerts": 0}

    for rule in _rules(stored):
        if not _live(rule, current):
            conn.execute("DELETE FROM finding_decisions WHERE finding_key=?", (rule["finding_key"],))
            audit.record(conn, "system", "address.decision_ended", rule["finding_key"],
                         {"reason": rule["reason"], "expires_at": rule["expires_at"]}, "")
    rows = {r["key"]: r for r in conn.execute(
        "SELECT f.* FROM findings f JOIN finding_decisions d ON d.finding_key=f.key WHERE d.decision<>?", (OPEN,))}
    for key, f in rows.items():
        row = stored.get(key)
        if row is None:
            continue
        _person, ledger, record_id = _origin(row["author"])
        text = ""
        if not _live(row, current):
            text = _ended_note(row)
        elif ledger and known is not None:
            record = known.get(record_id)
            if record is None and unread & {ledger, ""}:
                pass  # its ledger is there and was refused: not checked
            elif record is None:
                text = f"Context withdrawn: {row['reason']} (ledger {ledger})"
            elif not _active(record, current):
                text = f"Context expired: {row['reason']} (ledger {ledger})"
        if text:
            _open_again(conn, f, text, current, "finding.decision_ended")
            counts["ended"] += 1
        elif row["decision"] in SUPPRESSING and f["state"] == "open":
            # The finding closed and came back. The person decided once.
            _state(conn, f, "suppressed", current)
            audit.record(conn, "system", "finding.suppressed", key,
                         {"decision": row["decision"], "cause": "the earlier decision still applies"}, "")
            counts["suppressed"] += 1
    counts["suppressed"] += _cover_new(conn, current)
    if notify:
        counts["alerts"] = remind(conn, current)
    return counts


def _cover_new(conn, now: float) -> int:
    """Apply the address decisions to findings that opened after them."""
    rules = {r["finding_key"][len(ASSET_PREFIX):]: r for r in _asset_rules(conn, now)}
    if not rules:
        return 0
    never = learning.never_keys(conn)
    found = conn.execute("SELECT * FROM findings WHERE state='open' AND severity<>'high' AND key NOT IN "
                         "(SELECT finding_key FROM finding_decisions)").fetchall()
    where = hosts_of(conn, found)
    count = 0
    for f in found:
        rule = next((rules[n] for n in where[f["key"]] if n in rules), None)
        if rule is None or never.get(f["key"]):
            continue
        # The rule's own dates, so the row ends with the rule.
        _record(conn, f, KNOWN_DEVICE, rule["reason"], rule["author"], _epoch(rule["created_at"]),
                rule["expires_at"], actor="system", address=rule["finding_key"][len(ASSET_PREFIX):])
        count += 1
    return count


def _due(conn, now: float) -> list[dict]:
    waiting = [f for f in queue(conn, now) if f["severity"] == "high" and f["overdue"]]
    if not waiting:
        return []
    sent = {r["finding_key"]: _epoch(r["sent_at"]) for r in conn.execute("SELECT * FROM decision_reminders")}
    if sent and 0 <= now - max(sent.values()) < REMIND_GAP:
        return []
    due = [f for f in waiting if f["key"] not in sent or now - sent[f["key"]] >= REMIND_EVERY]
    # A sensor that was offline sends old events. The finding is then old when it
    # opens, and its own alert must not come with a reminder in the same second.
    told = {r["finding_id"]: _epoch(r["ts"]) for r in conn.execute(
        "SELECT finding_id, MAX(ts) AS ts FROM alerts WHERE finding_id IN (SELECT value FROM json_each(?)) "
        "GROUP BY finding_id", (json.dumps([f["id"] for f in due]),))} if due else {}
    wait = hours(conn)["high"] * HOUR
    return [f for f in due if not 0 <= now - told.get(f["id"], 0.0) < wait]


def _days(age_hours: float) -> str:
    if age_hours < 48:
        return f"{int(age_hours)} hour{'' if int(age_hours) == 1 else 's'}"
    return f"{int(age_hours // 24)} days"


def remind(conn, now: float | None = None) -> int:
    """One alert for all high findings that waited too long. Returns 0 or 1.

    Every page load and batch gets here. The check runs again under the write
    lock, so the hub and the ingest app cannot both send it.
    """
    from . import alerts

    current = _now(now)
    if not _due(conn, current):
        return 0
    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        due = _due(conn, current)
        if due:
            oldest = _days(due[0]["age_hours"])
            if len(due) == 1:
                f = due[0]
                alerts.record_alert(conn, kind=f["kind"], severity="high", target=f["target"],
                                    title=f"Waits for a decision, {oldest}: {f['title']}", finding_id=f["id"])
            else:
                alerts.record_alert(
                    conn, kind=REMINDER_KIND, severity="high", target="hub",
                    title=f"{len(due)} high findings wait for a decision. The oldest has waited {oldest}.")
            conn.executemany(
                "INSERT INTO decision_reminders (finding_key, sent_at) VALUES (?,?) "
                "ON CONFLICT(finding_key) DO UPDATE SET sent_at=excluded.sent_at",
                [(f["key"], learning._iso(current)) for f in due])
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    outbox.publish()
    return int(bool(due))
