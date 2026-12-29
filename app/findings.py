"""Findings: one row per condition a home user can act on.

`derive` reads events and upserts rows in the `findings` table. The same
problem seen again updates `last_seen`. A scan that clears it, such as a
closed port or a service that disappeared, marks it resolved. Each row
carries a plain fix sentence from the small table below.

The module is deterministic and safe to call on every admin page load. It
never deletes a row and it never changes a row the user suppressed.
"""
import hashlib
import json
import re
import sqlite3

from . import alerts, decisions, engagements, finding_groups, intel, learning, outbox, recheck
from . import platform_store as store

STATE_OPEN = "open"
STATE_RESOLVED = "resolved"
STATE_SUPPRESSED = "suppressed"
STATES = (STATE_OPEN, STATE_RESOLVED, STATE_SUPPRESSED)
SEVERITIES = store.SEVERITIES
RANK = {sev: i for i, sev in enumerate(SEVERITIES)}
# Two dimensions beside severity (critique 3.5, 2026-12-15). Both are
# derived from the finding kind in code, so no schema column is needed.
# Confidence: how sure the hub is that the condition is real.
# Coverage: how the condition was checked (direct probe or state read,
# derived from a baseline or mapping, or reported by an external tool the
# hub does not re-check).
CONFIDENCE = ("possible", "likely", "confirmed")
CONFIDENCE_RANK = {c: i for i, c in enumerate(CONFIDENCE)}
COVERAGE = ("direct", "derived", "unverified")
_CONFIDENCE_BY_KIND = {
    "ai.exposure": "confirmed",
    "web.exposure": "confirmed",
    "host.exposure": "confirmed",
    "pot.hit": "confirmed",
    "vuln.validated": "confirmed",
    "hub.tls": "confirmed",
    "hub.findings": "confirmed",
    "hv.posture": "confirmed",
    "scan.diff": "likely",
    "vuln.match": "likely",
    "ai.request": "likely",
    "ai.model_event": "likely",
    "ext": "likely",
    "git.exposure": "confirmed",
    "automation.review": "confirmed",
    "model.artifact": "confirmed",
}
_COVERAGE_BY_KIND = {
    "ai.exposure": "direct",
    "web.exposure": "direct",
    "host.exposure": "direct",
    "pot.hit": "direct",
    "vuln.validated": "direct",
    "hub.tls": "direct",
    "hub.findings": "direct",
    "hv.posture": "direct",
    "ai.request": "direct",
    "ai.model_event": "direct",
    "scan.diff": "derived",
    "vuln.match": "derived",
    "ext": "unverified",
    "git.exposure": "direct",
    "automation.review": "direct",
    "model.artifact": "direct",
}


def confidence_for(kind: str) -> str:
    """Confidence for a finding kind; possible when the kind is unknown."""
    return _CONFIDENCE_BY_KIND.get(kind, "possible")


def coverage_for(kind: str) -> str:
    """Coverage for a finding kind; unverified when the kind is unknown."""
    return _COVERAGE_BY_KIND.get(kind, "unverified")


def dimensions(kind: str) -> dict:
    """The confidence and coverage that sit beside a finding's severity."""
    return {"confidence": confidence_for(kind), "coverage": coverage_for(kind)}


def open_high_count(conn) -> int:
    """Open high-severity findings, for the sidebar badge."""
    row = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE state=? AND severity='high'", (STATE_OPEN,)
    ).fetchone()
    return int(row[0]) if row else 0


MAX_EVIDENCE = 20
MAX_TITLE = 200

# Plain fix sentences, keyed by (kind, code). A code is the scanner finding
# code, the scan change, or a short label this module makes for the kind.
FIXES = {
    ("ai.exposure", "no-auth"): "Set the service's API key and keep the port on localhost.",
    ("ai.exposure", "mcp-no-auth"): "Require authentication on the MCP endpoint, or block the port outside the host.",
    ("scan.diff", "no-auth"): "Set the service's API key and keep the port on localhost.",
    ("scan.diff", "auth-lost"): "Set the service's API key again and check who can reach the port.",
    ("scan.diff", "port-open"): "Close the port or block it with the host firewall if nothing needs it.",
    ("scan.diff", "mcp-tools-changed"): "Review the new MCP tools. If you did not approve them, remove the server or its key.",
    ("scan.diff", "mcp-rugpull"): "Review the change and re-approve only after review.",
    ("scan.diff", "mcp-tools-empty"): "Review the server; an empty list can mean a broken or hostile server.",
    ("scan.diff", "model-digest-changed"): "Re-download the model from a source you trust and compare the digest. A tag can be moved.",
    ("vuln.match", "vuln"): "Update the package to a version the advisory does not list, then restart the service.",
    ("vuln.validated", "validated"): "Review the Strix proof and fix the reported issue, then run the test again.",
    ("pot.hit", "pot-hit"): "Keep the decoy on its own network and review the captured request. Do not follow any address in it.",
    ("web.exposure", "git-exposed"): "Block /.git at the web server and remove the Git directory from the served root.",
    ("web.exposure", "env-exposed"): "Block dotfiles at the web server and keep .env outside the served root.",
    ("web.exposure", "backup-exposed"): "Remove backup and dump files from the web root and block their extensions.",
    ("web.exposure", "directory-listing"): "Disable directory listing (autoindex off) in the web server.",
    ("web.exposure", "admin-no-auth"): "Require authentication on the admin interface and restrict it to localhost.",
    ("web.exposure", "api-spec"): "Restrict the API specification to trusted networks if clients do not need it.",
    ("web.exposure", "actuator-exposed"): "Expose only /actuator/health or require authentication on actuator endpoints.",
    ("web.exposure", "django-debug"): "Set DEBUG = False and review error pages for leaked settings.",
    ("web.exposure", "phpinfo-exposed"): "Remove the phpinfo page from the web root.",
    ("web.exposure", "werkzeug-debugger"): "Turn off the Werkzeug debugger and run the app behind a production server.",
    ("web.exposure", "cors-credentials"): "Replace the reflected origin with an explicit allowlist and disable credentialed cross-origin requests.",
    ("web.exposure", "missing-hsts"): "Send Strict-Transport-Security on HTTPS responses with a 6-month max-age.",
    ("web.exposure", "missing-frame-csp"): "Send X-Frame-Options and a Content-Security-Policy with frame-ancestors on the login page.",
    ("web.exposure", "tls-expired"): "Replace the expired certificate with a valid one.",
    ("web.exposure", "tls-self-signed"): "Use a certificate from a trusted CA for clients that verify certificates.",
    ("hub.tls", "hub-cert-expiring"): "Reissue the hub certificate with scripts/photophore_ca.py before it expires, then restart the services.",
    ("hub.tls", "hub-cert-expired"): "Reissue the hub certificate now with scripts/photophore_ca.py, then restart the services.",
    ("hub.tls", "ingest-ca-missing"): "Restore ca.crt.pem beside the hub certificate from the CA directory, and copy it to every sensor.",
    ("hub.tls", "ca-expiring"): "Reissue the local CA and server certificates with scripts/photophore_ca.py before the CA expires.",
    ("hub.tls", "ca-expired"): "Reissue the local CA and server certificates now, then copy the new CA to every sensor.",
    ("hub.findings", "rules-stale"): "Open the Findings page and run Rebuild findings now, or rerun the installer, which rebuilds after a rule change.",
    ("ai.model_event", "swap-during-active"): "Check whether this caller should share the card with the other model. "
                                              "Give it its own time slot or model, or accept it as normal.",
    ("ai.model_event", "unattributed-load"): "Check the runtime's preload and warm-up settings, then who can reach its API. "
                                             "Set an API key if any local process can load a model.",
    ("ai.request", "origin-new"): "Confirm that you know this caller. If you do not, look at its unit, "
                                  "parents and arguments on the event, then set an API key on the service.",
    ("hv.posture", "nic-firewall-off"): "Set firewall=1 on the guest NIC, or move the guest to an internal-only bridge.",
    ("hv.posture", "firewall-disabled"): "Enable the datacenter or node firewall in its options.",
    ("hv.posture", "guest-on-management-bridge"): "Move the guest off the management bridge, or isolate its traffic in a separate zone.",
    ("hv.posture", "pending-security-updates"): "Install the pending security updates on the node and restart the services that need it.",
    ("hv.posture", "node-cert-expiring"): "Renew the node certificate before it expires.",
    ("hv.posture", "token-no-expiry"): "Set an expiry date on the API token, or replace it with a short-lived token.",
    ("hv.posture", "token-privsep-off"): "Enable privilege separation on the API token and remove its extra ACLs.",
    ("hv.posture", "user-no-tfa"): "Enable two-factor authentication for the account.",
    ("hv.posture", "privileged-container"): "Set security.privileged=false on the container, or move it to its own host.",
    ("hv.posture", "backup-stale"): "Run a backup for the guest and check the backup job schedule.",
    ("hv.posture", "verify-failed"): "Read the failed verify job output and run the verification again.",
    ("hv.posture", "prune-failed"): "Read the failed prune job output and run the prune again.",
    ("hv.posture", "gc-failed"): "Read the failed garbage collection output and run it again.",
    ("git.exposure", "ai-automation"): "Find out who owns this workflow or repository, which account pays for "
                                        "the model and what it may change. Accept it with that answer as the reason, "
                                        "or remove the schedule or repository.",
    ("git.exposure", "bot-account"): "Confirm the bot or machine account needs access to the repository, and "
                                      "reduce its permissions if it does not.",
    ("automation.review", "review-due"): "Set a review date after today on the Automations page, or clear the "
                                         "owner. Accept the finding with the owner and the review as the reason.",
    ("model.artifact", "model.changed"): "Compare the new hash with a trusted source and restore the approved copy, "
                                         "or approve the new artifact on the Models page if the change is expected.",
    ("model.artifact", "model.template-changed"): "Review the chat template change. Approve the artifact on the "
                                                  "Models page if expected, or restore the approved copy.",
    ("model.artifact", "model.config-changed"): "Review the model config change. Approve it on the Models page if "
                                                "expected, or restore the approved config.",
    ("model.artifact", "model.quant-changed"): "Confirm the quant and tensor count match the intended model. "
                                               "Re-download or reconvert it if not, then approve on the Models page.",
    ("model.artifact", "model.adapter-unapproved"): "Review the adapter or merge. Remove it and restore the "
                                                    "approved copy, or approve the artifact on the Models page.",
}
SERVICE_FIXES = {
    "llama-swap": "Set apiKeys in llama-swap's config and keep the port on localhost.",
    "ollama": "Set OLLAMA_HOST=127.0.0.1 and put an authenticated proxy in front of it.",
    "vllm": "Start vLLM with --api-key and bind it to localhost.",
    "open-webui": "Require sign-in for every account and keep the port on the local network.",
}
GENERIC_FIX = "Turn the service off or restrict it to localhost until you need it."


def key_for(kind: str, target: str, code: str) -> str:
    """A stable key for one kind, target and code."""
    raw = f"{kind}\x1f{target}\x1f{code}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


# The host sensor puts the new content hash in the code, so a file that a tool
# rewrites every hour opened one finding per rewrite. The hash stays in the
# event; the finding is one row per file.
_AGENT_FILE_CODE_RE = re.compile(r"^(agent-config-(?:changed|removed))-[0-9a-f]{0,64}$")


def stable_code(kind: str, code: str) -> str:
    """The code without its per-event part."""
    if kind == "host.exposure":
        match = _AGENT_FILE_CODE_RE.match(code)
        if match:
            return match.group(1)
    return code


def scoped_target(kind: str, sensor: str, target: str) -> str:
    """A host sensor reports what is true on its own host. ":::9090" on two
    hosts is two findings, so the sensor name is part of the target."""
    return f"{sensor} {target}"[:store.MAX_TARGET] if kind == "host.exposure" and sensor else target


HOST_STATE_CODES = recheck.HOST_STATE_CODES


def fix_for(kind: str, code: str, service: str = "") -> str:
    if kind == "ai.exposure" and service in SERVICE_FIXES:
        return SERVICE_FIXES[service]
    if kind == "vuln.match":
        return FIXES[("vuln.match", "vuln")]
    if kind == "vuln.validated":
        return FIXES[("vuln.validated", "validated")]
    return FIXES.get((kind, code), GENERIC_FIX)


def _data(row) -> dict:
    try:
        value = json.loads(row["data"])
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _clean(value) -> str:
    return str(value or "").strip()[:MAX_TITLE]


def _evidence(raw: str) -> list:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _emit(conn, row, action: str, state: str, ts: str) -> bool:
    finding_pk = int(row["id"])
    dims = dimensions(str(row["kind"]))
    outbox.write(conn, "finding", f"finding:{finding_pk}", {
        "finding_id": finding_pk, "action": action, "kind": row["kind"],
        "severity": row["severity"], "target": row["target"], "title": row["title"],
        "state": state, "ts": ts, **dims,
    }, ts=ts)
    return True


def _upsert(conn, kind, target, code, severity, title, fix, event_pk, ts, notify=True,
            emit=True, exposure="", suppress_once=False, exact_severity=False) -> bool:
    key = key_for(kind, target, code)
    row = conn.execute("SELECT * FROM findings WHERE key=?", (key,)).fetchone()
    wrote = False
    # A report is a check too, except for something that only happened once.
    checked = "" if recheck.rule_for(kind, code).how == recheck.DECISION else ts
    if row is None:
        try:
            cur = conn.execute(
                "INSERT INTO findings (key, kind, severity, target, title, fix, evidence_event_ids, "
                "state, first_seen, last_seen, last_checked_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (key, kind, severity, target, title, fix,
                 json.dumps([] if event_pk is None else [event_pk]),
                 STATE_OPEN, ts, ts, checked),
            )
            finding_pk = int(cur.lastrowid or 0)
            learning.note_finding(conn, key, kind, code, target, ts, exposure=exposure)
            if emit:
                wrote = _emit(conn, {"id": finding_pk, "kind": kind, "severity": severity,
                                     "target": target, "title": title}, "opened", STATE_OPEN, ts)
            if notify:
                alerts.record(conn, {
                    "id": finding_pk, "kind": kind, "target": target,
                    "code": code, "exposure": exposure,
                    "title": title, "severity": severity,
                })
            return wrote
        except sqlite3.IntegrityError:
            # Another page load inserted the same key between SELECT and INSERT.
            row = conn.execute("SELECT * FROM findings WHERE key=?", (key,)).fetchone()
            if row is None:
                raise
    ids = _evidence(row["evidence_event_ids"])
    # suppress_once: the admin accepted what was seen so far, not the next
    # change. A rebuild replays old events, which must not reopen the row.
    reopen = suppress_once and event_pk is not None and event_pk > max(ids, default=0)
    if event_pk is not None and event_pk not in ids:
        ids.append(event_pk)
    ids = ids[-MAX_EVIDENCE:]
    # An open finding never loses severity to a later quieter event: five low
    # hits do not undo one high hit. A group states its severity: the highest
    # of its members now.
    if not exact_severity and row["state"] == STATE_OPEN and RANK.get(severity, 0) < RANK.get(row["severity"], 0):
        severity = row["severity"]
    state = STATE_SUPPRESSED if row["state"] == STATE_SUPPRESSED and not reopen else STATE_OPEN
    last_seen = max(row["last_seen"], ts)
    conn.execute(
        "UPDATE findings SET severity=?, title=?, fix=?, evidence_event_ids=?, state=?, "
        f"last_seen=?, last_checked_at=MAX(last_checked_at, ?), {NOT_RESOLVED} WHERE key=?",
        (severity, title, fix, json.dumps(ids), state, last_seen, checked, key),
    )
    learning.note_finding(conn, key, kind, code, target, ts, exposure=exposure)
    if emit:
        action = "reopened" if row["state"] != STATE_OPEN and state == STATE_OPEN else "updated"
        updated = dict(row)
        updated.update(severity=severity, title=title)
        wrote = _emit(conn, updated, action, state, ts)
    if notify and row["state"] == STATE_RESOLVED and state == STATE_OPEN:
        alerts.record(conn, {
            "id": row["id"], "kind": kind, "target": target,
            "code": code, "exposure": exposure,
            "title": title, "severity": severity,
        })
    return wrote


NOT_RESOLVED = "resolved_at='', resolved_event_id=NULL, resolved_reason=''"


def _resolve_rows(conn, rows, event_pk, ts, reason, emit=True) -> bool:
    """Close open findings. `event_pk` is the event that proves it."""
    wrote = False
    for row in rows:
        if row["state"] != STATE_OPEN:
            continue
        ids = _evidence(row["evidence_event_ids"])
        if event_pk is not None and event_pk not in ids:
            ids.append(event_pk)
        conn.execute(
            "UPDATE findings SET state=?, evidence_event_ids=?, last_seen=?, resolved_at=?, "
            "resolved_event_id=?, resolved_reason=?, last_checked_at=MAX(last_checked_at, ?) WHERE id=?",
            (STATE_RESOLVED, json.dumps(ids[-MAX_EVIDENCE:]), max(row["last_seen"], ts), ts,
             event_pk, reason, ts, row["id"]),
        )
        if emit:
            wrote = _emit(conn, row, "resolved", STATE_RESOLVED, ts) or wrote
    return wrote


def upsert_state_finding(conn, kind, target, code, severity, title, fix, ts,
                         notify=True, emit=True) -> bool:
    """Open or refresh a finding the hub checks itself, with no event behind it."""
    return _upsert(conn, kind, target, code, severity, title, fix, None, ts, notify=notify, emit=emit)


def resolve_state_finding(conn, key: str, ts: str, reason: str, emit=True) -> bool:
    """Close an open state finding the hub checks itself. No event is the proof."""
    rows = conn.execute("SELECT * FROM findings WHERE key=?", (key,)).fetchall()
    return _resolve_rows(conn, rows, None, ts, reason, emit=emit)


def _resolve(conn, target, code, event_pk, ts, reason, kinds=("ai.exposure", "scan.diff"),
             emit=True) -> bool:
    keys = [key_for(kind, target, code) for kind in kinds]
    marks = ",".join("?" * len(keys))
    rows = conn.execute(f"SELECT * FROM findings WHERE key IN ({marks})", keys).fetchall()
    return _resolve_rows(conn, rows, event_pk, ts, reason, emit=emit)


def _resolve_keys(conn, closed, event_pk, ts, emit=True) -> bool:
    """Close what a state check no longer reports: (finding key, reason) pairs."""
    wrote = False
    for key, reason in closed:
        rows = conn.execute("SELECT * FROM findings WHERE key=?", (key,)).fetchall()
        wrote = _resolve_rows(conn, rows, event_pk, ts, reason, emit=emit) or wrote
    return wrote


# ---------------------------------------------------------------- grouped findings

def _member_rows(conn, key: str) -> list[dict]:
    out = []
    for r in conn.execute("SELECT * FROM finding_members WHERE finding_key=? ORDER BY member", (key,)):
        item = dict(r)
        item["detail"] = _json_dict(r["detail"])
        out.append(item)
    known = _known_aliases(conn, [m["member"] for m in out if not m["detail"].get("aliases")])
    for item in out:
        if item["member"] in known:
            item["detail"]["aliases"] = known[item["member"]]
    return out


def _known_aliases(conn, members: list[str]) -> dict[str, list[str]]:
    """{advisory id: aliases}, from another finding with the same advisory.

    A hub from before 0.4.0 stored a match without aliases. Without the CVE id
    there is nothing to look up in KEV or EPSS. An advisory has the same aliases
    on every host."""
    if not members:
        return {}
    out: dict[str, list[str]] = {}
    for r in conn.execute(
        "SELECT member, detail FROM finding_members WHERE member IN (SELECT value FROM json_each(?)) "
        "AND detail LIKE '%CVE-%'", (json.dumps(members),)):
        aliases = _json_dict(r["detail"]).get("aliases")
        if isinstance(aliases, list) and aliases:
            out.setdefault(r["member"], aliases)
    return out


def _json_dict(raw) -> dict:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def group_key(group: finding_groups.Group) -> str:
    return key_for(group.kind, group.target, group.code)


def _fold_member(conn, touched: dict, group: finding_groups.Group, severity: str, event_pk: int,
                 ts: str, clear: bool = False, reason: str = "") -> None:
    """Add, refresh or remove one member. The finding is written by _flush_groups."""
    key = group_key(group)
    entry = touched.setdefault(key, {"group": group, "new_high": 0, "new": False})
    entry.update(group=group, event_pk=event_pk, ts=ts, reason=reason, added=not clear)
    if clear:
        conn.execute("DELETE FROM finding_members WHERE finding_key=? AND member=?", (key, group.member))
        return
    known = conn.execute("SELECT first_seen FROM finding_members WHERE finding_key=? AND member=?",
                         (key, group.member)).fetchone()
    if known is None:
        entry["new"] = True
        entry["new_high"] += severity == "high"
    conn.execute(
        "INSERT INTO finding_members (finding_key, member, severity, detail, event_id, first_seen, last_seen) "
        "VALUES (?,?,?,?,?,?,?) ON CONFLICT(finding_key, member) DO UPDATE SET severity=excluded.severity, "
        "detail=excluded.detail, event_id=excluded.event_id, last_seen=MAX(last_seen, excluded.last_seen)",
        (key, group.member, severity, json.dumps(group.detail, sort_keys=True), event_pk, ts, ts))


def _flush_groups(conn, touched: dict, decoys: set, notify: bool, emit: bool,
                  kind: str = "", only: str = "") -> bool:
    """Write one finding for each group whose members changed in this batch."""
    wrote = False
    for key in [k for k, e in touched.items() if (not kind or e["group"].kind == kind)
                and (not only or k == only)]:
        entry = touched.pop(key)
        group, event_pk, ts = entry["group"], entry["event_pk"], entry["ts"]
        row = conn.execute("SELECT * FROM findings WHERE key=?", (key,)).fetchone()
        members = _member_rows(conn, key)
        if not members:
            wrote = _resolve_rows(conn, [row] if row else [], event_pk, ts, entry["reason"], emit=emit) or wrote
            continue
        decoy = group.kind == "vuln.match" and _is_decoy(decoys, group.target)
        severity, title, fix = _group_view(
            group.kind, group.target, members, str(group.detail.get("code") or group.code), decoy)
        exposure = "internet" if any(m["detail"].get("exposure") == "internet" for m in members) else ""
        wrote = _upsert(conn, group.kind, group.target, group.code, severity, _clean(title), fix[:500],
                        event_pk, ts, notify=notify, emit=emit, exposure=exposure,
                        suppress_once=entry["new"], exact_severity=True) or wrote
        now_row = conn.execute("SELECT * FROM findings WHERE key=?", (key,)).fetchone()
        # A suppressed finding keeps its newest event: a rebuild replays the older
        # ones, and they must not look like news.
        keep = {max(_evidence(row["evidence_event_ids"]), default=event_pk)} \
            if row is not None and row["state"] == STATE_SUPPRESSED else set()
        ids = sorted({m["event_id"] for m in members} | {event_pk} | keep)[-MAX_EVIDENCE:]
        conn.execute("UPDATE findings SET evidence_event_ids=? WHERE key=?", (json.dumps(ids), key))
        if row is None:
            conn.execute("UPDATE findings SET first_seen=? WHERE key=?",
                         (min(m["first_seen"] for m in members), key))
        # The finding was already open and high, so neither a new finding nor a
        # severity change tells the person about a new high advisory.
        if notify and entry["new_high"] and not decoy and row is not None \
                and row["state"] == STATE_OPEN and row["severity"] == "high" \
                and learning.mode_of(conn) == learning.MODE_PRODUCTION:
            count = entry["new_high"]
            alerts.record_alert(conn, kind=group.kind, severity="high", target=group.target,
                                title=_clean(f"{count} new high: {title}"), finding_id=int(now_row["id"]))
    return wrote


def _group_view(kind: str, target: str, members: list[dict], base_code: str, decoy: bool) -> tuple[str, str, str]:
    """(severity, title, fix) of a group now. Every path that writes a group
    calls this, so a new event, a new public file and a rebuild agree."""
    title, fix = finding_groups.describe(kind, target, members, fix_for(kind, base_code), decoy=decoy)
    severities, lead = [m["severity"] for m in members], ""
    if kind == "vuln.match" and not decoy:
        severities, lead = intel.judge_members(members)
    severity = "info" if decoy else max(severities, key=lambda s: RANK.get(s, 0))
    return severity, _clean(title)[:MAX_TITLE - len(lead)] + lead, fix


INTEL_SETTING = "findings.intel_signature"


def _refresh_intel(conn, decoys: set, notify: bool, emit: bool) -> bool:
    """Judge vulnerability findings again when the public files or a ledger changed.

    A CVE can enter KEV on a day when no sensor sends an event, so the events
    alone would leave the finding at its old severity. A finding that a person
    or a check closed stays closed."""
    intel.record_downloads(conn)
    signature = intel.signature()
    row = conn.execute("SELECT value FROM settings WHERE key=?", (INTEL_SETTING,)).fetchone()
    if row is not None and row["value"] == signature:
        return False
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (INTEL_SETTING, signature))
    wrote, ts = False, store.now_iso()
    for old in conn.execute(
        "SELECT * FROM findings WHERE kind IN ('vuln.match','vuln.validated') AND state IN (?,?)",
        (STATE_OPEN, STATE_SUPPRESSED),
    ).fetchall():
        decoy = _is_decoy(decoys, old["target"])
        members = _member_rows(conn, old["key"])
        severity, title = old["severity"], old["title"]
        if members:
            severity, title, _ = _group_view(old["kind"], old["target"], members, "vuln", decoy)
        elif not decoy and intel.kev_lists(intel.cves_in(title, old["target"])):
            severity = "high"  # one advisory without a package: its own severity is not kept, so it only goes up
        if (severity, title) == (old["severity"], old["title"]):
            continue
        conn.execute("UPDATE findings SET severity=?, title=? WHERE id=?", (severity, title, old["id"]))
        if emit:
            wrote = _emit(conn, {**dict(old), "severity": severity, "title": title},
                          "updated", old["state"], ts) or wrote
        # learning.tick tells a person about a severity change. It has nothing to
        # say when a finding that is already high enters KEV.
        news = severity == old["severity"] and intel.KEV_MARK in title and intel.KEV_MARK not in old["title"]
        if notify and news and old["state"] == STATE_OPEN and learning.mode_of(conn) == learning.MODE_PRODUCTION:
            alerts.record_alert(conn, kind=old["kind"], severity=severity, target=old["target"],
                                title=title, finding_id=int(old["id"]))
            wrote = True
    return wrote


def members_of(conn, keys: list[str]) -> dict[str, list[dict]]:
    """{finding key: members} for the page and the tools, highest severity first."""
    out: dict[str, list[dict]] = {}
    for r in conn.execute(
        "SELECT * FROM finding_members WHERE finding_key IN (SELECT value FROM json_each(?)) "
        "ORDER BY finding_key, member", (json.dumps(keys),)):
        detail = _json_dict(r["detail"])
        out.setdefault(r["finding_key"], []).append({
            "id": r["member"], "severity": r["severity"], "label": detail.get("label") or "",
            "first_seen": r["first_seen"], "fixed": detail.get("fixed") or "",
            "aliases": detail.get("aliases") or []})
    known = _known_aliases(conn, [m["id"] for rows in out.values() for m in rows if not m["aliases"]])
    for rows in out.values():
        for m in rows:
            m["aliases"] = m["aliases"] or known.get(m["id"], [])
        rows.sort(key=lambda m: -RANK.get(m["severity"], 0))
    return out


def _part(value, *names) -> dict:
    for name in names:
        value = value.get(name) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


_INTERPRETER_RE = re.compile(r"(?:python[\d.]*|node|ruby|perl|php|bash|sh)")
_SCRIPT_RE = re.compile(r"[\w.-]{1,80}\.(?:py|js|mjs|cjs|ts|rb|pl|php|sh)")


def _script_of(process: dict) -> str:
    """"needle.py" of "python3 needle.py model". "python3" names nobody."""
    argv = process.get("argv")
    if not isinstance(argv, list) or not _INTERPRETER_RE.fullmatch(str(process.get("comm") or "")):
        return ""
    for word in argv[1:6]:
        if not isinstance(word, str) or word in ("-c", "-e", "-m"):
            return ""  # what follows is code, or not a file
        if not word.startswith("-"):
            name = word.rsplit("/", 1)[-1]
            return name if _SCRIPT_RE.fullmatch(name) else ""
    return ""


def origin_name(origin: dict) -> str:
    """A caller's name for a title: unit, program and script, address or
    candidates. Never a header claim, which any local process can write."""
    process = _part(origin, "process")
    unit = str(process.get("systemd_unit") or "")
    if process:
        program = " ".join(filter(None, (_clean(process.get("comm")), _script_of(process))))
        return (_clean(unit) if unit.endswith(".service") else program) or "a process"
    if _part(origin, "remote"):
        return _clean(origin["remote"].get("addr")) or "a remote address"
    if origin.get("candidates"):
        return "one of several processes"
    return "an unknown caller"


def ai_activity_finding(kind: str, data: dict) -> tuple[str, str, str, str] | None:
    """(code, detail, severity, title) for an activity event, or None.

    `detail` joins the key, so one caller that does this every hour is one row.
    """
    origin, model = _part(data, "origin"), _part(data, "model")
    name = origin_name(origin)
    key = str(origin.get("key") or "")
    if kind == "ai.model_event":
        asked = _clean(model.get("id"))
        if data.get("op") not in ("load_started", "queued"):
            return None
        previous = _part(data, "previous")
        if previous.get("active_requests"):
            old = _clean(previous.get("model"))
            verb = "waited for" if data.get("op") == "queued" else "displaced"
            return ("swap-during-active", key or f"{asked}<{old}", "high",
                    f"{asked} {verb} {old} while {origin_name(_part(previous, 'origin'))} "
                    f"used it, called by {name}")
        if data.get("op") == "load_started" and origin.get("confidence") == "unattributed":
            return ("unattributed-load", asked, "medium", f"{asked} loaded and no caller was found")
        return None
    if key:
        asked = _clean(model.get("requested"))
        return "origin-new", f"{key}|{asked}", "low", f"First calls to {asked or 'the service'} from {name}"
    return None


def _decoy_hosts(conn) -> set:
    """Addresses of our own honeypot sensors. An advisory on a decoy is by
    design, so it must not rank as a real vulnerability."""
    import ipaddress

    hosts = set()
    for row in conn.execute(
        "SELECT allowed_sources FROM sensors WHERE kind='honeypot' AND revoked_at IS NULL"
    ):
        try:
            sources = json.loads(row["allowed_sources"])
        except (TypeError, ValueError):
            continue
        for source in sources if isinstance(sources, list) else []:
            try:
                net = ipaddress.ip_network(str(source), strict=False)
            except ValueError:
                continue
            # One address only. A range, or loopback on a one-box install, also
            # covers real services, and those must keep their severity.
            if net.num_addresses == 1 and not net.is_loopback:
                hosts.add(net)
    return hosts


def _is_decoy(hosts: set, target: str) -> bool:
    import ipaddress
    from urllib.parse import urlsplit

    host = urlsplit(target).hostname or target.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(addr in net for net in hosts if net.version == addr.version)


def _asset_host(value: str) -> str:
    """The host part of a finding target, so a URL and an address match one asset."""
    from urllib.parse import urlsplit

    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlsplit(text).hostname or "").lower()
        except ValueError:
            return ""
    if text.startswith("["):
        end = text.find("]")
        return text[1:end].lower() if end > 0 else ""
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        if port.isdigit():
            return host.lower()
    return text.lower()


def _severity(value: str) -> str:
    return value if value in SEVERITIES else "info"


WATERMARK = "findings.last_event_id"
RULES_SETTING = "findings.rules_version"
# Bump when a change in this module changes how events map to findings.
# The watermark is not replayed silently: an admin sees the banner and runs
# the rebuild, which keeps suppressions and re-derives everything else.
# 7 (2026-12-23): an ai-gone event without proof no longer closes a finding, because
# older scanners sent it for a timeout. An agent file that has its first hash again
# closes. A scan that reads another version closes an outdated service. A finding
# that another active scanner reported is no longer closed by a web check. The
# replay also fills the resolved columns.
RULES_VERSION = 7
# Event kinds derive() folds into findings. The MCP pending_events count
# reads this same tuple so it cannot drift from the query.
DERIVE_EVENT_KINDS = (
    "scan.diff", "scan.run", "ai.exposure", "web.exposure", "vuln.match", "vuln.clear", "vuln.validated",
    "pot.hit", "host.exposure", "host.inventory", "ext.finding", "ext.clear", "hub.tls",
    "hv.posture", "ai.request", "ai.model_event", "scan.host",
    "git.workflow", "git.repo", "git.commit", "git.bot",
    "model.artifact",
)
DERIVE_CHUNK = 5000  # events in memory at once: a rebuild reads the whole log
# Kinds that rank above another kind at the same severity. A validated
# external proof outranks a version-only match on the same asset.
KIND_RANK = {"vuln.validated": 1}


def _watermark(conn) -> int:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (WATERMARK,)).fetchone()
    try:
        return int(row["value"]) if row else 0
    except (TypeError, ValueError):
        return 0


def _stored_rules(conn) -> int | None:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (RULES_SETTING,)).fetchone()
    try:
        return int(row["value"]) if row else None
    except (TypeError, ValueError):
        return None


def rules_stale(conn) -> bool:
    value = _stored_rules(conn)
    return value is not None and value != RULES_VERSION


def _set_rules(conn, version: int = RULES_VERSION) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (RULES_SETTING, str(version)),
    )


def _set_watermark(conn, event_id: int) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (WATERMARK, str(event_id)),
    )


def _note_rules_stale(conn, notify: bool = True, emit: bool = True) -> None:
    """Keep one self-check finding open while stale rules pause derivation.

    A page load or ingest batch calls derive(); without this row an unattended
    hub would never mention that new events stopped folding. Rebuild clears it
    because rebuild deletes every open finding and derives again.
    """
    key = key_for("hub.findings", "hub", "rules-stale")
    row = conn.execute("SELECT id FROM findings WHERE key=?", (key,)).fetchone()
    if row is not None:
        return
    ts = store.now_iso()
    title = "Findings paused: derivation rules changed; rebuild required"
    fix = fix_for("hub.findings", "rules-stale")
    try:
        cur = conn.execute(
            "INSERT INTO findings (key, kind, severity, target, title, fix, evidence_event_ids, "
            "state, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (key, "hub.findings", "high", "hub", title, fix, "[]",
             STATE_OPEN, ts, ts),
        )
        finding_pk = int(cur.lastrowid or 0)
    except sqlite3.IntegrityError:
        conn.commit()  # nothing was added, but the insert opened a transaction: release the lock
        return
    conn.commit()
    wrote = False
    if emit:
        wrote = _emit(conn, {"id": finding_pk, "kind": "hub.findings", "severity": "high",
                             "target": "hub", "title": title}, "opened", STATE_OPEN, ts)
    if notify:
        alerts.record(conn, {
            "id": finding_pk, "kind": "hub.findings", "target": "hub",
            "code": "rules-stale", "exposure": "", "title": title, "severity": "high",
        })
    conn.commit()
    if wrote:
        outbox.publish()


def _new_events(conn, last: int):
    """The events after `last` that derive() folds, in order and in chunks.

    The body of a scan.host event stays out: it is large and rarely needed."""
    kinds = ",".join("?" * len(DERIVE_EVENT_KINDS))
    while True:
        rows = conn.execute(
            "SELECT e.id, e.kind, e.severity, e.target, e.summary, e.ts, e.sensor_pk, s.name AS sensor_name, "
            "CASE WHEN e.kind='scan.host' THEN '' ELSE e.data END AS data "
            "FROM events e JOIN sensors s ON s.id=e.sensor_pk "
            f"WHERE e.site_id=? AND e.id>? AND +e.kind IN ({kinds}) ORDER BY e.id LIMIT ?",
            (store.SITE_ID, last, *DERIVE_EVENT_KINDS, DERIVE_CHUNK),
        ).fetchall()
        yield from rows
        if len(rows) < DERIVE_CHUNK:
            return
        last = rows[-1]["id"]


def derive(conn: sqlite3.Connection, notify: bool = True, force: bool = False,
           emit: bool = True) -> dict:
    """Upsert findings from the events not seen yet. Returns counts by state.

    The watermark keeps the work small on a long-lived instance: each event is
    folded in once, and the page load stays flat as the log grows. When the
    derivation rules changed, this refuses to run until an admin rebuilds."""
    from . import certcheck

    certcheck.check(conn)
    # Settle the learning state before any upsert writes an alert. An
    # upgraded hub must start in production before the first batch is
    # classified, not after it.
    learning.state(conn)
    if _stored_rules(conn) is None:
        _set_rules(conn)
    elif rules_stale(conn) and not force:
        _note_rules_stale(conn, notify=notify, emit=emit)
        counts = {state: 0 for state in STATES}
        for r in conn.execute("SELECT state, COUNT(*) AS n FROM findings GROUP BY state"):
            counts[r["state"]] = r["n"]
        counts["stale"] = True
        return counts
    last = _watermark(conn)
    newest = 0
    decoys = _decoy_hosts(conn)
    # A rebuild replays old events, which change no decision.
    decided = {} if force else decisions.snapshot(conn)
    learned = learning.state(conn)
    production_from = learned["production_started_at"] if learned["mode"] == learning.MODE_PRODUCTION else ""
    wrote_outbox = _refresh_intel(conn, decoys, notify, emit)
    touched: dict = {}
    board = recheck.Board(conn, key_for)
    files = recheck.AgentFiles(conn, from_start=last == 0)

    def settle(group, ts: str, clear: bool) -> bool:
        """Write a group before an event that would hide what it was. A clear in
        the same batch as the match must still leave a closed finding, and a
        rebuild replays months in one batch."""
        key = group_key(group)
        entry = touched.get(key)
        later = entry is not None and entry["ts"] != ts
        if entry is None or not (entry["added"] and clear or later and (force or not entry["added"])):
            return False
        return _flush_groups(conn, touched, decoys, notify, emit, only=key)

    for row in _new_events(conn, last):
        newest = row["id"]
        kind, target, sev, ts, pk = row["kind"], row["target"], _severity(row["severity"]), row["ts"], row["id"]

        if kind == "scan.host":
            # One for each host on each run: read the body only when it matters.
            if not board.watches(target):
                continue
            body = _data(conn.execute("SELECT data FROM events WHERE id=?", (pk,)).fetchone())
            closed, advisories = board.host_scanned(row, body)
            wrote_outbox = _resolve_keys(conn, closed, pk, ts, emit=emit) or wrote_outbox
            for where, member, reason in advisories:
                detail = _json_dict(member["detail"])
                group = finding_groups.Group(
                    "vuln.match", where, f"package\x1f{detail.get('package') or ''}", member["member"], detail)
                wrote_outbox = settle(group, ts, True) or wrote_outbox
                _fold_member(conn, touched, group, sev, pk, ts, clear=True, reason=reason)
            continue
        data = _data(row)

        if kind == "scan.diff":
            change = _clean(data.get("change"))
            if change == "finding-resolved":
                code = _clean(data.get("finding"))
                if code:
                    wrote_outbox = _resolve(
                        conn, target, code, pk, ts, "The scanner checked the service again and no longer finds it.",
                        emit=emit) or wrote_outbox
                continue
            if change == "ai-gone":
                proof = board.gone_proof(row, data)
                if not proof:
                    continue  # it can be a timeout: the finding stays open
                open_rows = conn.execute(
                    "SELECT * FROM findings WHERE kind='ai.exposure' AND target=? AND state=?",
                    (target, STATE_OPEN),
                ).fetchall()
                wrote_outbox = _resolve_rows(conn, open_rows, pk, ts, proof, emit=emit) or wrote_outbox
                continue
            if change == "auth-back":
                wrote_outbox = _resolve(
                    conn, target, "auth-lost", pk, ts, "The service asks for authentication again.",
                    kinds=("scan.diff",), emit=emit) or wrote_outbox
                continue
            if change == "port-closed":
                wrote_outbox = _resolve(
                    conn, target, "port-open", pk, ts, "The scanner reported that the port closed.",
                    kinds=("scan.diff",), emit=emit) or wrote_outbox
                continue
            code = _clean(data.get("finding")) or change
            if not code:
                continue
            if sev not in ("medium", "high") and change != "port-open":
                continue
            service = _clean(data.get("service"))
            title = row["summary"] or f"Scan change: {change}"
            wrote_outbox = _upsert(conn, "scan.diff", target, code, sev, _clean(title),
                    fix_for("scan.diff", code, service), pk, ts, notify=notify, emit=emit,
                    exposure=str(data.get("exposure") or "")) or wrote_outbox
            board.note(kind, target, key_for(kind, target, code), row["sensor_pk"])
            continue

        if kind == "ai.exposure":
            code = _clean(data.get("finding"))
            if not code:
                continue
            service = _clean(data.get("service"))
            title = row["summary"] or f"{service} needs attention"
            if _is_decoy(decoys, target):
                # Our own decoy answers without a login on purpose.
                sev, title = "info", f"Our decoy: {title}"
            wrote_outbox = _upsert(conn, "ai.exposure", target, code, sev, _clean(title),
                    fix_for("ai.exposure", code, service), pk, ts, notify=notify, emit=emit,
                    exposure=str(data.get("exposure") or "")) or wrote_outbox
            board.note(kind, target, key_for(kind, target, code), row["sensor_pk"])
            continue

        if kind == "web.exposure":
            code = _clean(data.get("code"))
            if not code:
                continue
            title = row["summary"] or "Web exposure"
            fix = _clean(data.get("fix")) or fix_for("web.exposure", code)
            wrote_outbox = _upsert(conn, "web.exposure", target, code, sev, _clean(title),
                    fix, pk, ts, notify=notify, emit=emit,
                    exposure=str(data.get("exposure") or "")) or wrote_outbox
            board.note(kind, target, key_for(kind, target, code), row["sensor_pk"])
            continue

        if kind == "scan.run":
            board.run_started(row["sensor_pk"], data)
            wrote_outbox = _resolve_keys(conn, board.services_checked(row, data), pk, ts, emit=emit) or wrote_outbox
            continue

        if kind == "host.exposure":
            raw_code = _clean(data.get("code"))
            code = stable_code(kind, raw_code) or "host-exposure"
            target = scoped_target(kind, row["sensor_name"], target)
            if code in files.FAMILIES:
                changed, removed = files.FAMILIES[code]
                keys = [key_for(kind, target, c) for c in (changed, removed)]
                open_rows = conn.execute(
                    "SELECT * FROM findings WHERE key IN (?,?) AND state=? ORDER BY first_seen",
                    (*keys, STATE_OPEN)).fetchall()
                if files.returned(row, raw_code, data, open_rows[0]["first_seen"] if open_rows else "") and open_rows:
                    wrote_outbox = _resolve_rows(
                        conn, open_rows, pk, ts, "The file has the hash again that it had before the first change.",
                        emit=emit) or wrote_outbox
                    continue
                if code == changed:
                    wrote_outbox = _resolve(
                        conn, target, removed, pk, ts, "The file is there again.",
                        kinds=(kind,), emit=emit) or wrote_outbox
            if code in ("agent-folder-changed", "agent-project-new"):
                wrote_outbox = _resolve(
                    conn, target, "agent-folder-removed", pk, ts, "The folder is there again.",
                    kinds=(kind,), emit=emit) or wrote_outbox
            title = row["summary"] or "Host exposure"
            fix = _clean(data.get("fix")) or GENERIC_FIX
            wrote_outbox = _upsert(conn, "host.exposure", target, code, sev, title, fix, pk, ts,
                    notify=notify, emit=emit, exposure=str(data.get("exposure") or ""),
                    suppress_once=code != raw_code and bool(raw_code)) or wrote_outbox
            board.note(kind, target, key_for(kind, target, code), row["sensor_pk"])
            continue

        if kind == "host.inventory":
            sensor = row["sensor_name"]
            closed = board.host_checked(row, sensor, data.get("exposures"),
                                        lambda found, name=sensor: scoped_target("host.exposure", name, found),
                                        summary=data.get("automations"))
            wrote_outbox = _resolve_keys(conn, closed, pk, ts, emit=emit) or wrote_outbox
            continue

        if kind in ("ai.request", "ai.model_event"):
            found = ai_activity_finding(kind, data)
            if found is None:
                continue
            code, detail, sev, title = found
            if code == "origin-new" and production_from and ts >= production_from \
                    and conn.execute("SELECT 1 FROM findings WHERE key=?", (
                        key_for(kind, target, f"{code}\x1f{detail}"),)).fetchone() is None:
                sev = "medium"  # new after learning; a caller known before stays low
            wrote_outbox = _upsert(conn, kind, target, f"{code}\x1f{detail}", sev, _clean(title),
                    fix_for(kind, code), pk, ts, notify=notify, emit=emit) or wrote_outbox
            continue

        if kind in ("vuln.match", "vuln.clear"):
            group = finding_groups.group_of("vuln.match", row["sensor_name"], target, row["summary"], data)
            if group is not None:
                clear = kind == "vuln.clear"
                wrote_outbox = settle(group, ts, clear) or wrote_outbox
                _fold_member(conn, touched, group, sev, pk, ts, clear=clear,
                             reason="ExploitGraph reports that no advisory matches the service any more.")
                board.note("vuln.match", target, group_key(group), row["sensor_pk"])
                continue
            if kind == "vuln.clear":
                continue
            code = _clean(data.get("raw_vuln_id") or data.get("raw_name") or row["summary"])
            if not code:
                continue
            package = _clean(data.get("raw_package"))
            title = row["summary"]
            if package and code not in title:
                title = f"{code} affects {package}"
            finding_sev = sev
            if _is_decoy(decoys, target):
                finding_sev = "info"
                title = f"Decoy advertises a vulnerable version: {code}"
            elif intel.kev_lists(intel.cves_in(title, target, code)):
                finding_sev = "high"
            wrote_outbox = _upsert(conn, "vuln.match", target, code, finding_sev, _clean(title),
                    fix_for("vuln.match", code), pk, ts, notify=notify, emit=emit,
                    exposure=str(data.get("exposure") or "")) or wrote_outbox
            continue

        if kind == "vuln.validated":
            wrote_outbox = _flush_groups(conn, touched, decoys, notify, emit, "vuln.match") or wrote_outbox
            code = _clean(data.get("cve") or data.get("cwe") or data.get("finding_id") or row["summary"])
            if not code:
                continue
            title = _clean(row["summary"]) or f"Strix finding: {code}"
            raw_sev = _clean(data.get("severity")).lower()
            finding_sev = sev
            if raw_sev in ("high", "critical") or intel.kev_lists(intel.cves_in(title, target, code)):
                finding_sev = "high"
            host = _asset_host(target)
            for match in conn.execute(
                "SELECT severity, target FROM findings WHERE kind='vuln.match' AND state=?",
                (STATE_OPEN,),
            ):
                if host and _asset_host(match["target"]) == host:
                    if RANK.get(match["severity"], 0) > RANK.get(finding_sev, 0):
                        finding_sev = match["severity"]
            wrote_outbox = _upsert(conn, "vuln.validated", target, code, finding_sev, title,
                    fix_for("vuln.validated", code), pk, ts, notify=notify, emit=emit,
                    exposure=str(data.get("exposure") or "")) or wrote_outbox
            continue

        if kind == "pot.hit":
            wrote_outbox = _upsert(conn, "pot.hit", target, "pot-hit", sev,
                    "Decoy endpoint received a request", fix_for("pot.hit", "pot-hit"), pk, ts, notify=notify, emit=emit) or wrote_outbox
            continue

        if kind == "hv.posture":
            code = _clean(data.get("code"))
            if not code:
                continue
            group = finding_groups.group_of(kind, row["sensor_name"], target, row["summary"], data)
            cleared = "The hypervisor sync read the setting again and no longer finds it."
            if group is not None:
                clear = bool(data.get("clear"))
                wrote_outbox = settle(group, ts, clear) or wrote_outbox
                _fold_member(conn, touched, group, sev, pk, ts, clear=clear, reason=cleared)
                continue
            if data.get("clear"):
                wrote_outbox = _resolve(conn, target, code, pk, ts, cleared, kinds=("hv.posture",),
                                        emit=emit) or wrote_outbox
                continue
            title = _clean(row["summary"]) or "Hypervisor posture"
            fix = _clean(data.get("fix")) or fix_for("hv.posture", code)
            wrote_outbox = _upsert(conn, "hv.posture", target, code, sev, title, fix, pk, ts, notify=notify, emit=emit) or wrote_outbox
            continue

        if kind == "git.workflow":
            repository = _clean(data.get("repository"))
            workflow = _clean(data.get("workflow"))
            target = row["target"]
            if not repository or not workflow or not target:
                continue
            schedule = _clean(data.get("schedule"))
            use = _clean(data.get("ai_use"))
            removed = data.get("removed") is True
            if removed:
                reason = "The git server sync read the workflow again and it is gone."
            elif not schedule:
                reason = "The git server sync read the workflow again and the schedule is removed."
            elif use not in ("agent", "calls"):
                reason = "The git server sync read the workflow again and it shows no model call."
            else:
                reason = ""
            if reason:
                wrote_outbox = _resolve(conn, target, "ai-automation", pk, ts, reason,
                                        kinds=("git.exposure",), emit=emit) or wrote_outbox
                continue
            severity = "high" if use == "agent" and data.get("open_permissions") is True else "medium"
            title = _clean(row["summary"]) or f"Scheduled workflow {target} can call a model"
            wrote_outbox = _upsert(conn, "git.exposure", target, "ai-automation", severity, title,
                    fix_for("git.exposure", "ai-automation"), pk, ts, notify=notify, emit=emit,
                    exposure="") or wrote_outbox
            continue

        if kind == "git.repo":
            target = row["target"]
            repository = _clean(data.get("repository")) or target
            if data.get("removed") is True:
                wrote_outbox = _resolve(
                    conn, target, "ai-automation", pk, ts,
                    "The git server sync read the repository list again and the repository is gone.",
                    kinds=("git.exposure",), emit=emit) or wrote_outbox
                continue
            title = _clean(row["summary"]) or f"New repository {repository} has no owner yet"
            wrote_outbox = _upsert(conn, "git.exposure", target, "ai-automation", "low", title,
                    fix_for("git.exposure", "ai-automation"), pk, ts, notify=notify, emit=emit,
                    exposure="") or wrote_outbox
            continue

        if kind == "git.bot":
            target = row["target"]
            account = _clean(data.get("account"))
            repository = _clean(data.get("repository"))
            access = _clean(data.get("access")) or "collaborator"
            if not account or not repository:
                continue
            title = _clean(row["summary"]) or f"Bot account {account} has {access} access to {repository}"
            wrote_outbox = _upsert(conn, "git.exposure", target, "bot-account", "low", title,
                    fix_for("git.exposure", "bot-account"), pk, ts, notify=notify, emit=emit,
                    exposure="") or wrote_outbox
            continue

        if kind == "git.commit":
            continue

        if kind == "model.artifact":
            continue

        if kind == "ext.finding":
            code = _clean(data.get("code"))
            if not code:
                continue
            title = _clean(data.get("title")) or row["summary"] or "External finding"
            fix = _clean(data.get("fix")) or GENERIC_FIX
            wrote_outbox = _upsert(conn, "ext", target, code, sev, title, fix, pk, ts,
                    notify=notify, emit=emit, exposure=str(data.get("exposure") or "")) or wrote_outbox
            continue

        if kind == "ext.clear":
            code = _clean(data.get("code"))
            if code:
                wrote_outbox = _resolve(
                    conn, target, code, pk, ts, "The connector that reported it cleared it.",
                    kinds=("ext",), emit=emit) or wrote_outbox
            continue

        if kind == "hub.tls":
            code = _clean(data.get("code"))
            if not code:
                continue
            if data.get("clear"):
                wrote_outbox = _resolve(conn, target, code, pk, ts, "The hub read its certificates again and the "
                                        "problem is gone.", kinds=("hub.tls",), emit=emit) or wrote_outbox
                continue
            title = row["summary"] or "Hub TLS certificate"
            wrote_outbox = _upsert(conn, "hub.tls", target, code, sev, _clean(title),
                    fix_for("hub.tls", code), pk, ts, notify=notify, emit=emit) or wrote_outbox
            continue
    wrote_outbox = _flush_groups(conn, touched, decoys, notify, emit) or wrote_outbox
    board.flush()
    from . import automations as automations_mod
    if automations_mod.sync_review_findings(conn, notify=notify, emit=emit) and emit:
        wrote_outbox = True
    from . import model_integrity as model_integrity_mod
    if model_integrity_mod.sync_findings(conn, notify=notify, emit=emit) and emit:
        wrote_outbox = True
    ended = decisions.supersede(conn, decided)
    if newest:
        _set_watermark(conn, newest)
    conn.commit()
    if wrote_outbox:
        outbox.publish()
    if not force:
        decisions.settle(conn, ended, notify=notify)
        engagements.sync(conn)
    learning.tick(conn, notify=notify)

    counts = {state: 0 for state in STATES}
    for r in conn.execute("SELECT state, COUNT(*) AS n FROM findings GROUP BY state"):
        counts[r["state"]] = r["n"]
    counts["stale"] = False
    return counts


def _finding_for_events(conn, event_ids: list) -> int | None:
    """The finding the same event folds into under the current rules."""
    for event_id in reversed(event_ids):
        event = conn.execute(
            "SELECT e.kind, e.target, e.summary, e.data, s.name AS sensor_name FROM events e "
            "JOIN sensors s ON s.id=e.sensor_pk WHERE e.id=?", (event_id,)).fetchone()
        if event is None:
            continue
        group = finding_groups.group_of(
            event["kind"], event["sensor_name"], event["target"], event["summary"], _data(event))
        if group is not None:
            row = conn.execute("SELECT id FROM findings WHERE key=?", (group_key(group),)).fetchone()
            if row is not None:
                return int(row["id"])
            continue
        if event["kind"] != "host.exposure":
            continue
        code = stable_code("host.exposure", _clean(_data(event).get("code")))
        row = conn.execute(
            "SELECT id FROM findings WHERE key=?",
            (key_for("host.exposure", scoped_target(
                "host.exposure", event["sensor_name"], event["target"]), code),)).fetchone()
        if row is not None:
            return int(row["id"])
    return None


def rebuild(conn) -> dict:
    """Re-derive every finding under the current rules.

    Suppressed findings stay suppressed, and a finding that a person closed
    stays closed when no newer event reports it and the rules do not rate it
    higher than before. No alerts are
    sent for the replay. Case items and alerts follow a finding to its new row,
    matched by key, or by a shared evidence event when a rule change gave the
    finding a new key."""
    # A suppression follows its finding to the new key too, except for an agent
    # file: there the admin accepted one change, not every later one.
    # One write transaction: the ingest app must not replay events between
    # the delete and the rebuild, or it would raise alerts for old findings.
    conn.execute("BEGIN IMMEDIATE")
    try:
        old_rows = conn.execute(
            "SELECT * FROM findings WHERE state != ?",
            (STATE_SUPPRESSED,),
        ).fetchall()
        by_hand = {old["key"]: (old, closed) for old in old_rows if (closed := _closed_by_hand(conn, old))}
        conn.execute("DELETE FROM findings WHERE state != ?", (STATE_SUPPRESSED,))
        conn.execute("DELETE FROM finding_members")
        _set_watermark(conn, 0)
        _set_rules(conn)
        result = derive(conn, notify=False, force=True, emit=False)
        new_ids = {
            r["key"]: r["id"] for r in conn.execute("SELECT key, id FROM findings")
        }
        for old in old_rows:
            old_id = old["id"]
            new_id = new_ids.get(old["key"])
            if new_id is None:
                new_id = _finding_for_events(conn, _evidence(old["evidence_event_ids"]))
            if new_id is None or new_id == old_id:
                continue
            # Two old findings can merge into one: keep a single case item.
            conn.execute(
                "UPDATE OR IGNORE case_items SET entity_id=? WHERE entity_id=?",
                (f"finding:{new_id}", f"finding:{old_id}"),
            )
            conn.execute("UPDATE alerts SET finding_id=? WHERE finding_id=?", (new_id, old_id))
        for old in conn.execute(
            "SELECT id, key, target, evidence_event_ids FROM findings "
            "WHERE kind='host.exposure' AND state=?", (STATE_SUPPRESSED,)
        ).fetchall():
            new_id = _finding_for_events(conn, _evidence(old["evidence_event_ids"]))
            if new_id is None or new_id == old["id"] or not any(
                    old["key"] == key_for("host.exposure", old["target"], code)
                    for code in HOST_STATE_CODES):
                continue
            conn.execute(f"UPDATE findings SET state=?, {NOT_RESOLVED} WHERE id=?", (STATE_SUPPRESSED, new_id))
            decisions.move(conn, old["key"], conn.execute(
                "SELECT key FROM findings WHERE id=?", (new_id,)).fetchone()["key"])
            conn.execute(
                "UPDATE OR IGNORE case_items SET entity_id=? WHERE entity_id=?",
                (f"finding:{new_id}", f"finding:{old['id']}"))
            conn.execute("UPDATE alerts SET finding_id=? WHERE finding_id=?", (new_id, old["id"]))
            conn.execute("DELETE FROM findings WHERE id=?", (old["id"],))
        _carry_group_suppressions(conn)
        for key, (old, closed) in by_hand.items():
            new = conn.execute("SELECT * FROM findings WHERE key=? AND state=?", (key, STATE_OPEN)).fetchone()
            if new is not None and RANK.get(new["severity"], 0) <= RANK.get(old["severity"], 0) and max(_evidence(new["evidence_event_ids"]), default=0) <= max(
                    _evidence(old["evidence_event_ids"]), default=0):
                conn.execute("UPDATE findings SET state=?, resolved_at=?, resolved_reason=? WHERE id=?",
                             (STATE_RESOLVED, closed, BY_HAND, new["id"]))
        for r in conn.execute("SELECT state, COUNT(*) AS n FROM findings GROUP BY state"):
            result[r["state"]] = r["n"]
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        raise


def _closed_by_hand(conn, row) -> str:
    """When a person closed this finding, or "". Before 0.4.1 only the audit log says so."""
    if row["state"] != STATE_RESOLVED:
        return ""
    if row["resolved_reason"]:
        return row["resolved_at"] if row["resolved_reason"] == BY_HAND else ""
    last = conn.execute(
        "SELECT ts, action FROM audit_log WHERE target=? AND action IN "
        "('finding.resolved','finding.reopened','finding.suppressed','finding.unsuppressed') "
        "ORDER BY id DESC LIMIT 1", (row["key"],)).fetchone()
    stamp = str(last["ts"])[:19] + "Z" if last is not None and last["action"] == "finding.resolved" else ""
    # A later event opened it again, and then something else closed it.
    return stamp if stamp >= row["last_seen"][:19] else ""


def _carry_group_suppressions(conn) -> None:
    """Suppress a group when the admin had suppressed every one of its members.

    Before rules 6 each member was a finding. When only some were suppressed,
    the group stays open, because it holds something nobody accepted."""
    groups: dict[str, dict] = {}
    for old in conn.execute(
        "SELECT id, key, evidence_event_ids FROM findings WHERE state=? AND kind IN ('vuln.match','hv.posture')",
        (STATE_SUPPRESSED,),
    ).fetchall():
        for event_id in reversed(_evidence(old["evidence_event_ids"])):
            event = conn.execute(
                "SELECT e.kind, e.target, e.summary, e.data, s.name AS sensor_name FROM events e "
                "JOIN sensors s ON s.id=e.sensor_pk WHERE e.id=?", (event_id,)).fetchone()
            group = finding_groups.group_of(
                event["kind"], event["sensor_name"], event["target"], event["summary"],
                _data(event)) if event is not None else None
            if group is None:
                continue
            key = group_key(group)
            if key != old["key"]:
                entry = groups.setdefault(key, {"members": set(), "old": []})
                entry["members"].add(group.member)
                entry["old"].append(int(old["id"]))
            break
    for key, entry in groups.items():
        row = conn.execute("SELECT id FROM findings WHERE key=?", (key,)).fetchone()
        members = {r[0] for r in conn.execute(
            "SELECT member FROM finding_members WHERE finding_key=?", (key,))}
        if row is None or not members or not members <= entry["members"]:
            continue
        conn.execute(f"UPDATE findings SET state=?, {NOT_RESOLVED} WHERE id=?", (STATE_SUPPRESSED, row["id"]))
        for old_id in entry["old"]:
            decisions.move(conn, conn.execute(
                "SELECT key FROM findings WHERE id=?", (old_id,)).fetchone()["key"], key)
            conn.execute("UPDATE OR IGNORE case_items SET entity_id=? WHERE entity_id=?",
                         (f"finding:{row['id']}", f"finding:{old_id}"))
            conn.execute("UPDATE alerts SET finding_id=? WHERE finding_id=?", (row["id"], old_id))
            conn.execute("DELETE FROM findings WHERE id=?", (old_id,))


def decorate(conn, rows: list[dict]) -> list[dict]:
    """Add members, evidence ids, the decision, the learned mark and the dimensions."""
    marks = learning.learned_keys(conn)
    members = members_of(conn, [r["key"] for r in rows])
    for row in rows:
        row["members"] = members.get(row["key"], [])
        row["evidence"] = _evidence(row["evidence_event_ids"])
        row["learned"] = row["key"] in marks
        row.update(dimensions(str(row["kind"])))
    return decisions.annotate(conn, rows)


def list_findings(conn, severity: str = "", state: str = STATE_OPEN, kind: str = "",
                  q: str = "") -> list[dict]:
    """Findings for the page. Sorted by severity, then most recently seen.
    `q` is a plain text search over title, target, fix and member ids."""
    sql = "SELECT * FROM findings WHERE 1=1"
    args: list = []
    if severity in SEVERITIES:
        sql += " AND severity=?"
        args.append(severity)
    if state in STATES:
        sql += " AND state=?"
        args.append(state)
    if kind:
        sql += " AND kind=?"
        args.append(kind)
    if q:
        sql += (" AND (instr(lower(title || ' ' || target || ' ' || fix), lower(?)) OR key IN "
                "(SELECT finding_key FROM finding_members WHERE instr(lower(member || ' ' || detail), lower(?))))")
        args += [q, q]
    sev_case = " ".join(f"WHEN '{sev}' THEN {RANK[sev]}" for sev in SEVERITIES)
    conf_case = " ".join(
        f"WHEN '{kind}' THEN {CONFIDENCE_RANK[conf]}"
        for kind, conf in _CONFIDENCE_BY_KIND.items())
    kind_case = " ".join(f"WHEN '{kind}' THEN {rank}" for kind, rank in KIND_RANK.items())
    # Pick the 500 rows by severity and recency first, so a new finding is
    # never cut by older rows that only rank higher on confidence. Then order
    # the page by severity, confidence, kind and recency.
    sql = (
        f"SELECT * FROM ({sql} ORDER BY CASE severity {sev_case} ELSE 0 END DESC,"
        " last_seen DESC LIMIT 500)"
        f" ORDER BY CASE severity {sev_case} ELSE 0 END DESC,"
        f" CASE kind {conf_case} ELSE 0 END DESC,"
        f" CASE kind {kind_case} ELSE 0 END DESC,"
        " last_seen DESC")
    rows = [dict(r) for r in conn.execute(sql, args).fetchall()]
    decorate(conn, rows)
    rows.sort(key=lambda r: (RANK.get(r["severity"], 0), CONFIDENCE_RANK.get(r["confidence"], 0),
                             KIND_RANK.get(r["kind"], 0), r["last_seen"]), reverse=True)
    return rows


BY_HAND = "A person closed it."


def set_state(conn, finding_pk: int, state: str) -> dict:
    """Change one finding's state. Raises ValueError when it does not exist."""
    if state not in STATES:
        raise ValueError("unknown finding state")
    row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_pk,)).fetchone()
    if row is None:
        raise ValueError("no such finding")
    if row["state"] != state:
        conn.execute(f"UPDATE findings SET state=?, {NOT_RESOLVED} WHERE id=?", (state, finding_pk))
        if state == STATE_RESOLVED:
            conn.execute("UPDATE findings SET resolved_at=?, resolved_reason=? WHERE id=?",
                         (store.now_iso(), BY_HAND, finding_pk))
        outbox.write(conn, "finding", f"finding:{finding_pk}", {
            "finding_id": finding_pk, "action": "state", "kind": row["kind"],
            "severity": row["severity"], "target": row["target"], "title": row["title"],
            "state": state, "previous_state": row["state"],
        })
    conn.commit()
    outbox.publish()
    return {"id": finding_pk, "state": state}


def suppress(conn, finding_pk: int) -> dict:
    return set_state(conn, finding_pk, STATE_SUPPRESSED)


def unsuppress(conn, finding_pk: int) -> dict:
    return set_state(conn, finding_pk, STATE_OPEN)
