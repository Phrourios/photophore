"""How each finding closes, and the checks that prove it.

Every finding kind and code has one rule here:

  state     a complete check of the same thing no longer reports it
  event     a named event says that it is over
  decision  no sensor can prove it is over; only a person closes it

`rule_for` gives the rule, `table_markdown` writes the table in
docs/FINDINGS-LIFECYCLE.md. `Board` finds what a state event closes.
app/findings.py owns the findings table and writes the result.

One principle holds in all of it: "not checked" is never "fixed". A timeout, a
host that did not answer, a partial run and a sensor that is too old to say
what it checked close nothing.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from . import finding_groups

STATE, EVENT, DECISION = "state", "event", "decision"


@dataclass(frozen=True)
class Rule:
    how: str
    closes_when: str
    checked_by: str


_SCANNER = "the network scanner, on each run"
_HOST = "the host sensor, on each pass"
_HV = "the hypervisor sync"
_HUB = "the hub"
_NOBODY = "no sensor"

_AI = Rule(STATE, "The service answers every AI check and no longer shows this, or its port is closed on a host "
                  "that answered.", _SCANNER)
_WEB = Rule(STATE, "The service answers every web check and no longer shows this, or its port is closed on a host "
                   "that answered.", _SCANNER)
_POSTURE = Rule(EVENT, "The hypervisor sync reads the setting again and reports it as cleared.", _HV)
_CERT = Rule(EVENT, "The hub reads its certificate files again and the problem is gone.", _HUB)
_ACTIVITY = "It happened once and there is nothing to check again. A person reviews it and closes it."

RULES: dict[tuple[str, str], Rule] = {
    ("ai.exposure", "no-auth"): _AI,
    ("ai.exposure", "mcp-no-auth"): _AI,
    ("ai.exposure", "flag:running"): _AI,
    ("ai.exposure", "flag:features.auth"): _AI,
    ("ai.exposure", "flag:features.enable_signup"): _AI,
    **{("web.exposure", code): _WEB for code in (
        "git-exposed", "env-exposed", "backup-exposed", "directory-listing", "admin-no-auth", "api-spec",
        "actuator-exposed", "django-debug", "phpinfo-exposed", "werkzeug-debugger", "cors-credentials",
        "missing-hsts", "missing-frame-csp", "tls-expired", "tls-self-signed")},
    ("scan.diff", "port-open"): Rule(
        STATE, "The host answers a scan that looked at this port, and the port is not open.", _SCANNER),
    ("scan.diff", "no-auth"): _AI,
    ("scan.diff", "auth-lost"): Rule(
        STATE, "The service asks for authentication again, or its port is closed on a host that answered.", _SCANNER),
    ("scan.diff", "mcp-tools-empty"): Rule(
        STATE, "The MCP server lists tools again, or its port is closed on a host that answered.", _SCANNER),
    ("scan.diff", "mcp-rugpull"): Rule(
        STATE, "A complete scan reads the same tools that the approved pin holds. Approving the new tools also does "
               "this.", _SCANNER),
    ("scan.diff", "mcp-tools-changed"): Rule(
        DECISION, "A person reviews the new tools and closes it. The change is news, and no later scan can undo it.",
        _NOBODY),
    ("scan.diff", "model-digest-changed"): Rule(
        DECISION, "A person compares the model with its source and closes it. A later scan sees only the new digest.",
        _NOBODY),
    ("scan.diff", "host-new"): Rule(
        DECISION, "A person says whether the device is known. A device that goes away is not an answer.", _NOBODY),
    ("scan.diff", "models-added"): Rule(
        DECISION, "A person reviews the new models and closes it.", _NOBODY),
    **{("scan.diff", code): Rule(
        DECISION, "The scanner reports this for the record. A person closes it if it became a finding.", _NOBODY)
       for code in ("host-gone", "service-changed", "models-removed", "ai-version")},
    ("vuln.match", "*"): Rule(
        STATE, "A scan reads another version on the port, the port is closed on a host that answered, or ExploitGraph "
               "reports that the advisory no longer matches.", "the network scanner and the ExploitGraph sync"),
    ("vuln.validated", "*"): Rule(
        DECISION, "A person fixes the issue, runs the external test again and closes it. The hub never runs the test.",
        _NOBODY),
    ("pot.hit", "pot-hit"): Rule(
        DECISION, "A person reviews the captured request and closes it. The decoy has nothing to fix.", _NOBODY),
    ("host.exposure", "wildcard-bind"): Rule(
        STATE, "The sensor reads the listeners of this host and this one is gone.", _HOST),
    ("host.exposure", "docker-wildcard-publish"): Rule(
        STATE, "The sensor reads Docker's port list on this host and this port is not published on every interface.",
        _HOST),
    ("host.exposure", "ufw-ai-allow"): Rule(
        STATE, "The sensor reads the UFW rules of this host and this one is gone.", _HOST),
    ("host.exposure", "agent-file-too-large"): Rule(
        STATE, "The sensor walks all watched agent files and this one is under the size limit or gone.", _HOST),
    ("host.exposure", "agent-link-not-followed"): Rule(
        STATE, "The sensor walks all watched agent files and this link is gone or leads to a file it may read.", _HOST),
    ("host.exposure", "agent-watch-capped"): Rule(
        STATE, "The sensor walks all watched agent files and stays under its file cap.", _HOST),
    ("host.exposure", "ai-automation"): Rule(
        STATE, "The sensor reads all services, timers, cron jobs and running containers, and this one is off, gone or "
               "shows no use of a model.", _HOST),
    ("host.exposure", "agent-config-changed"): Rule(
        EVENT, "The file has the hash again that it had before the first change. If you made the change, close it "
               "yourself.", _HOST),
    ("host.exposure", "agent-config-removed"): Rule(
        EVENT, "The sensor reports that the file is there again.", _HOST),
    ("host.exposure", "agent-unit-changed"): Rule(
        EVENT, "The unit has the hash again that it had before the first change. If you made the change, close it "
               "yourself.", _HOST),
    ("host.exposure", "agent-unit-removed"): Rule(
        EVENT, "The sensor reports that the unit is there again.", _HOST),
    ("host.exposure", "agent-folder-removed"): Rule(
        EVENT, "The sensor reports that the folder is there again.", _HOST),
    ("host.exposure", "agent-folder-changed"): Rule(
        DECISION, "A person reads the changed files and closes it.", _NOBODY),
    ("host.exposure", "agent-project-new"): Rule(
        DECISION, "A person reads the agent files of the project and closes it.", _NOBODY),
    ("git.exposure", "ai-automation"): Rule(
        STATE, "The git server sync reads the workflow or repository again and it is gone, the schedule is "
               "removed or it shows no model use, or a person claims the repository.", "the git server sync"),
    ("git.exposure", "bot-account"): Rule(
        DECISION, "A person confirms the bot or machine account is expected and closes it.", _NOBODY),
    **{("hub.tls", code): _CERT for code in (
        "hub-cert-expiring", "hub-cert-expired", "hub-cert-unreadable", "ingest-ca-missing", "ca-expiring",
        "ca-expired")},
    ("hub.findings", "rules-stale"): Rule(
        EVENT, "An admin rebuilds the findings, which removes this one.", _HUB),
    **{("hv.posture", code): _POSTURE for code in (
        "nic-firewall-off", "firewall-disabled", "guest-on-management-bridge", "pending-security-updates",
        "node-cert-expiring", "token-no-expiry", "token-privsep-off", "user-no-tfa", "privileged-container",
        "backup-stale", "verify-failed", "prune-failed", "gc-failed")},
    ("ai.model_event", "swap-during-active"): Rule(DECISION, _ACTIVITY, _NOBODY),
    ("ai.model_event", "unattributed-load"): Rule(DECISION, _ACTIVITY, _NOBODY),
    ("ai.request", "origin-new"): Rule(
        DECISION, "A person says whether the caller is known and closes it.", _NOBODY),
    ("automation.review", "review-due"): Rule(
        STATE, "A review date today or later is set on the row, or the row has no owner or is gone from the "
               "Automations page.", _HUB),
    **{("model.artifact", code): Rule(
        STATE, "The artifact matches its current approved baseline again, or a new approval is saved for the "
               "current hashes.", _HUB)
       for code in ("model.changed", "model.template-changed", "model.config-changed",
                    "model.quant-changed", "model.adapter-unapproved")},
    ("ext", "*"): Rule(
        EVENT, "The connector that reported it sends a clear event for it.", "the connector that reported it"),
}
# A code that this version does not name. These kinds close by a mechanism that
# does not depend on the code, so an operator's own check closes too.
_KIND_RULES = {"ai.exposure": _AI, "web.exposure": _WEB, "hv.posture": _POSTURE, "hub.tls": _CERT}
UNKNOWN = Rule(DECISION, "No check covers this finding again. A person closes it.", _NOBODY)

# What a scan.host or AI state event says about a scan.diff finding. The others
# stay: a closed port does not say that a changed tool list was fine.
PORT_CODES = ("port-open", "no-auth", "auth-lost", "mcp-tools-empty")
AI_CODES = ("no-auth", "auth-lost", "mcp-tools-empty")
# Exposures a host sensor reads as state on every pass. When a later pass ran
# the same check and no longer lists the target, the exposure is gone.
HOST_STATE_CODES = ("ai-automation", "wildcard-bind", "docker-wildcard-publish", "ufw-ai-allow", "agent-file-too-large",
                    "agent-link-not-followed", "agent-watch-capped")
MAX_PORT_SPEC = 60_000
# How far back a scan.host event may lie to show what a match was made from.
EVENT_WINDOW = 50_000


def _base(code: str) -> str:
    return str(code or "").split("\x1f", 1)[0]


def _container_target(target: str) -> bool:
    """True for a scoped host exposure target of a running container."""
    parts = str(target or "").split(" ", 1)
    return (parts[1] if len(parts) == 2 else parts[0]).startswith("container/")


def has_rule(kind: str, code: str) -> bool:
    """The table names this code. A test holds every code we ship to this."""
    return (kind, _base(code)) in RULES or (kind, "*") in RULES


def rule_for(kind: str, code: str) -> Rule:
    return (RULES.get((kind, _base(code))) or RULES.get((kind, "*"))
            or _KIND_RULES.get(kind) or UNKNOWN)


def table_markdown() -> str:
    """The rule table for the docs. A test compares the page with it."""
    lines = ["| Kind | Code | Closes by | Closes when | Checked by |", "|---|---|---|---|---|"]
    for (kind, code), rule in sorted(RULES.items()):
        name = "any" if code == "*" else f"`{code}`"
        lines.append(f"| `{kind}` | {name} | {rule.how} | {rule.closes_when} | {rule.checked_by} |")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ one finding

def _json(raw) -> dict:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _event_code(event, kind: str) -> str:
    """The code an event gave its finding, without its per-event part."""
    from . import findings

    data = _json(event["data"])
    if kind in ("ai.request", "ai.model_event"):
        found = findings.ai_activity_finding(kind, data)
        return found[0] if found else ""
    if kind == "vuln.match":
        return str(data.get("raw_package") or data.get("raw_vuln_id") or data.get("raw_name") or event["summary"])
    if kind == "vuln.validated":
        return str(data.get("cve") or data.get("cwe") or data.get("finding_id") or event["summary"])
    if kind == "scan.diff":
        return str(data.get("finding") or data.get("change") or "")
    return findings.stable_code(kind, str(data.get("finding") or data.get("code") or ""))


def code_of(conn, row) -> str:
    """The code of a findings row, or "" when its evidence is gone.

    The table keeps a hash and not the code. A known code is found by its hash;
    another one comes from the evidence. An outdated service (vuln.match) has
    the package name as its code, a guest group the posture code."""
    from . import findings

    kind, target, key = str(row["kind"]), str(row["target"]), row["key"]
    for known_kind, code in RULES:
        if known_kind == kind and code != "*" and findings.key_for(kind, target, code) == key:
            return code
    wanted = {"ext": "ext.finding"}.get(kind, kind)
    for event_id in reversed(findings._evidence(row["evidence_event_ids"])):
        event = conn.execute("SELECT kind, summary, data FROM events WHERE id=?", (event_id,)).fetchone()
        if event is not None and event["kind"] == wanted:
            code = _event_code(event, kind)[:findings.MAX_TITLE]
            if code:
                return code
    return ""


def describe(conn, row) -> dict:
    """What the finding page says about closing: the rule, the last check and the proof."""
    code = code_of(conn, row)
    rule = rule_for(str(row["kind"]), code)
    event_id = row["resolved_event_id"]
    present = event_id is not None and conn.execute(
        "SELECT 1 FROM events WHERE id=?", (event_id,)).fetchone() is not None
    return {"code": code, "how": rule.how, "closes_when": rule.closes_when, "checked_by": rule.checked_by,
            "last_checked_at": row["last_checked_at"], "resolved_at": row["resolved_at"],
            "reason": row["resolved_reason"], "event_id": event_id, "event_present": present}


def closed_since(conn, days: int = 7, now: datetime | None = None) -> int:
    """Findings that closed in the last `days` days and are still closed."""
    since = (now or datetime.now(timezone.utc)) - timedelta(days=days)
    return int(conn.execute(
        "SELECT COUNT(*) FROM findings WHERE state='resolved' AND resolved_at>=?",
        (since.strftime("%Y-%m-%dT%H:%M:%SZ"),)).fetchone()[0])


# ------------------------------------------------------------------ state checks

def parse_ports(spec) -> list[tuple[int, int]] | None:
    """The ranges of a run's `checked_ports`, or None when it does not say."""
    if not isinstance(spec, str) or not spec or len(spec) > MAX_PORT_SPEC:
        return None
    out = []
    for part in spec.split(","):
        match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not match:
            return None
        out.append((int(match.group(1)), int(match.group(2) or match.group(1))))
    return out


def _versions(raw_services) -> dict[int, str]:
    """{port: version} from a scan.host event. The sensor cuts the text at 4000
    characters, so a last line at that length can hold half a version."""
    text = str(raw_services or "")
    lines = text.split("\n")
    if len(text) >= 4000:
        lines.pop()
    out = {}
    for line in lines:
        parts = line.split("\t")
        if len(parts) == 4 and parts[0].isdigit():
            out[int(parts[0])] = parts[3]
    return out


def _address(target: str) -> tuple[str, int]:
    """(host, port) of a finding target, port 0 when it has none."""
    try:
        parts = urlsplit(target if "://" in target else f"//{target}")
        return (parts.hostname or "", parts.port or 0)
    except ValueError:
        return "", 0


@dataclass
class _Entry:
    key: str
    kind: str
    target: str
    port: int = 0
    reporter: int | None = None  # the sensor that last reported it, once known
    last_event: int | None = None  # its last event, to look the sensor up when it matters


class Board:
    """The findings that a state event can close, in memory for one fold.

    scan.host arrives for each host on each run. Asking the findings table each
    time would read every finding for every host, so the board reads it once
    and looks up by address."""

    KINDS = ("ai.exposure", "web.exposure", "scan.diff", "vuln.match", "host.exposure")

    def __init__(self, conn, key_for):
        self.conn, self.key_for = conn, key_for
        self._places: dict[str, dict[str, _Entry]] | None = None
        self.checked: dict[str, str] = {}
        self._ports: dict[int, list | None] = {}
        self._seen_versions: dict[tuple, dict] = {}
        self._revoked: set[int] = set()

    @property
    def places(self) -> dict[str, dict[str, _Entry]]:
        """Read on first use: most page loads fold no event at all."""
        if self._places is None:
            self._places = {}
            self._revoked = {r[0] for r in self.conn.execute("SELECT id FROM sensors WHERE revoked_at IS NOT NULL")}
            for row in self.conn.execute(
                "SELECT key, kind, target, evidence_event_ids FROM findings "
                "WHERE state IN ('open','suppressed') AND kind IN (SELECT value FROM json_each(?))",
                (json.dumps(self.KINDS),)).fetchall():
                try:
                    last = json.loads(row["evidence_event_ids"])[-1]
                except (TypeError, ValueError, IndexError, KeyError):
                    last = None
                self._put(_Entry(row["key"], row["kind"], row["target"], last_event=last))
        return self._places

    def _put(self, entry: _Entry) -> None:
        if entry.kind == "host.exposure":
            place = "host " + entry.target.split(" ", 1)[0]
        else:
            place, entry.port = _address(entry.target)
        self.places.setdefault(place, {})[entry.key] = entry

    def note(self, kind: str, target: str, key: str, sensor_pk: int) -> None:
        """A finding was reported: later events of this fold can close it."""
        self._put(_Entry(key, kind, target, reporter=sensor_pk))

    def _at(self, place: str) -> list[_Entry]:
        return list(self.places.get(place, {}).values())

    def _looked(self, entry: _Entry, ts: str) -> None:
        self.checked[entry.key] = max(ts, self.checked.get(entry.key, ""))

    def _may_judge(self, entry: _Entry, sensor_pk: int) -> bool:
        """Another active sensor reported it last. This one can sit on another
        network, where the port is blocked, so its view proves nothing."""
        if entry.reporter is None and entry.last_event is not None:
            row = self.conn.execute("SELECT sensor_pk FROM events WHERE id=?", (entry.last_event,)).fetchone()
            entry.reporter, entry.last_event = row[0] if row else None, None
        return entry.reporter in (None, sensor_pk) or entry.reporter in self._revoked

    def flush(self) -> None:
        """Write last_checked_at, for findings that stayed open too."""
        self.conn.executemany(
            "UPDATE findings SET last_checked_at=? WHERE key=? AND last_checked_at<?",
            [(ts, key, ts) for key, ts in self.checked.items()])
        self.checked.clear()

    # .............................................................. network

    def run_started(self, sensor_pk: int, data: dict) -> None:
        """A discovery run says which ports it looks at."""
        if data.get("check") == "discovery":
            self._ports[sensor_pk] = parse_ports(data.get("checked_ports"))

    def _scanned(self, sensor_pk: int, before: int) -> list | None:
        if sensor_pk not in self._ports:
            row = self.conn.execute(
                "SELECT data FROM events WHERE sensor_pk=? AND +kind='scan.run' AND id<? AND id>? "
                "AND data LIKE '%\"check\":\"discovery\"%' ORDER BY id DESC LIMIT 1",
                (sensor_pk, before, before - EVENT_WINDOW)).fetchone()
            self._ports[sensor_pk] = parse_ports(_json(row["data"]).get("checked_ports")) if row else None
        return self._ports[sensor_pk]

    def watches(self, address: str) -> bool:
        return address in self.places

    def host_scanned(self, event, data: dict) -> tuple[list[tuple[str, str]], list[tuple]]:
        """What a scan.host event proves: ([(finding key, reason)],
        [(target, member row, reason)]) for findings and for single advisories."""
        ports, pk, ts = data.get("ports"), event["sensor_pk"], event["ts"]
        if not isinstance(ports, list):
            return [], []
        ranges = self._scanned(pk, event["id"]) if data.get("complete") is True else None
        skipped = data.get("skipped_ports")
        skipped = skipped if isinstance(skipped, list) else []
        closed: list[tuple[str, str]] = []
        members: list[tuple] = []
        versions = None
        for entry in self._at(event["target"]):
            if not entry.port:
                continue
            is_open = entry.port in ports
            gone = not is_open and entry.port not in skipped and any(
                a <= entry.port <= b for a, b in ranges or ())
            if entry.kind == "vuln.match":
                if versions is None:
                    versions = _versions(data.get("raw_services"))
                members += self._advisories(entry, event, gone, versions.get(entry.port, "") if is_open else "")
                continue
            if not self._may_judge(entry, pk):
                continue
            if gone and (entry.kind != "scan.diff" or self._is_code(entry, PORT_CODES)):
                closed.append((entry.key, f"The host answered a scan and port {entry.port} was not open."))
            elif is_open and self._is_code(entry, ("port-open",)):
                self._looked(entry, ts)
        return closed, members

    def _is_code(self, entry: _Entry, codes) -> bool:
        return entry.kind == "scan.diff" and any(
            entry.key == self.key_for("scan.diff", entry.target, code) for code in codes)

    def _advisories(self, entry: _Entry, event, gone: bool, version: str) -> list[tuple]:
        """The advisories of one outdated service that this scan disproves.

        ExploitGraph maps a banner to a package. The mapping can change the
        version text, so a difference counts only when this scanner read the
        matched version on the same port before the match."""
        now = finding_groups.version_tuple(version)
        if not gone and now is None:
            return []
        out = []
        for row in self.conn.execute(
            "SELECT member, detail, event_id FROM finding_members WHERE finding_key=?", (entry.key,)).fetchall():
            matched = _json(row["detail"]).get("version") or ""
            then = finding_groups.version_tuple(matched)
            if not gone and now == then:
                self._looked(entry, event["ts"])
                continue
            before = self._before(event["sensor_pk"], event["target"], row["event_id"])
            if gone and entry.port in before:
                out.append((entry.target, row, f"The host answered a scan and port {entry.port} was not open."))
            elif not gone and then is not None and finding_groups.version_tuple(before.get(entry.port)) == then:
                out.append((entry.target, row, f"The service now reports version {version[:40]}. "
                                               f"The finding was for {matched[:40]}."))
        return out

    def _before(self, sensor_pk: int, address: str, event_id: int) -> dict[int, str]:
        """{port: version} this scanner read last before an event."""
        key = (sensor_pk, address, event_id)
        if key not in self._seen_versions:
            row = self.conn.execute(
                "SELECT data FROM events WHERE id<? AND id>? AND sensor_pk=? AND target=? AND +kind='scan.host' "
                "ORDER BY id DESC LIMIT 1", (event_id, event_id - EVENT_WINDOW, sensor_pk, address)).fetchone()
            self._seen_versions[key] = _versions(_json(row["data"]).get("raw_services")) if row else {}
        return self._seen_versions[key]

    def services_checked(self, event, data: dict) -> list[tuple[str, str]]:
        """What a web or AI state event closes. It maps each service that got
        every check to the codes that stay open: found again, or not checkable
        on this run. A service that is not listed keeps its findings."""
        closed = []
        for name, kinds, what in (("web_state", ("web.exposure",), "web"),
                                  ("ai_state", ("ai.exposure", "scan.diff"), "AI")):
            state = data.get(name)
            for target, keep in state.items() if isinstance(state, dict) else ():
                if not isinstance(keep, list):
                    continue
                kept = {self.key_for(kind, target, str(code)) for kind in kinds for code in keep}
                for entry in self._at(_address(target)[0]):
                    if entry.target != target or entry.kind not in kinds \
                            or not self._may_judge(entry, event["sensor_pk"]) \
                            or (entry.kind == "scan.diff" and not self._is_code(entry, AI_CODES)):
                        continue
                    if entry.key in kept:
                        self._looked(entry, event["ts"])
                    else:
                        closed.append((entry.key, f"The service answered every {what} check and none reported it."))
        pinned = data.get("mcp_pin_ok")
        for target in pinned if isinstance(pinned, list) else ():
            key = self.key_for("scan.diff", str(target), "mcp-rugpull")
            entry = self.places.get(_address(str(target))[0], {}).get(key)
            if entry is not None and self._may_judge(entry, event["sensor_pk"]):
                closed.append((key, "The MCP tools equal the approved pin again."))
        return closed

    def gone_proof(self, event, data: dict) -> str:
        """Why an ai-gone event is true, or "" when it can be a timeout.

        A new scanner says what it saw. An older one sent the same event for a
        service that timed out, so its own scan.host event must show the host
        with other open ports and without this one."""
        if data.get("proof") == "checked":
            return "The port answered every AI check and no AI service was found."
        if data.get("proof") == "port-closed":
            return "The host answered a scan and the port of the service was not open."
        address, port = _address(event["target"])
        row = self.conn.execute(
            "SELECT id, data FROM events WHERE id<? AND id>? AND sensor_pk=? AND target=? AND +kind='scan.host' "
            "ORDER BY id DESC LIMIT 1",
            (event["id"], event["id"] - EVENT_WINDOW, event["sensor_pk"], address)).fetchone()
        ports = _json(row["data"]).get("ports") if row else None
        if not port or not isinstance(ports, list) or not ports or port in ports:
            return ""
        newer_run = self.conn.execute(
            "SELECT 1 FROM events WHERE id>? AND id<? AND sensor_pk=? AND +kind='scan.run' "
            "AND data LIKE '%\"check\":\"discovery\"%' LIMIT 1", (row["id"], event["id"], event["sensor_pk"])).fetchone()
        return "" if newer_run else "The host answered a scan and the port of the service was not open."

    # .............................................................. one host

    def host_checked(self, event, sensor: str, exposures, scoped, summary=None) -> list[tuple[str, str]]:
        """What a host.inventory event closes. `exposures` maps a check's code
        to the targets it found. A check that did not run is absent from the
        map, and its findings stay open. `summary` is data.automations: a
        container job closes only when the sensor list says containers were read."""
        if not isinstance(exposures, dict):
            return []
        present = {code: {self.key_for("host.exposure", scoped(str(t)), code) for t in exposures[code]}
                   for code in HOST_STATE_CODES if isinstance(exposures.get(code), list)}
        checked = None
        if isinstance(summary, dict) and isinstance(summary.get("checked"), list):
            checked = {s for s in summary["checked"] if isinstance(s, str)}
        # A walk that saw every file also compared each hash with the last one.
        # Had a file changed back, its own event would follow and close it.
        walked = exposures.get("agent-watch-capped") == []
        closed = []
        for entry in self._at(f"host {sensor}"):
            if walked and entry.key in (self.key_for("host.exposure", entry.target, "agent-config-changed"),
                                        self.key_for("host.exposure", entry.target, "agent-config-removed")):
                self._looked(entry, event["ts"])
            for code, keys in present.items():
                if entry.key != self.key_for("host.exposure", entry.target, code):
                    continue
                if code == "ai-automation" and _container_target(entry.target) \
                        and checked is not None and "containers" not in checked:
                    continue  # containers were not read: keep the finding open
                if entry.key in keys:
                    self._looked(entry, event["ts"])
                else:
                    closed.append((entry.key, "The sensor ran this check again on the host and no longer finds it."))
        return closed


class AgentFiles:
    """The hash each watched agent file or unit had before its first open change.

    A change event names the hash before and after. O -> A -> B -> A is still
    changed; only O closes it. The history comes from the events, so a rebuild
    and a live fold agree."""

    # {code: (changed, removed)}: the two codes that share one history.
    FAMILIES = {code: family for family in (("agent-config-changed", "agent-config-removed"),
                                            ("agent-unit-changed", "agent-unit-removed")) for code in family}

    def __init__(self, conn, from_start: bool):
        self.conn, self.from_start = conn, from_start
        self.base: dict[tuple[int, str], str | None] = {}

    @staticmethod
    def _step(base: str | None, code: str, data: dict) -> tuple[str | None, bool]:
        """(base after this event, the file is back). None: no change is open.
        "": the hash before is not known, which nothing can equal."""
        now = "" if code.startswith(("agent-config-removed", "agent-unit-removed")) else str(data.get("sha256") or "")
        if base is None:
            base = str(data.get("previous_sha256") or "")
        return (None, True) if now and now == base else (base, False)

    def returned(self, event, code: str, data: dict, first_seen: str) -> bool:
        """Fold one change event. True when the file has its earlier hash again."""
        key = (event["sensor_pk"], event["target"])
        if key not in self.base:
            self.base[key] = None if self.from_start else self._load(event, first_seen)
        self.base[key], back = self._step(self.base[key], code, data)
        return back

    def _load(self, event, first_seen: str) -> str | None:
        rows = self.conn.execute(
            "SELECT ts, data FROM events WHERE kind='host.exposure' AND sensor_pk=? AND target=? AND id<? "
            "ORDER BY id", (event["sensor_pk"], event["target"], event["id"])).fetchall()
        if first_seen and (not rows or rows[0]["ts"] > first_seen):
            return ""  # retention deleted the first change, so the first hash is lost
        base = None
        for row in rows:
            data = _json(row["data"])
            code = str(data.get("code") or "")
            if code.startswith(("agent-config-", "agent-unit-")):
                base, _ = self._step(base, code, data)
        return base
