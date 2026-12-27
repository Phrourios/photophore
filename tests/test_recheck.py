"""How findings close: one rule for each code, and no close without proof."""
import hashlib
import re
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app import certcheck, db as dbmod, findings, recheck, tls, tools
from app import platform_store as store
from tests.conftest import csrf_of
from tests.test_finding_groups import OLLAMA
from tests.test_findings_rebuild import _old_rules
from tests.test_platform_admin import add, make_sensor

ROOT = Path(__file__).resolve().parent.parent
IP = "192.168.1.10"
AI = f"{IP}:11434"


def discovery(conn, sensor, checked="1-20000", ts=None):
    data = {"target": "192.168.1.0/24", "ports": "top", "check": "discovery", "result_count": 1,
            "started_at": "2026-12-20T10:00:00Z", "ended_at": "2026-12-20T10:05:00Z"}
    if checked:
        data["checked_ports"] = checked
    add(conn, sensor, "scan.run", "info", "192.168.1.0/24", "discovery", data, ts=ts)


def host(conn, sensor, ports, ip=IP, complete=True, ts=None, versions=None, **extra):
    data = {"ports": ports, "raw_services": "\n".join(
        f"{p}\thttp\tollama\t{(versions or {}).get(p, '')}" for p in ports), **extra}
    if complete is not None:
        data["complete"] = complete
    return add(conn, sensor, "scan.host", "info", ip, "host up", data, ts=ts)


def state_run(conn, sensor, ts=None, **state):
    return add(conn, sensor, "scan.run", "info", "1 services", "state", {
        "target": "1 services", "ports": "ai", "check": "state", "result_count": 1,
        "started_at": "2026-12-20T10:00:00Z", "ended_at": "2026-12-20T10:05:00Z", **state}, ts=ts)


def no_auth(conn, sensor, target=AI, ts=None):
    return add(conn, sensor, "ai.exposure", "medium", target, "ollama answers without authentication",
               {"service": "ollama", "finding": "no-auth"}, ts=ts)


def port_open(conn, sensor, port=8080, ts=None):
    return add(conn, sensor, "scan.diff", "low", f"{IP}:{port}", f"port {port}/tcp opened",
               {"change": "port-open"}, ts=ts)


def change(conn, sensor, code, target=AI, sev="medium", ts=None, **data):
    return add(conn, sensor, "scan.diff", sev, target, code, {"change": code, **data}, ts=ts)


def one(conn, where="1=1"):
    findings.derive(conn)
    rows = conn.execute(f"SELECT * FROM findings WHERE {where}").fetchall()
    assert len(rows) == 1, [dict(r) for r in rows]
    return rows[0]


@pytest.fixture()
def hub(client):
    conn = dbmod.get_conn()
    return conn, make_sensor(conn)


# ------------------------------------------------------------------ the table

def _shipped_codes() -> set[tuple[str, str]]:
    """Every (kind, code) that the source can produce, read from the source."""
    out = set(findings.FIXES) - {("vuln.match", "vuln"), ("vuln.validated", "validated")}
    state = (ROOT / "sensors/scanner/photophore_scanner/state.py").read_text()
    run = (ROOT / "sensors/scanner/photophore_scanner/run.py").read_text()
    closers = {"port-closed", "ai-gone", "auth-back", "finding-resolved"}
    changes = set(re.findall(r'"change": "([a-z-]+)"', state + run))
    assert {"port-open", "mcp-rugpull", "ai-gone"} <= changes
    out |= {("scan.diff", c) for c in changes - closers}
    checks = tomllib.loads((ROOT / "sensors/scanner/checks/ai.toml").read_text())["check"]
    flags = {f"flag:{f['json_path']}" for c in checks for f in c.get("flags", [])}
    coded = set(re.findall(r'"((?:mcp-)?no-auth)"\)', (ROOT / "sensors/scanner/photophore_scanner/checks.py").read_text()))
    assert flags and "no-auth" in coded
    out |= {("ai.exposure", c) for c in flags | coded}
    for check in tomllib.loads((ROOT / "sensors/scanner/checks/web.toml").read_text())["check"]:
        out |= {("web.exposure", v) for k, v in check.items() if k.startswith("code")}
    host_codes = set()
    for path in (ROOT / "sensors/host/photophore_host").glob("*.py"):
        host_codes |= set(re.findall(r'"code": f?"([a-z-]+)["{]', path.read_text()))
    assert "agent-config-changed-" in host_codes and "wildcard-bind" in host_codes
    out |= {("host.exposure", c.rstrip("-")) for c in host_codes}
    out |= {("hub.tls", c) for c in re.findall(
        r'"code": "([a-z-]+)"', (ROOT / "app/certcheck.py").read_text())}
    posture = set()
    for path in (ROOT / "app/hypervisors").glob("*.py"):
        text = path.read_text()
        posture |= set(re.findall(r'posture\(\s*"([a-z-]+)"', text))
    from app.hypervisors import common
    posture |= {c for codes in common.NOT_CHECKED_CODES.values() for c in codes}
    assert len(posture) >= 10
    out |= {("hv.posture", c) for c in posture}
    source = (ROOT / "app/findings.py").read_text()
    activity = source[source.index("def ai_activity_finding"):source.index("def _decoy_hosts")]
    out |= {("ai.model_event", c) for c in re.findall(r'return \("([a-z-]+)"', activity)}
    return out


def test_every_shipped_code_has_a_rule():
    missing = sorted(c for c in _shipped_codes() if not recheck.has_rule(*c))
    assert missing == [], "add a rule to app/recheck.py for each new code"


def test_every_finding_kind_has_a_rule_and_an_unknown_code_needs_a_person():
    kinds = {kind for kind, _ in recheck.RULES}
    assert kinds == set(findings._CONFIDENCE_BY_KIND)
    assert not recheck.has_rule("scan.diff", "a-new-change")
    assert recheck.rule_for("scan.diff", "a-new-change").how == "decision"
    assert recheck.rule_for("web.exposure", "my-own-check").how == "state"
    for rule in recheck.RULES.values():
        assert rule.how in ("state", "event", "decision") and rule.closes_when.endswith(".") and rule.checked_by


def test_the_docs_hold_the_same_table():
    page = (ROOT / "docs/FINDINGS-LIFECYCLE.md").read_text()
    table = page.split("<!-- rules:start -->\n")[1].split("<!-- rules:end -->")[0]
    assert table == recheck.table_markdown()


def test_the_code_comes_back_from_the_row(hub):
    conn, scanner = hub
    port_open(conn, scanner)
    add(conn, scanner, "ai.exposure", "low", AI, "x", {"service": "x", "finding": "flag:my.own"})
    act = make_sensor(conn, "act-1", "ai-activity")
    add(conn, act, "ai.request", "info", "gpu", "x", {
        "schema": "photophore.ai.request/1", "service": {"id": "llama-swap"}, "origin": {"key": "k1", "confidence": "exact"},
        "model": {"requested": "m"}})
    store.record_integration_events(conn, "exploitgraph", [
        ("vuln.match", "medium", f"http://{AI}", "x", {"raw_vuln_id": "GO-1", "raw_package": OLLAMA})])
    findings.derive(conn)
    codes = {r["kind"]: recheck.code_of(conn, r) for r in conn.execute("SELECT * FROM findings")}
    assert codes == {"scan.diff": "port-open", "ai.exposure": "flag:my.own", "ai.request": "origin-new",
                     "vuln.match": OLLAMA}
    conn.execute("DELETE FROM events")
    gone = conn.execute("SELECT * FROM findings WHERE kind='ai.exposure'").fetchone()
    assert recheck.code_of(conn, gone) == ""


# ------------------------------------------------------------------ ports

@pytest.mark.parametrize("kw", [
    {"complete": None},             # an older scanner does not say what it checked
    {"complete": False},            # the host timed out, or a sleep proxy answered for it
    {"skipped_ports": [8080]},      # a no_probe port of the native engine
])
def test_a_port_that_was_not_checked_stays_open(hub, kw):
    conn, scanner = hub
    port_open(conn, scanner)
    discovery(conn, scanner)
    host(conn, scanner, [22], **kw)
    row = one(conn)
    assert row["state"] == "open" and row["resolved_at"] == ""


@pytest.mark.parametrize("checked", ["", "22,80", "nonsense", "1-20000,x"])
def test_a_port_outside_the_run_stays_open(hub, checked):
    conn, scanner = hub
    port_open(conn, scanner)
    discovery(conn, scanner, checked)
    host(conn, scanner, [22])
    assert one(conn)["state"] == "open"


def test_a_missed_port_closed_event_is_made_up_by_the_next_scan(hub):
    conn, scanner = hub
    port_open(conn, scanner, ts="2026-12-20T09:00:00Z")
    findings.derive(conn)
    discovery(conn, scanner)
    host(conn, scanner, [22, 8080], ts="2026-12-20T10:00:00Z")
    row = one(conn)
    assert (row["state"], row["last_checked_at"]) == ("open", "2026-12-20T10:00:00Z")
    host(conn, scanner, [22], ip="192.168.1.11")  # another host says nothing
    assert one(conn)["state"] == "open"
    proof = host(conn, scanner, [22], ts="2026-12-20T11:00:00Z")  # in a later batch than its discovery run
    row = one(conn)
    assert (row["state"], row["resolved_at"], row["resolved_event_id"]) == (
        "resolved", "2026-12-20T11:00:00Z", proof)
    assert "8080 was not open" in row["resolved_reason"] and row["last_checked_at"] == row["resolved_at"]


def test_a_new_sighting_clears_the_resolved_columns(hub):
    conn, scanner = hub
    port_open(conn, scanner)
    discovery(conn, scanner)
    host(conn, scanner, [22])
    assert one(conn)["resolved_event_id"]
    port_open(conn, scanner)
    row = one(conn)
    assert (row["state"], row["resolved_at"], row["resolved_event_id"], row["resolved_reason"]) == ("open", "", None, "")


def test_a_closed_port_closes_the_service_findings_but_not_the_news(hub):
    conn, scanner = hub
    no_auth(conn, scanner)
    add(conn, scanner, "web.exposure", "high", AI, "x", {"code": "git-exposed"})
    for code in ("auth-lost", "mcp-tools-changed", "mcp-rugpull", "model-digest-changed"):
        change(conn, scanner, code)
    discovery(conn, scanner)
    host(conn, scanner, [22])
    findings.derive(conn)
    still = {recheck.code_of(conn, r) for r in conn.execute("SELECT * FROM findings WHERE state='open'")}
    assert still == {"mcp-tools-changed", "mcp-rugpull", "model-digest-changed"}


def test_another_active_scanner_closes_nothing_until_the_first_is_revoked(hub):
    conn, scanner = hub
    other = make_sensor(conn, "scanner-2")
    port_open(conn, scanner)
    no_auth(conn, scanner)
    discovery(conn, other)
    host(conn, other, [22])
    state_run(conn, other, ai_state={AI: []})
    findings.derive(conn)
    assert findings.open_high_count(conn) == 0
    assert {r["state"] for r in conn.execute("SELECT state FROM findings")} == {"open"}
    store.revoke_sensor(conn, scanner["id"])
    host(conn, other, [22])
    findings.derive(conn)
    assert {r["state"] for r in conn.execute("SELECT state FROM findings")} == {"resolved"}


def test_scan_events_do_not_query_the_findings_table_for_each_host(hub):
    conn, scanner = hub
    port_open(conn, scanner)
    findings.derive(conn)
    discovery(conn, scanner)
    for i in range(40):
        host(conn, scanner, [22], ip=f"192.168.1.{100 + i}")
    seen = []
    conn.set_trace_callback(seen.append)
    findings.derive(conn)
    conn.set_trace_callback(None)
    assert len([s for s in seen if "FROM findings" in s]) < 12
    assert len([s for s in seen if "SELECT data FROM events WHERE id=" in s]) == 0


# ------------------------------------------------------------------ AI services

def test_an_ai_service_that_timed_out_is_not_gone(hub):
    conn, scanner = hub
    no_auth(conn, scanner)
    change(conn, scanner, "ai-gone", sev="info")
    assert one(conn)["state"] == "open"
    # An older scanner shows the host in the same run with the port still open.
    discovery(conn, scanner, "")
    host(conn, scanner, [22, 11434], complete=None)
    change(conn, scanner, "ai-gone", sev="info")
    assert one(conn)["state"] == "open"
    host(conn, scanner, [], complete=None)  # nmap gave up on the host
    change(conn, scanner, "ai-gone", sev="info")
    assert one(conn)["state"] == "open"


def test_ai_gone_closes_when_the_same_old_run_shows_the_port_closed(hub):
    conn, scanner = hub
    no_auth(conn, scanner)
    discovery(conn, scanner, "")
    host(conn, scanner, [22], complete=None)
    discovery(conn, scanner, "")  # the next run did not see the host
    change(conn, scanner, "ai-gone", sev="info")
    assert one(conn)["state"] == "open"
    host(conn, scanner, [22], complete=None)
    proof = change(conn, scanner, "ai-gone", sev="info")
    row = one(conn)
    assert (row["state"], row["resolved_event_id"]) == ("resolved", proof)


def test_ai_state_closes_only_what_a_complete_check_left_out(hub):
    conn, scanner = hub
    no_auth(conn, scanner)
    add(conn, scanner, "ai.exposure", "low", AI, "x", {"service": "x", "finding": "flag:running"})
    change(conn, scanner, "auth-lost", sev="high")
    change(conn, scanner, "mcp-tools-changed")
    for state in ({}, {"192.168.1.11:11434": []}, {AI: "no"}, {AI: ["no-auth", "flag:running", "auth-lost"]}):
        state_run(conn, scanner, ai_state=state)
    findings.derive(conn)
    assert {r["state"] for r in conn.execute("SELECT state FROM findings")} == {"open"}
    state_run(conn, scanner, ai_state={AI: ["flag:running"]})
    findings.derive(conn)
    still = {recheck.code_of(conn, r) for r in conn.execute("SELECT * FROM findings WHERE state='open'")}
    assert still == {"flag:running", "mcp-tools-changed"}


def test_a_rugpull_closes_only_when_the_pinned_tools_are_back(hub):
    conn, scanner = hub
    change(conn, scanner, "mcp-rugpull", sev="high")
    state_run(conn, scanner, ai_state={AI: []}, mcp_pin_ok=[])
    assert one(conn)["state"] == "open"
    state_run(conn, scanner, ai_state={AI: []}, mcp_pin_ok=[AI])
    assert one(conn)["state"] == "resolved"


def test_news_needs_a_person(hub):
    conn, scanner = hub
    for code in ("host-new", "models-added", "model-digest-changed", "mcp-tools-changed"):
        change(conn, scanner, code)
        assert recheck.rule_for("scan.diff", code).how == "decision"
    discovery(conn, scanner)
    host(conn, scanner, [22])
    state_run(conn, scanner, ai_state={AI: []}, mcp_pin_ok=[AI])
    findings.derive(conn)
    assert {(r["state"], r["last_checked_at"]) for r in conn.execute("SELECT * FROM findings")} == {("open", "")}


# ------------------------------------------------------------------ outdated services

def match(conn, *ids, version="0.12.6"):
    store.record_integration_events(conn, "exploitgraph", [
        ("vuln.match", "medium", f"http://{AI}", "x",
         {"raw_vuln_id": i, "raw_package": OLLAMA, "raw_version": version}) for i in ids])


def test_another_version_or_a_closed_port_closes_the_outdated_service(hub):
    conn, scanner = hub
    discovery(conn, scanner)
    host(conn, scanner, [11434], versions={11434: "0.12.6"})
    match(conn, "GO-1", "GO-2")
    assert one(conn)["state"] == "open"
    host(conn, scanner, [11434], versions={11434: ""})        # the version probe timed out
    host(conn, scanner, [11434], versions={11434: "v0.12.6"})  # the same version, written differently
    host(conn, scanner, [22], complete=False)
    assert one(conn)["state"] == "open"
    proof = host(conn, scanner, [11434], versions={11434: "0.13.2"})
    row = one(conn)
    assert (row["state"], row["resolved_event_id"]) == ("resolved", proof)
    assert "version 0.13.2" in row["resolved_reason"]
    host(conn, scanner, [11434], versions={11434: "0.12.6"})
    match(conn, "GO-1")
    assert one(conn)["state"] == "open"
    host(conn, scanner, [22])
    assert one(conn)["state"] == "resolved"


def test_a_mapped_version_that_never_equalled_the_banner_is_no_proof(hub):
    conn, scanner = hub
    discovery(conn, scanner)
    host(conn, scanner, [11434], versions={11434: "9.1"})
    match(conn, "GO-1", version="0.12.6")
    host(conn, scanner, [11434], versions={11434: "9.1"})
    assert one(conn)["state"] == "open"


# ------------------------------------------------------------------ host sensor

def exposed(conn, sensor, target, code, **data):
    return add(conn, sensor, "host.exposure", "medium", target, code, {"code": code, **data})


def inventory(conn, sensor, exposures):
    return add(conn, sensor, "host.inventory", "info", sensor["name"], "inventory", {"exposures": exposures})


def test_the_agent_file_checks_close_by_state(client):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "host-a", "host")
    long = "/home/u/" + "x" * 248  # the hub cuts the scoped target at 256 characters
    exposed(conn, sensor, long, "agent-file-too-large")
    inventory(conn, sensor, {"agent-watch-capped": []})
    inventory(conn, sensor, {"agent-file-too-large": [long]})
    row = one(conn)
    assert row["state"] == "open" and row["last_checked_at"]
    inventory(conn, sensor, {"agent-file-too-large": []})
    assert one(conn)["state"] == "resolved"


def edited(conn, sensor, old, new, target="/home/u/AGENTS.md", ts=None):
    """One change event from content `old` to `new`; "" is no file."""
    old, new = (hashlib.sha256(x.encode()).hexdigest() if x else "" for x in (old, new))
    code = f"agent-config-changed-{new[:12]}" if new else f"agent-config-removed-{old[:12]}"
    data = {k: v for k, v in (("sha256", new), ("previous_sha256", old)) if v}
    return add(conn, sensor, "host.exposure", "medium", target, code, {"code": code, **data}, ts=ts)


@pytest.mark.parametrize("each", [True, False])
def test_an_agent_file_closes_with_its_first_hash_only(client, each):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "host-a", "host")
    step = (lambda: findings.derive(conn)) if each else (lambda: None)
    for old, new in (("O", "A"), ("A", "B"), ("B", "A")):
        edited(conn, sensor, old, new)
        step()
    assert one(conn)["state"] == "open"  # A is one of the changes, not the start
    proof = edited(conn, sensor, "A", "O")
    row = one(conn)
    assert (row["state"], row["resolved_event_id"]) == ("resolved", proof)
    edited(conn, sensor, "O", "A")
    assert one(conn)["state"] == "open"


def test_a_complete_walk_is_a_check_of_a_changed_file(client):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "host-a", "host")
    edited(conn, sensor, "O", "A", ts="2026-12-20T01:00:00Z")
    add(conn, sensor, "host.inventory", "info", "host-a", "x",
        {"exposures": {"agent-watch-capped": ["/home/u"]}}, ts="2026-12-20T02:00:00Z")
    assert one(conn)["last_checked_at"] == "2026-12-20T01:00:00Z"
    add(conn, sensor, "host.inventory", "info", "host-a", "x",
        {"exposures": {"agent-watch-capped": []}}, ts="2026-12-20T03:00:00Z")
    row = one(conn)
    assert (row["state"], row["last_checked_at"]) == ("open", "2026-12-20T03:00:00Z")


def test_a_removed_agent_file_that_comes_back(client):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "host-a", "host")
    edited(conn, sensor, "O", "")
    findings.derive(conn)
    edited(conn, sensor, "", "O")
    assert one(conn)["state"] == "resolved"  # restored: no second finding for the "added" event
    edited(conn, sensor, "O", "")
    findings.derive(conn)
    edited(conn, sensor, "", "X")
    findings.derive(conn)
    states = {recheck.code_of(conn, r): r["state"] for r in conn.execute("SELECT * FROM findings")}
    assert states == {"agent-config-removed": "resolved", "agent-config-changed": "open"}


def test_a_lost_first_hash_closes_nothing(client):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "host-a", "host")
    edited(conn, sensor, "O", "A", "/f", ts="2026-12-01T00:00:00Z")
    findings.derive(conn)
    edited(conn, sensor, "A", "B", "/f")
    findings.derive(conn)
    conn.execute("DELETE FROM events WHERE ts='2026-12-01T00:00:00Z'")  # retention
    conn.commit()
    edited(conn, sensor, "B", "A", "/f")
    assert one(conn)["state"] == "open"


# ------------------------------------------------------------------ rebuild

COLUMNS = ("key", "kind", "severity", "target", "title", "state", "first_seen", "last_seen", "last_checked_at",
           "resolved_at", "resolved_event_id", "resolved_reason", "evidence_event_ids")


def test_a_rebuild_gives_the_same_result_as_live_folding(client, monkeypatch):
    conn = dbmod.get_conn()
    monkeypatch.setattr(findings, "DERIVE_CHUNK", 3)
    scanner, box = make_sensor(conn), make_sensor(conn, "host-a", "host")
    clock = iter(f"2026-12-20T{h:02d}:{m:02d}:00Z" for h in range(24) for m in range(60))
    current = {"ts": ""}
    monkeypatch.setattr(store, "now_iso", lambda: current["ts"])
    monkeypatch.setattr("tests.test_platform_admin.iso", lambda offset_s=0: current["ts"])

    def integration(kind, sev="medium", source="exploitgraph", target=f"http://{AI}", **data):
        store.record_integration_events(conn, source, [(kind, sev, target, "x", data)])

    guest = {"code": "nic-firewall-off", "node": "pve", "nic": "net0", "bridge": "vmbr0"}
    steps = [
        lambda: discovery(conn, scanner),
        lambda: host(conn, scanner, [22, 8080, 11434], versions={11434: "0.12.6"}),
        lambda: port_open(conn, scanner),
        lambda: no_auth(conn, scanner),
        lambda: change(conn, scanner, "auth-lost", sev="high"),
        lambda: change(conn, scanner, "mcp-rugpull", sev="high"),
        lambda: integration("vuln.match", raw_vuln_id="GO-1", raw_package=OLLAMA, raw_version="0.12.6"),
        lambda: integration("vuln.match", "high", raw_vuln_id="GO-2", raw_package=OLLAMA, raw_version="0.12.6"),
        lambda: integration("hv.posture", source="pve", target="a", vmid=1, **guest),
        lambda: integration("hv.posture", source="pve", target="b", vmid=2, **guest),
        lambda: edited(conn, box, "O", "A"),
        lambda: exposed(conn, box, "0.0.0.0:11434", "wildcard-bind"),
        lambda: change(conn, scanner, "ai-gone", sev="info"),
        lambda: state_run(conn, scanner, ai_state={AI: ["no-auth", "auth-lost"]}),
        lambda: integration("vuln.clear", "info", raw_vuln_id="GO-1", raw_package=OLLAMA),
        lambda: integration("hv.posture", "info", source="pve", target="a", clear=True, vmid=1, **guest),
        lambda: inventory(conn, box, {"wildcard-bind": ["0.0.0.0:11434"]}),
        lambda: host(conn, scanner, [22, 11434], versions={11434: "0.13.0"}),
        lambda: integration("vuln.clear", "info", raw_vuln_id="GO-2", raw_package=OLLAMA),
        lambda: state_run(conn, scanner, ai_state={AI: ["no-auth"]}, mcp_pin_ok=[AI]),
        lambda: integration("hv.posture", "info", source="pve", target="b", clear=True, vmid=2, **guest),
        lambda: edited(conn, box, "A", "O"),
        lambda: inventory(conn, box, {"wildcard-bind": []}),
        lambda: port_open(conn, scanner),
    ]
    for step in steps:
        current["ts"] = next(clock)
        step()
        findings.derive(conn)

    def table():
        return [tuple(r[c] for c in COLUMNS) for r in conn.execute("SELECT * FROM findings ORDER BY key")]

    live = table()
    assert len(live) == 8 and {r[5] for r in live} == {"open", "resolved"}
    assert sum(1 for r in live if r[5] == "resolved" and r[10]) == 6
    _old_rules(conn)
    findings.rebuild(conn)
    assert table() == live


def test_a_rebuild_keeps_a_suppressed_group_suppressed(client):
    conn = dbmod.get_conn()
    for i, ts in enumerate(("2026-12-20T01:00:00Z", "2026-12-20T02:00:00Z", "2026-12-20T03:00:00Z")):
        match(conn, f"GO-{i}")
        conn.execute("UPDATE events SET ts=? WHERE id=(SELECT MAX(id) FROM events)", (ts,))
        conn.commit()
        findings.derive(conn)
    findings.suppress(conn, one(conn)["id"])
    findings.rebuild(conn)
    assert one(conn)["state"] == "suppressed"


# ------------------------------------------------------------------ by hand, pages, tools

def test_closing_by_hand_says_so_and_reopening_clears_it(hub):
    conn, scanner = hub
    port_open(conn, scanner)
    pk = one(conn)["id"]
    findings.set_state(conn, pk, "resolved")
    row = one(conn)
    assert row["resolved_reason"] == findings.BY_HAND and row["resolved_at"] and row["resolved_event_id"] is None
    findings.set_state(conn, pk, "open")
    row = one(conn)
    assert (row["resolved_at"], row["resolved_reason"]) == ("", "")


def test_the_page_says_how_it_closes_and_links_the_proof(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    port_open(conn, scanner)
    pk = one(conn)["id"]
    page = admin_client.get(f"/findings/{pk}").text
    assert "Closes when" in page and "looked at this port" in page and "Last check" in page
    discovery(conn, scanner)
    proof = host(conn, scanner, [22])
    page = admin_client.get(f"/findings/{pk}").text
    assert "Why it closed" in page and f'href="#event-{proof}"' in page and f'id="event-{proof}"' in page
    assert "1 closed in the last 7 days" in admin_client.get("/findings").text
    conn.execute("DELETE FROM events WHERE id=?", (proof,))
    conn.commit()
    page = admin_client.get(f"/findings/{pk}").text
    assert f'href="#event-{proof}"' not in page and "retention window" in page
    change(conn, scanner, "mcp-tools-changed")
    news = one(conn, "state='open'")["id"]
    assert "It needs a person" in admin_client.get(f"/findings/{news}").text
    admin_client.post("/findings/resolve", data={"csrf": csrf_of(admin_client), "finding_pk": news})
    assert "A person closed it." in admin_client.get(f"/findings/{news}").text


def test_an_unreadable_certificate_does_not_close_an_expired_one(admin_client, tmp_path):
    conn = dbmod.get_conn()
    directory = tmp_path / "tls"
    tls.init_ca(directory)
    _, cert = tls.issue_server(directory, "hub", dns_names=["hub.local"], days=1)
    env, later = {"PHOTOPHORE_TLS_CERT": str(cert)}, datetime.now(timezone.utc) + timedelta(days=3)
    certcheck.check(conn, environ=env, now=later)
    assert "expired" in one(conn)["title"]
    good = cert.read_bytes()
    cert.write_text("not a certificate")
    assert certcheck.check(conn, environ=env, now=later) == 1
    assert certcheck.check(conn, environ=env, now=later) == 0
    findings.derive(conn)
    assert {r["state"] for r in conn.execute("SELECT state FROM findings")} == {"open"}
    cert.write_bytes(good)
    certcheck.check(conn, environ=env, now=datetime.now(timezone.utc) - timedelta(minutes=1))
    findings.derive(conn)
    left = {recheck.code_of(conn, r): r["state"] for r in conn.execute("SELECT * FROM findings")}
    assert left["hub-cert-expired"] == left["hub-cert-unreadable"] == "resolved"


def test_closed_since_counts_the_window_only(hub):
    conn, scanner = hub
    port_open(conn, scanner)
    findings.set_state(conn, one(conn)["id"], "resolved")
    now = datetime.now(timezone.utc)
    assert recheck.closed_since(conn) == 1
    assert recheck.closed_since(conn, now=now + timedelta(days=8)) == 0


def test_the_tool_counts_every_state_whatever_the_filter(hub):
    conn, scanner = hub
    port_open(conn, scanner, 8080)
    port_open(conn, scanner, 8081)
    no_auth(conn, scanner)
    discovery(conn, scanner)
    host(conn, scanner, [22, 8081])
    findings.derive(conn)
    doc = tools.tool_list_findings(conn, {"status": "open", "severity": "low"})["structuredContent"]
    counts = doc["counts"]
    assert counts["by_state"] == {"open": 1, "resolved": 2, "suppressed": 0}
    assert counts["filtered_by_state"] == {"open": 1, "resolved": 0, "suppressed": 0}
    assert counts["closed_last_7_days"] == 2 and doc["total"] == 1
    got = tools.tool_get_finding(conn, {"id": doc["findings"][0]["id"]})["structuredContent"]["finding"]
    assert got["code"] == "port-open" and got["closes_by"] == "state" and got["closes_when"]


def host_event(conn, sensor, code, target, sev="medium", **data):
    return add(conn, sensor, "host.exposure", sev, target, code, {"code": code, "path": target, **data})


def test_a_unit_closes_when_its_first_hash_is_back(client):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "host-a", "host")
    unit = "/etc/systemd/system/agent.service"
    host_event(conn, sensor, "agent-unit-changed", unit, sha256="b" * 64, previous_sha256="a" * 64)
    findings.derive(conn)
    host_event(conn, sensor, "agent-unit-changed", unit, sha256="c" * 64, previous_sha256="b" * 64)
    assert one(conn)["state"] == "open"
    host_event(conn, sensor, "agent-unit-changed", unit, sha256="a" * 64, previous_sha256="c" * 64)
    assert one(conn)["state"] == "resolved"


def test_a_new_unit_never_closes_by_a_later_change(client):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "host-a", "host")
    unit = "/etc/systemd/system/agent.service"
    host_event(conn, sensor, "agent-unit-changed", unit, sha256="a" * 64, previous_sha256="")
    findings.derive(conn)
    host_event(conn, sensor, "agent-unit-changed", unit, sha256="b" * 64, previous_sha256="a" * 64)
    findings.derive(conn)
    host_event(conn, sensor, "agent-unit-changed", unit, sha256="a" * 64, previous_sha256="b" * 64)
    assert one(conn)["state"] == "open"


def test_a_folder_that_comes_back_closes_only_its_removal(client):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "host-a", "host")
    host_event(conn, sensor, "agent-folder-removed", "/home/u/.claude/skills/x")
    findings.derive(conn)
    host_event(conn, sensor, "agent-folder-changed", "/home/u/.claude/skills/x")
    findings.derive(conn)
    states = {recheck.code_of(conn, r): r["state"] for r in conn.execute("SELECT * FROM findings")}
    assert states == {"agent-folder-removed": "resolved", "agent-folder-changed": "open"}


@pytest.mark.parametrize("from_0_4_0", [False, True])
def test_a_rebuild_keeps_what_a_person_closed_until_it_is_reported_again(client, from_0_4_0):
    from app import audit

    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "host-a", "host")
    host_event(conn, sensor, "agent-project-new", "/home/u/projects/x")
    host_event(conn, sensor, "agent-project-new", "/home/u/projects/y")
    findings.derive(conn)
    row = conn.execute("SELECT * FROM findings WHERE target LIKE '%/x'").fetchone()
    findings.set_state(conn, row["id"], "resolved")
    audit.record(conn, "owner", "finding.resolved", row["key"], None, "")
    if from_0_4_0:  # that version kept no reason and no time
        conn.execute("UPDATE findings SET resolved_at='', resolved_reason=''")
        conn.commit()

    def states():
        return {r["target"][-1]: r["state"] for r in conn.execute("SELECT * FROM findings")}

    findings.rebuild(conn)
    findings.rebuild(conn)
    assert states() == {"x": "resolved", "y": "open"}
    host_event(conn, sensor, "agent-project-new", "/home/u/projects/x")
    findings.derive(conn)
    findings.rebuild(conn)
    assert states() == {"x": "open", "y": "open"}


def test_a_container_automation_stays_open_until_containers_are_read(client):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "host-a", "host")
    host_event(conn, sensor, "ai-automation", "timer/nightly/abcdef", trigger="timer", name="nightly",
               ai_use="calls", enabled=True)
    host_event(conn, sensor, "ai-automation", "container/worker/abc123", trigger="container", name="worker",
               ai_use="calls", enabled=True, image="python:3.12", compose_project="team", labels=[],
               schedule_facts=[])
    findings.derive(conn)

    def states():
        return {r["target"].split(" ", 1)[1]: r["state"] for r in conn.execute("SELECT target, state FROM findings")}

    assert states() == {"timer/nightly/abcdef": "open", "container/worker/abc123": "open"}
    # Host jobs were checked, but the sensor did not read containers: only the host finding closes.
    add(conn, sensor, "host.inventory", "info", "host-a", "inventory", {
        "exposures": {"ai-automation": []},
        "automations": {"checked": ["systemd", "cron"],
                        "not_checked": [{"source": "containers", "why": "schedules and code inside containers are not read"}]}})
    findings.derive(conn)
    assert states() == {"timer/nightly/abcdef": "resolved", "container/worker/abc123": "open"}
    # The next pass reads containers and no longer finds the container job.
    add(conn, sensor, "host.inventory", "info", "host-a", "inventory", {
        "exposures": {"ai-automation": []},
        "automations": {"checked": ["systemd", "cron", "containers"], "not_checked": []}})
    findings.derive(conn)
    assert states() == {"timer/nightly/abcdef": "resolved", "container/worker/abc123": "resolved"}
