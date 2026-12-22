"""Host findings belong to one host and close when the exposure is gone."""
from app import db as dbmod, findings, learning, ui
from tests.test_findings_rebuild import _old_rules
from tests.test_host_sensor import build_proc, make_cfg
from tests.test_platform_admin import add, make_sensor
from photophore_host import collect as collectmod


def expose(conn, host, target=":::9090", code="wildcard-bind"):
    add(conn, host, "host.exposure", "high", target,
        f"{target} listens on every interface", {"code": code})


def inventory(conn, host, exposures=None):
    data = {"raw_listeners": "", "raw_processes": ""}
    if exposures is not None:
        data["exposures"] = exposures
    add(conn, host, "host.inventory", "info", host["name"], "inventory", data)


def states(conn):
    return {r["target"]: r["state"] for r in conn.execute("SELECT * FROM findings")}


def test_the_same_port_on_two_hosts_is_two_findings(admin_client):
    conn = dbmod.get_conn()
    for name in ("host-a", "host-b"):
        expose(conn, make_sensor(conn, name, "host"))
    findings.derive(conn)
    assert states(conn) == {"host-a :::9090": "open", "host-b :::9090": "open"}


def test_a_fixed_exposure_resolves_on_its_own_host_only(admin_client):
    conn = dbmod.get_conn()
    a, b = make_sensor(conn, "host-a", "host"), make_sensor(conn, "host-b", "host")
    expose(conn, a)
    expose(conn, b)
    inventory(conn, a, {"wildcard-bind": []})
    findings.derive(conn)
    assert states(conn) == {"host-a :::9090": "resolved", "host-b :::9090": "open"}
    expose(conn, a)
    findings.derive(conn)
    assert states(conn)["host-a :::9090"] == "open"


def test_a_check_that_did_not_run_resolves_nothing(admin_client):
    conn = dbmod.get_conn()
    host = make_sensor(conn, "host-a", "host")
    expose(conn, host)
    expose(conn, host, "ufw/11434", "ufw-ai-allow")
    for exposures in (None, {}, {"docker-wildcard-publish": []}, {"wildcard-bind": "no"},
                      {"wildcard-bind": [":::9090"]}):
        inventory(conn, host, exposures)
        findings.derive(conn)
        assert set(states(conn).values()) == {"open"}
    inventory(conn, host, {"ufw-ai-allow": []})
    findings.derive(conn)
    assert states(conn) == {"host-a :::9090": "open", "host-a ufw/11434": "resolved"}


def test_an_agent_file_finding_is_not_state(admin_client):
    conn = dbmod.get_conn()
    host = make_sensor(conn, "host-a", "host")
    expose(conn, host, "/root/CLAUDE.md", "agent-config-changed-0123456789ab")
    inventory(conn, host, {code: [] for code in findings.HOST_STATE_CODES})
    findings.derive(conn)
    assert states(conn) == {"host-a /root/CLAUDE.md": "open"}
    assert ui.short_path("host-a /home/u/.claude/CLAUDE.md") == "host-a ~/.claude/CLAUDE.md"


def test_the_sensor_lists_what_each_completed_check_found(tmp_path):
    proc = build_proc(tmp_path / "proc")
    events = collectmod.collect(make_cfg(tmp_path, proc))
    found = events[0]["data"]["exposures"]
    assert found == {"wildcard-bind": sorted(
        [e["target"] for e in events if e["data"].get("code") == "wildcard-bind"],
        key=[e["target"] for e in events[1:]].index)}
    assert found["wildcard-bind"]
    empty = tmp_path / "empty"
    empty.mkdir()
    assert collectmod.collect(make_cfg(tmp_path, empty))[0]["data"]["exposures"] == {}


def test_a_suppression_survives_the_new_key(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    host = make_sensor(conn, "host-a", "host")
    monkeypatch.setattr(findings, "scoped_target", lambda kind, sensor, target: target)
    expose(conn, host)
    findings.derive(conn)
    findings.suppress(conn, findings.list_findings(conn)[0]["id"])
    monkeypatch.undo()
    _old_rules(conn)
    findings.rebuild(conn)
    assert states(conn) == {"host-a :::9090": "suppressed"}


def test_a_rules_change_does_not_alert_again_in_production(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    host = make_sensor(conn, "host-a", "host")
    monkeypatch.setattr(findings, "scoped_target", lambda kind, sensor, target: target)
    expose(conn, host)
    findings.derive(conn)
    learning.end_early(conn, "admin")
    learning.start_production(conn, "admin")
    before = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    monkeypatch.undo()
    _old_rules(conn)
    findings.rebuild(conn)
    findings.derive(conn)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == before
    expose(conn, make_sensor(conn, "host-b", "host"))
    findings.derive(conn)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == before + 1
