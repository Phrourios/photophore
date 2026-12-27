"""Learning period, baseline review, production triggers and re-learn.

A 14-day simulation uses an injected clock and fixture events only. No
network calls are made.
"""
import json
import uuid
from datetime import datetime, timezone

from app import alerts, audit, config, db as dbmod, findings, learning
from app import platform_store as store
from tests.conftest import csrf_of
from tests.test_platform_admin import add, make_sensor

START = datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()
DAY = 86400


def iso(epoch):
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def set_clock(monkeypatch):
    clock = {"now": START}
    monkeypatch.setattr(learning, "_CLOCK", lambda: clock["now"])
    return clock


def alert_rows(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY id").fetchall()]


def audit_actions(conn):
    return [r["action"] for r in conn.execute("SELECT action FROM audit_log ORDER BY id").fetchall()]


def learning_fixtures(conn, clock):
    scanner = make_sensor(conn)
    host = make_sensor(conn, "host-1", "host")
    unifi = make_sensor(conn, "unifi-1", "unifi")
    stamp = iso(clock["now"])
    add(conn, scanner, "scan.host", "info", "192.168.1.10",
        "baseline: host up with 2 open TCP ports", {
            "mac": "aa:bb:cc:dd:ee:01", "vendor": "lab", "ports": [8080, 11434],
            "ai_ports": [], "raw_services": "8080\thttp\tnginx\t1.25\n11434\tollama\tollama\t0.12",
        }, ts=stamp)
    add(conn, host, "host.inventory", "info", "host-1",
        "host inventory: 1 listeners, 1 AI processes", {
            "listeners": 1, "ai_processes": 1, "listening_ports": [11434],
            "raw_listeners": "tcp 127.0.0.1:11434 pid=10 ollama",
            "raw_processes": "10 uid=0 ollama listen=11434 /usr/bin/ollama",
        }, ts=stamp)
    add(conn, unifi, "net.flow.rollup", "info", "192.168.1.20", "flow rollup", {
        "dim": {"client": "192.168.1.20", "dest": "api.openai.com", "bucket": "top"},
        "count": 2, "bytes_in": 100, "bytes_out": 50,
    }, ts=stamp)
    add(conn, scanner, "web.exposure", "medium", "192.168.1.10:8080",
        "Directory listing is open at /", {
            "code": "directory-listing", "path": "/", "fix": "Disable autoindex.",
        }, ts=stamp)
    add(conn, scanner, "scan.diff", "medium", "192.168.1.10:11434",
        "ollama MCP tool list changed", {
            "change": "mcp-tools-changed", "raw_tools": "new_tool", "tools": 1,
        }, ts=stamp)
    add(conn, scanner, "ai.exposure", "high", "192.168.1.10:9090",
        "llama-swap found, auth none", {
            "service": "llama-swap", "auth": "none", "finding": "no-auth",
        }, ts=stamp)
    return scanner, host, unifi


class _Response:
    status_code = 204
    content = b""


class _Client:
    calls = []

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, method, url, **kwargs):
        _Client.calls.append((method, url, kwargs))
        return _Response()


def test_never_normal_table_covers_every_class_and_no_learnable_class():
    names = {rule["name"] for rule in learning.NEVER_NORMAL}
    assert names == {
        "exposure.internet", "web.secret-exposed", "ai.no-auth", "pot.hit",
        "vuln.validated", "sensor.key-failure", "audit.chain-broken",
        "findings.paused",
    }
    samples = [
        ("scan.diff", "port-open", {"exposure": "internet"}, "exposure.internet"),
        ("ext.finding", "open", {"exposure": "internet"}, "exposure.internet"),
        ("web.exposure", "git-exposed", {}, "web.secret-exposed"),
        ("web.exposure", "env-exposed", {}, "web.secret-exposed"),
        ("web.exposure", "backup-exposed", {}, "web.secret-exposed"),
        ("ai.exposure", "no-auth", {}, "ai.no-auth"),
        ("ai.exposure", "mcp-no-auth", {}, "ai.no-auth"),
        ("ai.exposure", "flag:features.auth", {}, "ai.no-auth"),
        ("scan.diff", "auth-lost", {}, "ai.no-auth"),
        ("pot.hit", "pot-hit", {}, "pot.hit"),
        ("vuln.validated", "validated", {}, "vuln.validated"),
        ("sensor.health", "key-failure", {}, "sensor.key-failure"),
        ("sensor.health", "ok", {"tamper": True}, "sensor.key-failure"),
        ("sensor.tamper", "", {}, "sensor.key-failure"),
        ("audit.chain", "broken", {}, "audit.chain-broken"),
        ("hub.findings", "rules-stale", {}, "findings.paused"),
    ]
    for kind, code, data, expected in samples:
        assert learning.never_normal_rule(kind, code, data) == expected, (kind, code, data)
        assert learning.learnable_class(kind, code, data) == "", (kind, code, data)
    quiet = [
        ("scan.diff", "port-open", {}),
        ("web.exposure", "directory-listing", {}),
        ("ai.exposure", "flag:running", {}),
        ("host.exposure", "wildcard-bind", {}),
        ("sensor.health", "", {"status": "ok"}),
        ("pot.session", "", {}),
    ]
    for kind, code, data in quiet:
        assert learning.is_never_normal(kind, code, data) is False, (kind, code, data)
    assert learning.learnable_class("scan.diff", "port-open", {}) == "service"
    assert learning.learnable_class("scan.diff", "host-new", {}) == "host"
    assert learning.learnable_class("vuln.match", "vuln", {}) == "integration"
    assert learning.learnable_class("web.exposure", "directory-listing", {}) == "service"


def test_learning_records_everything_but_sends_only_never_normal(admin_client, monkeypatch):
    monkeypatch.setattr(config, "ALERT_WEBHOOK", "https://hooks.example.test/x")
    monkeypatch.setattr(config, "ALERT_CHANNELS", "")
    monkeypatch.setitem(config.EGRESS_ALLOWLIST, "hooks.example.test", "test")
    clock = set_clock(monkeypatch)
    conn = dbmod.get_conn()
    assert learning.state(conn)["mode"] == "learning"
    learning_fixtures(conn, clock)
    findings.derive(conn)

    # Nothing is hidden: every finding is stored and listed.
    rows = findings.list_findings(conn)
    assert {r["kind"] for r in rows} == {"web.exposure", "scan.diff", "ai.exposure"}
    learned = {r["kind"]: r["learned"] for r in rows}
    assert learned["web.exposure"] is True and learned["scan.diff"] is True
    assert learned["ai.exposure"] is False  # never normal, not learned

    by_kind = {a["kind"]: a for a in alert_rows(conn)}
    assert set(by_kind) == {"web.exposure", "scan.diff", "ai.exposure"}
    assert by_kind["web.exposure"]["delivery"] == "learning"
    assert by_kind["scan.diff"]["delivery"] == "learning"
    assert by_kind["ai.exposure"]["delivery"] == "pending"

    # Deliver pending: only the never-normal alert reaches a channel.
    admin_id = conn.execute("SELECT id FROM users WHERE is_admin=1").fetchone()[0]
    _Client.calls.clear()
    result = alerts.deliver_pending(conn, admin_id, client_factory=_Client)
    assert result["sent"] == 1 and len(_Client.calls) == 1
    after = {a["kind"]: a for a in alert_rows(conn)}
    assert after["ai.exposure"]["delivery"] == "sent"
    assert after["web.exposure"]["delivery"] == "learning"
    assert after["scan.diff"]["delivery"] == "learning"
    assert conn.execute("SELECT COUNT(*) FROM alert_deliveries").fetchone()[0] == 1

    # The banner is on admin pages in learning.
    page = admin_client.get("/dashboard").text
    assert "Learning: day 1 of 14. Alerts only for never-normal events." in page
    assert "Learning: day 1 of 14. Alerts only for never-normal events." in admin_client.get("/findings").text

    # Sensor tamper events and a broken audit chain alert in learning too.
    host = store.active_sensor(conn, "host-1")
    add(conn, host, "sensor.health", "high", "host-1", "sensor tamper reported",
        {"code": "tamper", "tamper": True}, ts=iso(clock["now"]))
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, target, detail, ip, prev_hash, hash) "
        "VALUES ('2026-12-01T00:00:01+00:00','system','x','', '{}','', ?, ?)",
        (audit.last_hash(conn), "0" * 64),
    )
    conn.commit()
    findings.derive(conn)
    kinds = {a["kind"] for a in alert_rows(conn)}
    assert "sensor.health" in kinds and "audit.chain" in kinds
    # A second derive does not repeat the alert.
    before = len(alert_rows(conn))
    findings.derive(conn)
    assert len(alert_rows(conn)) == before


def test_a_refusal_for_clock_skew_is_not_a_tamper_alert(client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("UPDATE sensors SET last_error=?, last_error_at=? WHERE id=?",
                 ("timestamp outside window", stamp, scanner["id"]))
    conn.commit()
    learning.tick(conn, notify=True)
    assert not [a for a in alert_rows(conn) if a["kind"] == "sensor.health"]
    conn.execute("UPDATE sensors SET last_error=?, last_error_at=? WHERE id=?",
                 ("bad signature", stamp, scanner["id"]))
    conn.commit()
    learning.tick(conn, notify=True)
    assert [a for a in alert_rows(conn) if a["kind"] == "sensor.health" and "bad signature" in a["title"]]


def test_fourteen_day_simulation_review_production_and_relearn(admin_client, monkeypatch):
    monkeypatch.setattr(config, "ALERT_WEBHOOK", "")
    monkeypatch.setattr(config, "ALERT_CHANNELS", "")
    clock = set_clock(monkeypatch)
    conn = dbmod.get_conn()
    csrf = csrf_of(admin_client)
    scanner, host, unifi = learning_fixtures(conn, clock)
    findings.derive(conn)

    # Learning: pages show review controls only after the period is ready.
    assert "Start production" in admin_client.get("/learning?view=basic").text
    advanced = admin_client.get("/learning?view=advanced").text
    assert "Hosts" in advanced and "192.168.1.10:8080" in advanced
    assert learning.state(conn)["review_ready"] is False

    # Advance to the end of the 14-day period.
    clock["now"] = START + 14 * DAY + 60
    st = learning.state(conn)
    assert st["mode"] == "learning" and st["expired"] is True
    assert st["review_ready"] is True and st["day"] == 14 and st["days"] == 14
    assert "Learning: day 14 of 14. Alerts only for never-normal events." in admin_client.get("/dashboard").text

    rev = learning.review(conn)
    assert rev["counts"]["hosts"] == 1
    assert rev["counts"]["services"] == 3
    assert rev["counts"]["listeners"] == 1
    assert rev["counts"]["processes"] == 1
    assert rev["counts"]["pairs"] == 1
    assert len(rev["findings"]) == 3
    advanced = admin_client.get("/learning?view=advanced").text
    assert "192.168.1.10:8080" in advanced and "Start production" in advanced
    assert "Accept as normal" in advanced and "Keep as a finding" in advanced and "Fix later" in advanced

    # Review actions: accept one as normal (suppress with reason), keep another.
    web_key = conn.execute(
        "SELECT key FROM findings WHERE kind='web.exposure' AND target='192.168.1.10:8080'"
    ).fetchone()[0]
    scan_key = conn.execute(
        "SELECT key FROM findings WHERE kind='scan.diff' AND target='192.168.1.10:11434'"
    ).fetchone()[0]
    r = admin_client.post("/learning/decision", data={
        "csrf": csrf, "key": web_key, "action": "accept", "reason": "Test page on purpose",
    }, follow_redirects=False)
    assert r.status_code == 303
    web_row = conn.execute("SELECT state FROM findings WHERE key=?", (web_key,)).fetchone()
    assert web_row["state"] == "suppressed"
    r = admin_client.post("/learning/decision", data={
        "csrf": csrf, "key": scan_key, "action": "keep",
    }, follow_redirects=False)
    assert r.status_code == 303
    assert conn.execute("SELECT state FROM findings WHERE key=?", (scan_key,)).fetchone()["state"] == "open"

    # Start production.
    r = admin_client.post("/learning/start-production", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert learning.mode_of(conn) == "production"
    audit_rows = audit_actions(conn)
    assert "learning.production_started" in audit_rows
    assert audit.verify(conn) is None
    baseline = json.loads(conn.execute(
        "SELECT value FROM settings WHERE key=?", (learning.SET_BASELINE,)
    ).fetchone()[0])
    assert baseline["counts"]["hosts"] == 1
    assert "192.168.1.10:8080:http" in baseline["services"]
    assert "flow:192.168.1.20->api.openai.com" in baseline["pairs"]
    assert web_key in baseline["accepted"]

    # Production, day 15. Known events stay quiet.
    clock["now"] = START + 15 * DAY
    stamp = iso(clock["now"])
    before = len(alert_rows(conn))

    add(conn, scanner, "scan.host", "info", "192.168.1.10", "host up with 2 open TCP ports", {
        "mac": "aa:bb:cc:dd:ee:01", "vendor": "lab", "ports": [8080, 11434],
        "ai_ports": [], "raw_services": "8080\thttp\tnginx\t1.25\n11434\tollama\tollama\t0.12",
    }, ts=stamp)
    add(conn, scanner, "scan.diff", "low", "192.168.1.10:8080", "port 8080/tcp opened",
        {"change": "port-open", "service": "http", "raw_product": "nginx", "raw_version": "1.25"},
        ts=stamp)
    add(conn, host, "host.inventory", "info", "host-1", "host inventory: 1 listeners, 1 AI processes", {
        "listeners": 1, "ai_processes": 1, "listening_ports": [11434],
        "raw_listeners": "tcp 127.0.0.1:11434 pid=10 ollama",
        "raw_processes": "10 uid=0 ollama listen=11434 /usr/bin/ollama",
    }, ts=stamp)
    add(conn, unifi, "net.flow.rollup", "info", "192.168.1.20", "flow rollup", {
        "dim": {"client": "192.168.1.20", "dest": "api.openai.com", "bucket": "top"},
        "count": 2, "bytes_in": 100, "bytes_out": 50,
    }, ts=stamp)
    findings.derive(conn)
    assert len(alert_rows(conn)) == before

    # New port on a known host: one trigger, then quiet on the next scan.
    add(conn, scanner, "scan.diff", "low", "192.168.1.10:9000", "port 9000/tcp opened",
        {"change": "port-open", "service": "http"}, ts=iso(clock["now"] + 60))
    findings.derive(conn)
    rows = alert_rows(conn)
    assert len(rows) == before + 1
    assert "New service on 192.168.1.10:9000" in rows[-1]["title"]
    assert rows[-1]["delivery"] == "local"
    add(conn, scanner, "scan.host", "info", "192.168.1.10", "host up with 3 open TCP ports", {
        "mac": "aa:bb:cc:dd:ee:01", "vendor": "lab", "ports": [8080, 11434, 9000],
        "ai_ports": [], "raw_services": "8080\thttp\tnginx\t1.25\n11434\tollama\tollama\t0.12\n9000\thttp\t\t",
    }, ts=iso(clock["now"] + 120))
    findings.derive(conn)
    assert len(alert_rows(conn)) == before + 1

    # Version change: one trigger, then quiet on the same version.
    add(conn, scanner, "scan.diff", "info", "192.168.1.10:8080",
        "service on port 8080/tcp changed",
        {"change": "service-changed", "raw_before": "nginx 1.25", "raw_after": "nginx 1.26"},
        ts=iso(clock["now"] + 180))
    findings.derive(conn)
    assert len(alert_rows(conn)) == before + 2
    assert "Version changed on 192.168.1.10:8080" in alert_rows(conn)[-1]["title"]
    add(conn, scanner, "scan.diff", "info", "192.168.1.10:8080",
        "service on port 8080/tcp changed",
        {"change": "service-changed", "raw_before": "nginx 1.25", "raw_after": "nginx 1.26"},
        ts=iso(clock["now"] + 240))
    findings.derive(conn)
    assert len(alert_rows(conn)) == before + 2

    # New listener on a host sensor triggers once.
    add(conn, host, "host.inventory", "info", "host-1", "host inventory: 2 listeners, 1 AI processes", {
        "listeners": 2, "ai_processes": 1, "listening_ports": [11434, 9100],
        "raw_listeners": "tcp 127.0.0.1:11434 pid=10 ollama\ntcp 0.0.0.0:9100 pid=20 node_exporter",
        "raw_processes": "10 uid=0 ollama listen=11434 /usr/bin/ollama",
    }, ts=iso(clock["now"] + 300))
    findings.derive(conn)
    assert len(alert_rows(conn)) == before + 3
    assert "New listener on host-1" in alert_rows(conn)[-1]["title"]

    # Never-normal in production still alerts, with normal delivery.
    add(conn, scanner, "ai.exposure", "high", "192.168.1.10:9091",
        "ollama found, auth none", {
            "service": "ollama", "auth": "none", "finding": "no-auth",
        }, ts=iso(clock["now"] + 360))
    findings.derive(conn)
    rows = alert_rows(conn)
    assert len(rows) == before + 4
    assert rows[-1]["delivery"] == "local"
    assert rows[-1]["kind"] == "ai.exposure"

    # An accepted finding that changes severity alerts once, then stays quiet.
    add(conn, scanner, "web.exposure", "high", "192.168.1.10:8080",
        "Directory listing is open at /", {
            "code": "directory-listing", "path": "/", "fix": "Disable autoindex.",
        }, ts=iso(clock["now"] + 420))
    findings.derive(conn)
    rows = alert_rows(conn)
    assert len(rows) == before + 5
    assert "Finding severity changed" in rows[-1]["title"]
    assert conn.execute("SELECT state FROM findings WHERE key=?", (web_key,)).fetchone()["state"] == "suppressed"
    add(conn, scanner, "web.exposure", "high", "192.168.1.10:8080",
        "Directory listing is open at /", {
            "code": "directory-listing", "path": "/", "fix": "Disable autoindex.",
        }, ts=iso(clock["now"] + 480))
    findings.derive(conn)
    assert len(alert_rows(conn)) == before + 5

    # Re-learn needs a confirm and writes an audit row.
    clock["now"] = START + 16 * DAY
    before_alerts = len(alert_rows(conn))
    r = admin_client.post("/learning/relearn", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 400
    r = admin_client.post("/learning/relearn", data={"csrf": csrf, "confirm": "yes"},
                          follow_redirects=False)
    assert r.status_code == 303
    assert learning.mode_of(conn) == "learning"
    assert "learning.relearn_started" in audit_actions(conn)
    st = learning.state(conn)
    assert st["day"] == 1 and st["review_ready"] is False and st["mode"] == "learning"
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] >= 3
    # The new baseline is empty until events arrive.
    assert learning.review(conn)["counts"]["hosts"] == 0
    assert len(alert_rows(conn)) == before_alerts


def test_extend_end_early_length_and_audit(admin_client, monkeypatch):
    clock = set_clock(monkeypatch)
    conn = dbmod.get_conn()
    csrf = csrf_of(admin_client)
    st = learning.state(conn)
    assert st["mode"] == "learning" and st["days"] == 14 and st["day"] == 1

    # Length setting is 7 to 30 days.
    for bad in (6, 31, 0, "many"):
        try:
            learning.set_length_days(conn, bad, "admin")
        except ValueError:
            pass
        else:
            raise AssertionError(f"{bad} should be refused")
    assert learning.set_length_days(conn, 10, "admin")["days"] == 10

    r = admin_client.post("/learning/extend", data={"csrf": csrf, "days": "5"},
                          follow_redirects=False)
    assert r.status_code == 303
    st = learning.state(conn)
    assert st["days"] == 15
    # Extension past 30 days is refused.
    r = admin_client.post("/learning/extend", data={"csrf": csrf, "days": "20"})
    assert r.status_code == 400
    assert "cannot exceed 30 days" in r.text

    # Ending early makes review ready while the site stays in learning.
    r = admin_client.post("/learning/end-early", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    st = learning.state(conn)
    assert st["mode"] == "learning" and st["ended_early"] is True and st["review_ready"] is True

    # Start production early, then re-learn: both mode changes are audited.
    r = admin_client.post("/learning/start-production", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert learning.mode_of(conn) == "production"
    page = admin_client.get("/learning").text
    assert "Go back to learning" in page
    r = admin_client.post("/learning/relearn", data={"csrf": csrf, "confirm": "yes"},
                          follow_redirects=False)
    assert r.status_code == 303
    actions = audit_actions(conn)
    assert "learning.length_changed" in actions
    assert "learning.extended" in actions
    assert "learning.ended_early" in actions
    assert "learning.production_started" in actions
    assert "learning.relearn_started" in actions
    assert audit.verify(conn) is None
    # A non-admin sees 404 on the learning page.
    from tests.helpers import make_user
    make_user(conn, "member", "member password 1")
    admin_client.cookies.clear()
    r = admin_client.post("/login", data={"username": "member", "password": "member password 1"},
                          follow_redirects=False)
    assert r.status_code == 303
    assert admin_client.get("/learning").status_code == 404
    assert admin_client.post("/learning/start-production", data={"csrf": "x"}).status_code == 404


def test_new_finding_in_production_is_a_trigger(admin_client, monkeypatch):
    monkeypatch.setattr(config, "ALERT_WEBHOOK", "")
    monkeypatch.setattr(config, "ALERT_CHANNELS", "")
    clock = set_clock(monkeypatch)
    conn = dbmod.get_conn()
    csrf = csrf_of(admin_client)
    scanner = make_sensor(conn)
    add(conn, scanner, "scan.host", "info", "192.168.1.10", "host up", {
        "ports": [8080], "raw_services": "8080\thttp\tnginx\t1.25",
    }, ts=iso(clock["now"]))
    findings.derive(conn)
    # End early and start production with the baseline.
    assert admin_client.post("/learning/end-early", data={"csrf": csrf},
                             follow_redirects=False).status_code == 303
    assert admin_client.post("/learning/start-production", data={"csrf": csrf},
                             follow_redirects=False).status_code == 303
    before = len(alert_rows(conn))
    clock["now"] += DAY
    add(conn, scanner, "web.exposure", "high", "192.168.1.10:8080",
        "Werkzeug debugger is open", {"code": "werkzeug-debugger", "fix": "Turn it off."},
        ts=iso(clock["now"]))
    findings.derive(conn)
    rows = alert_rows(conn)
    assert len(rows) == before + 1
    assert "New finding" in rows[-1]["title"]
    # A repeat sighting does not alert again.
    add(conn, scanner, "web.exposure", "high", "192.168.1.10:8080",
        "Werkzeug debugger is open", {"code": "werkzeug-debugger", "fix": "Turn it off."},
        ts=iso(clock["now"] + 60))
    findings.derive(conn)
    assert len(alert_rows(conn)) == before + 1


def test_upgraded_hub_starts_in_production_not_learning(admin_client, monkeypatch):
    # A hub that already holds day-old data is an upgrade. Learning would
    # silently stop the alerts it sent before the upgrade (review 2026-12-15).
    import time
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "scan.host", "info", "192.168.1.10", "host up", {
        "mac": "aa:bb:cc:dd:ee:01", "ports": [8080], "ai_ports": [],
        "raw_services": "8080\thttp\tnginx\t1.25"})
    clock = {"now": time.time() + 2 * DAY}
    monkeypatch.setattr(learning, "_CLOCK", lambda: clock["now"])
    st = learning.state(conn)
    assert st["mode"] == learning.MODE_PRODUCTION
    rows = conn.execute("SELECT actor, action FROM audit_log WHERE action LIKE 'learning.%'").fetchall()
    assert [(r["actor"], r["action"]) for r in rows] == [("system (upgrade)", "learning.production_started")]


def test_new_hub_with_fresh_events_still_learns(admin_client, monkeypatch):
    import time
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "scan.host", "info", "192.168.1.10", "host up", {
        "mac": "aa:bb:cc:dd:ee:01", "ports": [8080], "ai_ports": [],
        "raw_services": "8080\thttp\tnginx\t1.25"})
    monkeypatch.setattr(learning, "_CLOCK", lambda: time.time() + 600)
    assert learning.state(conn)["mode"] == learning.MODE_LEARNING


def test_upgrade_first_derive_classifies_alerts_in_production(admin_client, monkeypatch):
    import time
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "sensor.health", "info", "scanner-1", "run finished", {})
    monkeypatch.setattr(learning, "_CLOCK", lambda: time.time() + 3 * DAY)
    add(conn, scanner, "web.exposure", "high", "192.168.1.10:8080",
        "Admin interface has no authentication", {"code": "admin-no-auth"})
    findings.derive(conn)
    assert learning.mode_of(conn) == learning.MODE_PRODUCTION
    rows = [r for r in alert_rows(conn) if r["kind"] == "web.exposure"]
    assert all(r["delivery"] != learning.MODE_LEARNING for r in rows)


def test_learning_on_a_young_hub_includes_events_from_before_it_started(admin_client, monkeypatch):
    # Soak hub 2026-12-15: a hub with less than a day of data started learning
    # at "now", so every host and finding seen before that moment was missing
    # from the baseline, and production would report them all as new.
    import time
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "scan.host", "info", "192.168.1.10", "host up", {
        "mac": "aa:bb:cc:dd:ee:01", "ports": [8080], "ai_ports": [],
        "raw_services": "8080\thttp\tnginx\t1.25"})
    clock = {"now": time.time() + 3 * 3600}
    monkeypatch.setattr(learning, "_CLOCK", lambda: clock["now"])
    assert learning.state(conn)["mode"] == learning.MODE_LEARNING
    learning.end_early(conn, "admin")
    base = learning.start_production(conn, "admin")
    assert base["counts"]["hosts"] == 1
    assert base["counts"]["services"] >= 1
