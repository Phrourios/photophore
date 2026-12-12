"""Admin overview, findings and event retention."""
import uuid
from datetime import datetime, timedelta, timezone

from app import db as dbmod
from app import platform_store as store
from tests.conftest import csrf_of


def iso(offset_s=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_sensor(conn, name="scanner-1", kind="scanner"):
    store.register_sensor(conn, name, kind, "", ["192.168.1.40"], 900)
    return store.active_sensor(conn, name)


def add(conn, sensor, kind, severity, target, summary, data, ts=None):
    ev = {
        "v": 1, "sensor_id": sensor["name"], "event_id": str(uuid.uuid4()),
        "ts": ts or iso(), "kind": kind, "severity": severity,
        "target": target, "summary": summary, "data": data,
    }
    out = store.ingest_batch(conn, sensor, [ev])
    assert out["accepted"] == 1, out
    return conn.execute("SELECT id FROM events WHERE event_id=?", (ev["event_id"],)).fetchone()[0]


def test_overview_shows_sensor_health(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    make_sensor(conn, "pot-1", "honeypot")
    add(conn, scanner, "sensor.health", "info", "scanner-1", "run finished", {})
    page = admin_client.get("/dashboard").text
    assert "Admin overview" in page
    assert "scanner-1" in page and "pot-1" in page
    assert "up" in page and "never" in page  # pot-1 has not sent yet
    # a sensor that stopped sending goes stale
    conn.execute("UPDATE sensors SET last_seen=? WHERE name='scanner-1'", (0,))
    status = {s["name"]: s for s in store.sensor_status(conn)}
    assert status["scanner-1"]["up"] is False
    assert status["pot-1"]["last_seen"] is None


def test_overview_pillars(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "scan.run", "info", "192.168.1.0/24", "discovery: 3 hosts up", {
        "target": "192.168.1.0/24", "ports": "top-1000", "check": "discovery",
        "started_at": iso(-60), "ended_at": iso(), "result_count": 3,
    })
    add(conn, scanner, "scan.diff", "medium", "192.168.1.5:9090", "port opened",
        {"change": "port-open", "service": "http"})
    add(conn, scanner, "ai.exposure", "info", "192.168.1.5:11434",
        "ollama found, auth none, 0 model(s)", {"service": "ollama", "auth": "none"})
    pot = make_sensor(conn, "pot-1", "honeypot")
    add(conn, pot, "pot.hit", "high", "decoy:11434", "prompt to /api/generate",
        {"raw_prompt": "hello"})
    page = admin_client.get("/dashboard").text
    assert "3 hosts up in the latest discovery" in page
    assert "1 scan changes in 24 h" in page
    assert "1 AI services found" in page
    assert "1 answer without auth" in page
    assert "1 in 24 h, 1 in 7 d" in page


def test_overview_deception_zero_state(admin_client):
    page = admin_client.get("/dashboard").text
    assert "No honeypot hits." in page
    assert "Counts start when a honeypot sensor exists." in page


def test_findings_open_sorted_and_resolved(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "ai.exposure", "high", "192.168.1.200:9090", "no auth",
        {"service": "llama-swap", "finding": "no-auth"})
    add(conn, scanner, "scan.diff", "medium", "192.168.1.201:8080", "port opened",
        {"change": "port-open", "service": "http"})
    page = admin_client.get("/findings").text
    assert "no-auth" in page and "port-open" in page
    assert page.index("no-auth") < page.index("port-open")  # high sorts before medium

    add(conn, scanner, "scan.diff", "info", "192.168.1.200:9090", "resolved: no auth",
        {"change": "finding-resolved", "finding": "no-auth"})
    findings = store.open_findings(conn)
    codes = {(f["target"], f["code"]) for f in findings}
    assert codes == {("192.168.1.201:8080", "port-open")}
    page = admin_client.get("/findings").text
    assert "no-auth" not in page and "port-open" in page


def test_findings_only_medium_and_high_scan_diffs(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "scan.diff", "low", "192.168.1.9", "new host", {"change": "host-new", "ports": []})
    add(conn, scanner, "ai.exposure", "info", "192.168.1.8:11434", "ollama found",
        {"service": "ollama", "auth": "required"})
    assert store.open_findings(conn) == []
    assert "No open findings." in admin_client.get("/findings").text


def test_admin_acknowledges_a_finding(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    event_pk = add(conn, scanner, "ai.exposure", "high", "192.168.1.200:9090", "no auth",
                   {"service": "llama-swap", "finding": "no-auth"})
    csrf = csrf_of(admin_client)
    assert admin_client.post("/findings/ack", data={"csrf": "nope", "event_pk": event_pk}).status_code == 403
    assert admin_client.post("/findings/ack", data={"csrf": csrf, "event_pk": 999999}).status_code == 404
    r = admin_client.post("/findings/ack", data={"csrf": csrf, "event_pk": event_pk},
                          follow_redirects=False)
    assert r.status_code == 303
    row = conn.execute("SELECT * FROM finding_acks").fetchone()
    assert row["site_id"] == 1 and row["target"] == "192.168.1.200:9090"
    assert row["finding_code"] == "no-auth" and row["acknowledged_by"] == "admin"
    page = admin_client.get("/findings").text
    assert "acknowledged" in page
    assert admin_client.post("/findings/ack", data={"csrf": csrf, "event_pk": event_pk}).status_code in (200, 303)


def test_acknowledgement_does_not_survive_a_reopen(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    first = add(conn, scanner, "ai.exposure", "high", "192.168.1.200:9090", "no auth",
                {"service": "llama-swap", "finding": "no-auth"})
    admin_client.post("/findings/ack", data={"csrf": csrf_of(admin_client), "event_pk": first})
    add(conn, scanner, "scan.diff", "info", "192.168.1.200:9090", "resolved",
        {"change": "finding-resolved", "finding": "no-auth"})
    add(conn, scanner, "ai.exposure", "high", "192.168.1.200:9090", "no auth again",
        {"service": "llama-swap", "finding": "no-auth"})
    findings = store.open_findings(conn)
    assert len(findings) == 1 and findings[0]["acknowledged"] is False


def test_attacker_text_is_escaped_on_findings(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "ai.exposure", "high", "<script>alert(1)</script>:9090",
        "<img src=x onerror=alert(1)>", {"service": "ollama", "finding": "no-auth"})
    page = admin_client.get("/findings").text
    assert "<script>alert(1)</script>" not in page
    assert "<img src=x onerror=alert(1)>" not in page
    assert "&lt;script&gt;" in page


def test_retention_default_set_and_validated(admin_client):
    conn = dbmod.get_conn()
    assert store.retention_days(conn) == 180
    assert store.set_retention_days(conn, 30) == 30
    assert store.retention_days(conn) == 30
    for bad in (0, 3651, -1, "many"):
        try:
            store.set_retention_days(conn, bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{bad} should be refused")
    csrf = csrf_of(admin_client)
    r = admin_client.post("/findings/retention", data={"csrf": csrf, "days": "90"},
                          follow_redirects=False)
    assert r.status_code == 303
    assert store.retention_days(conn) == 90
    assert 'value="90"' in admin_client.get("/findings").text
    assert admin_client.post("/findings/retention", data={"csrf": csrf, "days": "0"}).status_code == 400


def test_prune_removes_old_events_ledger_and_acks(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    now = datetime.now(timezone.utc).timestamp()
    old = iso(-200 * 86400)
    old_run = add(conn, scanner, "scan.run", "info", "192.168.1.0/24", "discovery",
                  {"target": "192.168.1.0/24", "ports": "top-1000", "check": "discovery",
                   "started_at": old, "ended_at": old, "result_count": 5})
    old_finding = add(conn, scanner, "ai.exposure", "high", "192.168.1.5:9090", "no auth",
                      {"service": "llama-swap", "finding": "no-auth"})
    keep = add(conn, scanner, "scan.diff", "medium", "192.168.1.6:8080", "port opened",
               {"change": "port-open"})
    store.acknowledge_finding(conn, old_finding, "admin")
    for pk in (old_run, old_finding):
        conn.execute("UPDATE events SET received_at=? WHERE id=?",
                     ((datetime.now(timezone.utc) - timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%SZ"), pk))
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM scan_ledger").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM finding_acks").fetchone()[0] == 1

    pruned = store.prune_events(conn, days=30, now=now)
    assert pruned == 2
    ids = {r[0] for r in conn.execute("SELECT id FROM events")}
    assert ids == {keep}
    assert conn.execute("SELECT COUNT(*) FROM scan_ledger").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM finding_acks").fetchone()[0] == 0


def test_maybe_prune_runs_at_most_once_per_hour(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    now = datetime.now(timezone.utc).timestamp()
    for _ in range(2):
        add(conn, scanner, "scan.diff", "medium", "192.168.1.6:8080", "port opened", {"change": "port-open"})
    conn.execute("UPDATE events SET received_at=?",
                 ((datetime.now(timezone.utc) - timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%SZ"),))
    conn.commit()
    assert store.maybe_prune(conn, now=now) == 2
    add(conn, scanner, "scan.diff", "medium", "192.168.1.7:8080", "port opened", {"change": "port-open"})
    conn.execute("UPDATE events SET received_at=? WHERE id=(SELECT MAX(id) FROM events)",
                 ((datetime.now(timezone.utc) - timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%SZ"),))
    conn.commit()
    assert store.maybe_prune(conn, now=now + 60) == 0  # inside the hour
    assert store.maybe_prune(conn, now=now + 3601) == 1  # an hour later
