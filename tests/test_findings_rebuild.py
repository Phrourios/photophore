"""Rules versioning: stale rules stop the fold; rebuild replays safely."""
from app import alerts, db as dbmod, findings, platform_store as store
from tests.conftest import csrf_of
from tests.test_platform_admin import add, make_sensor


def _old_rules(conn):
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (findings.RULES_SETTING, str(findings.RULES_VERSION - 1)),
    )
    conn.commit()


def _event(conn, severity="high", ts=None):
    sensor = store.active_sensor(conn, "scanner-1") or make_sensor(conn)
    return add(conn, sensor, "ai.exposure", severity, "192.168.1.10:9090",
               "llama-swap found, auth none",
               {"service": "llama-swap", "auth": "none", "finding": "no-auth"}, ts=ts)


def test_stale_rules_stop_the_fold(admin_client):
    conn = dbmod.get_conn()
    _old_rules(conn)
    _event(conn)
    result = findings.derive(conn)
    assert result["stale"] is True
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0

    page = admin_client.get("/findings").text
    assert "Derivation rules changed" in page and "Rebuild findings now" in page


def test_rebuild_replays_and_sends_no_alerts(admin_client):
    conn = dbmod.get_conn()
    _old_rules(conn)
    _event(conn)
    csrf = csrf_of(admin_client)
    r = admin_client.post("/findings/rebuild", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert conn.execute("SELECT COUNT(*) FROM findings WHERE state='open'").fetchone()[0] == 1
    assert alerts.list_alerts(conn) == []
    assert findings.rules_stale(conn) is False


def test_rebuild_keeps_suppressions(admin_client):
    conn = dbmod.get_conn()
    _event(conn)
    findings.derive(conn)
    finding = findings.list_findings(conn)[0]
    findings.suppress(conn, finding["id"])
    _old_rules(conn)

    findings.rebuild(conn)
    row = conn.execute("SELECT * FROM findings").fetchone()
    assert row["state"] == "suppressed"


def test_rebuild_reopens_a_hand_resolution(admin_client):
    conn = dbmod.get_conn()
    _event(conn)
    findings.derive(conn)
    finding = findings.list_findings(conn)[0]
    findings.set_state(conn, finding["id"], findings.STATE_RESOLVED)
    _old_rules(conn)

    findings.rebuild(conn)
    assert conn.execute("SELECT state FROM findings").fetchone()[0] == "open"
