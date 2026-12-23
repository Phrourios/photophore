"""Rules versioning: stale rules stop the fold; rebuild replays safely."""
import pytest

from app import alerts, cases as cases_mod, db as dbmod, findings, platform_store as store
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
    rows = conn.execute("SELECT kind, state, severity FROM findings").fetchall()
    assert [(r["kind"], r["state"], r["severity"]) for r in rows] == [
        ("hub.findings", "open", "high")]
    assert conn.execute(
        "SELECT COUNT(*) FROM findings WHERE kind='ai.exposure'").fetchone()[0] == 0

    # The banner and rebuild action reach every admin page, not just /findings.
    for path in ("/dashboard", "/alerts", "/findings", "/sensors"):
        page = admin_client.get(path).text
        assert "Findings paused" in page and "Rebuild findings now" in page

    # Repeated derive calls keep one self-check finding and do not alert again.
    alerts_before = len(alerts.list_alerts(conn))
    findings.derive(conn)
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    assert len(alerts.list_alerts(conn)) == alerts_before

    # Rebuild clears the self-check row and folds the event again.
    findings.rebuild(conn)
    kinds = [r["kind"] for r in conn.execute("SELECT kind FROM findings")]
    assert kinds == ["ai.exposure"]


def test_rebuild_replays_and_sends_no_alerts(admin_client):
    conn = dbmod.get_conn()
    _old_rules(conn)
    _event(conn)
    csrf = csrf_of(admin_client)
    alerts_before = len(alerts.list_alerts(conn))
    r = admin_client.post("/findings/rebuild", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert conn.execute("SELECT COUNT(*) FROM findings WHERE state='open'").fetchone()[0] == 1
    after = alerts.list_alerts(conn)
    assert len(after) == alerts_before
    assert all(a["kind"] != "ai.exposure" for a in after)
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


@pytest.mark.parametrize("before, after", [("high", "resolved"), ("info", "open")])
def test_rebuild_keeps_a_hand_resolution_unless_the_rules_rate_it_higher(admin_client, before, after):
    conn = dbmod.get_conn()
    _event(conn)
    findings.derive(conn)
    finding = findings.list_findings(conn)[0]
    findings.set_state(conn, finding["id"], findings.STATE_RESOLVED)
    conn.execute("UPDATE findings SET severity=?", (before,))
    _old_rules(conn)

    findings.rebuild(conn)
    assert conn.execute("SELECT state FROM findings").fetchone()[0] == after


def test_a_failed_rebuild_rolls_back_and_keeps_the_stale_banner(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    _event(conn)
    findings.derive(conn)
    watermark = conn.execute(
        "SELECT value FROM settings WHERE key=?", (findings.WATERMARK,)
    ).fetchone()[0]
    alerts_before = len(alerts.list_alerts(conn))
    _old_rules(conn)

    def boom(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(findings, "_upsert", boom)
    with pytest.raises(RuntimeError):
        findings.rebuild(conn)

    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    assert len(alerts.list_alerts(conn)) == alerts_before
    assert conn.execute(
        "SELECT value FROM settings WHERE key=?", (findings.WATERMARK,)
    ).fetchone()[0] == watermark
    assert findings.rules_stale(conn) is True


def test_rebuild_keeps_case_links_and_alerts_on_the_same_finding(admin_client):
    conn = dbmod.get_conn()
    _event(conn)
    findings.derive(conn)
    finding = findings.list_findings(conn)[0]
    old_id = finding["id"]
    case = cases_mod.create_case(conn, "Linked case", "tester")
    cases_mod.add_item(conn, case["id"], f"finding:{old_id}", "tester", "linked")
    conn.execute(
        "INSERT INTO alerts (ts, finding_id, severity, kind, target, title, state, delivery) "
        "VALUES ('2026-12-15T10:00:00+00:00', ?, 'high', 'ai.exposure', ?, ?, 'new', 'local')",
        (old_id, finding["target"], finding["title"]),
    )
    conn.commit()
    _old_rules(conn)

    findings.rebuild(conn)
    new_id = conn.execute("SELECT id FROM findings").fetchone()[0]
    assert new_id != old_id
    item = conn.execute("SELECT entity_id FROM case_items WHERE case_id=?", (case["id"],)).fetchone()
    assert item["entity_id"] == f"finding:{new_id}"
    assert conn.execute("SELECT finding_id FROM alerts").fetchone()[0] == new_id
    assert findings.list_findings(conn)[0]["id"] == new_id


def test_resolve_and_reopen_missing_finding_return_404(admin_client):
    csrf = csrf_of(admin_client)
    r = admin_client.post("/findings/resolve", data={"csrf": csrf, "finding_pk": 999999})
    assert r.status_code == 404
    r = admin_client.post("/findings/reopen", data={"csrf": csrf, "finding_pk": 999999})
    assert r.status_code == 404

