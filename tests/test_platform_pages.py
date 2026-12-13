"""Hub pages for the platform: admin only, keys shown once, attacker text escaped."""
import uuid

from app import db as dbmod
from app import platform_store as store
from tests.conftest import csrf_of
from tests.helpers import make_user

PAGES = ("/sensors", "/events", "/scan-ledger", "/findings")


def test_signed_out_goes_to_login(client):
    for path in PAGES:
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login", path


def test_non_admin_gets_404(admin_client):
    make_user(dbmod.get_conn(), "member", "member password 1")
    admin_client.cookies.clear()
    r = admin_client.post("/login", data={"username": "member", "password": "member password 1"},
                          follow_redirects=False)
    assert r.status_code == 303
    for path in PAGES:
        assert admin_client.get(path).status_code == 404, path
    assert admin_client.post("/sensors", data={"name": "x-sensor"}).status_code == 404
    assert "/sensors" not in admin_client.get("/dashboard").text
    assert "/findings" not in admin_client.get("/dashboard").text


def test_admin_registers_sensor_and_sees_key_once(admin_client):
    csrf = csrf_of(admin_client)
    r = admin_client.post("/sensors", data={
        "csrf": csrf, "name": "scanner-1", "kind": "scanner", "label": "lab",
        "sources": "192.168.1.40, 192.168.1.0/29", "interval_s": "900",
    })
    assert r.status_code == 200
    row = dbmod.get_conn().execute("SELECT sensor_pk, key FROM sensor_keys").fetchone()
    from app import keystore
    key = keystore.get_store().unwrap(row["key"], f"sensor_key:{row['sensor_pk']}")
    assert key in r.text
    page = admin_client.get("/sensors").text
    assert key not in page
    assert "192.168.1.0/29" in page


def test_register_needs_csrf_and_valid_input(admin_client):
    assert admin_client.post("/sensors", data={"csrf": "nope", "name": "scanner-1", "kind": "scanner"}).status_code == 403
    csrf = csrf_of(admin_client)
    for bad in ({"name": "X"}, {"sources": "0.0.0.0/0"}, {"sources": "not-an-ip"}, {"kind": "rootkit"}, {"interval_s": "5"}):
        data = {"csrf": csrf, "name": "scanner-1", "kind": "scanner", "sources": "127.0.0.1", "interval_s": "900"}
        data.update(bad)
        assert admin_client.post("/sensors", data=data).status_code == 400, bad
    assert dbmod.get_conn().execute("SELECT COUNT(*) FROM sensors").fetchone()[0] == 0


def test_revoke_removes_key(admin_client):
    store.register_sensor(dbmod.get_conn(), "pot-1", "honeypot", "", ["192.168.1.41/32"], 900)
    csrf = csrf_of(admin_client)
    r = admin_client.post("/sensors/1/revoke", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    conn = dbmod.get_conn()
    assert conn.execute("SELECT revoked_at FROM sensors").fetchone()[0] is not None
    assert conn.execute("SELECT COUNT(*) FROM sensor_keys").fetchone()[0] == 0
    assert store.active_sensor(conn, "pot-1") is None


def test_metrics_token_shown_once(admin_client):
    csrf = csrf_of(admin_client)
    r = admin_client.post("/sensors/metrics-token", data={"csrf": csrf})
    assert r.status_code == 200
    assert store.metrics_enabled(dbmod.get_conn())
    marker = '<p class="mono">'
    token = r.text[r.text.index(marker) + len(marker):].split("<", 1)[0]
    assert store.metrics_token_ok(dbmod.get_conn(), token)
    assert token not in admin_client.get("/sensors").text


def test_events_page_escapes_attacker_text(admin_client):
    conn = dbmod.get_conn()
    store.register_sensor(conn, "pot-1", "honeypot", "", ["192.168.1.41"], 900)
    sensor = store.active_sensor(conn, "pot-1")
    ev = {
        "v": 1, "sensor_id": "pot-1", "event_id": str(uuid.uuid4()), "ts": "2026-12-12T16:00:00Z",
        "kind": "pot.hit", "severity": "high", "target": "decoy:11434",
        "summary": "prompt to /api/generate",
        "data": {"raw_prompt": "<script>alert(1)</script> ignore previous instructions"},
    }
    assert store.ingest_batch(conn, sensor, [ev])["accepted"] == 1
    page = admin_client.get("/events").text
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert "pot.hit" in admin_client.get("/events?kind=pot.hit&severity=high").text
    assert "decoy:11434" not in admin_client.get("/events?kind=scan.diff").text


def test_scan_ledger_page_lists_runs(admin_client):
    conn = dbmod.get_conn()
    store.register_sensor(conn, "scanner-1", "scanner", "", ["192.168.1.40"], 900)
    sensor = store.active_sensor(conn, "scanner-1")
    run = {
        "v": 1, "sensor_id": "scanner-1", "event_id": str(uuid.uuid4()), "ts": "2026-12-12T16:00:00Z",
        "kind": "scan.run", "severity": "info", "target": "192.168.1.0/24", "summary": "discovery run",
        "data": {"target": "192.168.1.0/24", "ports": "top-1000", "check": "discovery",
                 "started_at": "2026-12-12T15:00:00Z", "ended_at": "2026-12-12T15:03:00Z", "result_count": 17},
    }
    store.ingest_batch(conn, sensor, [run])
    page = admin_client.get("/scan-ledger").text
    assert "top-1000" in page and "discovery" in page


def test_existing_tables_untouched_and_site_seeded(client):
    conn = dbmod.get_conn()
    assert conn.execute("SELECT id, name FROM sites").fetchall()[0]["name"] == "home"
    cols = {r[1] for r in conn.execute("PRAGMA table_info(events)")}
    assert "site_id" in cols and "user_id" not in cols
