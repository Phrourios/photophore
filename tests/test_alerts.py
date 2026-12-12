"""Alerts: local inbox, one alert per opening, optional ledgered webhook."""
from app import alerts, config, db as dbmod, findings
from app import platform_store as store
from tests.conftest import csrf_of
from tests.test_platform_admin import add, make_sensor


def _found(conn, severity="high", target="192.168.1.10:9090", ts=None):
    sensor = store.active_sensor(conn, "scanner-1") or make_sensor(conn)
    return add(conn, sensor, "ai.exposure", severity, target,
               "llama-swap found, auth none",
               {"service": "llama-swap", "auth": "none", "finding": "no-auth"}, ts=ts)


def test_a_new_high_finding_makes_one_alert(admin_client):
    conn = dbmod.get_conn()
    _found(conn)
    findings.derive(conn)
    rows = alerts.list_alerts(conn)
    assert len(rows) == 1
    assert rows[0]["severity"] == "high"
    assert rows[0]["state"] == "new"
    assert rows[0]["delivery"] == "local"
    assert alerts.unread_count(conn) == 1

    # A repeat sighting updates the finding, not the inbox.
    _found(conn, ts="2030-01-01T00:00:00Z")
    findings.derive(conn)
    assert len(alerts.list_alerts(conn)) == 1


def test_low_and_info_findings_do_not_alert(admin_client):
    conn = dbmod.get_conn()
    _found(conn, severity="low")
    findings.derive(conn)
    assert alerts.list_alerts(conn) == []


def test_a_resolved_finding_that_returns_alerts_again(admin_client):
    conn = dbmod.get_conn()
    _found(conn)
    findings.derive(conn)
    finding = findings.list_findings(conn)[0]
    findings.set_state(conn, finding["id"], findings.STATE_RESOLVED)

    _found(conn, ts="2030-01-01T00:00:00Z")
    findings.derive(conn)
    rows = alerts.list_alerts(conn)
    assert len(rows) == 2
    assert alerts.unread_count(conn) == 2


class _Response:
    status_code = 204
    content = b""


class _Client:
    calls: list = []

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, method, url, **kwargs):
        _Client.calls.append((method, url, kwargs))
        return _Response()


def test_webhook_delivery_marks_sent_and_redacts_the_token(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    admin_id = conn.execute("SELECT id FROM users WHERE is_admin=1").fetchone()[0]
    monkeypatch.setattr(config, "ALERT_WEBHOOK", "https://hooks.example.test/x?token=secret")
    monkeypatch.setitem(config.EGRESS_ALLOWLIST, "hooks.example.test", "test")
    _found(conn)
    findings.derive(conn)

    row = alerts.list_alerts(conn)[0]
    assert row["delivery"] == "pending"

    _Client.calls.clear()
    result = alerts.deliver_pending(conn, admin_id, client_factory=_Client)
    assert result == {"pending": 1, "sent": 1, "failed": 0}
    row = alerts.list_alerts(conn)[0]
    assert row["delivery"] == "sent" and row["delivered_at"]

    method, url, kwargs = _Client.calls[0]
    assert method == "POST" and url.startswith("https://hooks.example.test/x")
    assert kwargs["content"]
    ledger = conn.execute("SELECT * FROM ledger ORDER BY id DESC").fetchone()
    assert ledger["host"] == "hooks.example.test"
    assert ledger["purpose"] == "alert webhook"
    assert ledger["status"] == "ok"
    assert "secret" not in ledger["url"]


def test_no_webhook_keeps_alerts_local(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    monkeypatch.setattr(config, "ALERT_WEBHOOK", "")
    _found(conn)
    findings.derive(conn)
    result = alerts.deliver_pending(conn, 1, client_factory=_Client)
    assert result == {"pending": 0, "sent": 0, "failed": 0}
    assert conn.execute("SELECT COUNT(*) FROM ledger").fetchone()[0] == 0


def test_alerts_page_marks_read(admin_client):
    conn = dbmod.get_conn()
    _found(conn)
    findings.derive(conn)
    page = admin_client.get("/alerts").text
    assert "Decoy endpoint" not in page
    assert "llama-swap found" in page
    assert "1 unread" in page

    csrf = csrf_of(admin_client)
    alert_id = alerts.list_alerts(conn)[0]["id"]
    r = admin_client.post("/alerts/read", data={"csrf": csrf, "alert_pk": alert_id},
                          follow_redirects=False)
    assert r.status_code == 303
    assert alerts.unread_count(conn) == 0


def test_run_alerts_script_runs_from_the_repo_root(tmp_path):
    import os
    import subprocess
    import sys
    from pathlib import Path

    env = dict(os.environ, PHOTOPHORE_DATA=str(tmp_path))
    root = Path(__file__).resolve().parent.parent
    out = subprocess.run([sys.executable, str(root / "scripts/run_alerts.py")],
                         capture_output=True, text=True, env=env, timeout=30)
    assert out.returncode == 0
    assert "no admin account yet" in out.stdout


class _FailingClient(_Client):
    class _Bad(_Response):
        status_code = 500

    def request(self, method, url, **kwargs):
        return self._Bad()


def test_a_failed_send_can_be_retried(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    admin_id = conn.execute("SELECT id FROM users WHERE is_admin=1").fetchone()[0]
    monkeypatch.setattr(config, "ALERT_WEBHOOK", "https://hooks.example.test/x")
    monkeypatch.setitem(config.EGRESS_ALLOWLIST, "hooks.example.test", "test")
    _found(conn)
    findings.derive(conn)
    result = alerts.deliver_pending(conn, admin_id, client_factory=_FailingClient)
    assert result["failed"] == 1
    assert alerts.failed_count(conn) == 1

    assert alerts.retry_failed(conn) == 1
    assert conn.execute("SELECT delivery FROM alerts").fetchone()[0] == "pending"
    result = alerts.deliver_pending(conn, admin_id, client_factory=_Client)
    assert result["sent"] == 1
    assert alerts.failed_count(conn) == 0
