"""Tamper-evident audit log: hash chain, append-only triggers, recorded
actions, and no secret in any detail."""
import json
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from app import audit, config, db as dbmod
from tests.conftest import csrf_of, setup_token
from tests.helpers import make_user

BASE = Path(__file__).resolve().parent.parent
SCRIPT = BASE / "scripts" / "audit_verify.py"

SETUP_PW = "correct horse battery"
NEW_PW = "brand new password 9"


def _login(client, username, password):
    return client.post("/login", data={"username": username, "password": password},
                       follow_redirects=False)


def _logout(client):
    return client.post("/logout", data={"csrf": csrf_of(client)}, follow_redirects=False)


def _rows(conn):
    return conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()


def _count(conn, action):
    return conn.execute("SELECT COUNT(*) FROM audit_log WHERE action=?",
                        (action,)).fetchone()[0]


def _copy_db(conn, tmp_path, name="copy.db"):
    """A byte-complete copy of the live database, WAL contents included."""
    copy = tmp_path / name
    dst = sqlite3.connect(copy)
    conn.backup(dst)
    dst.close()
    return copy


# --- the chain -------------------------------------------------------------

def test_setup_rows_chain_from_genesis(admin_client):
    conn = dbmod.get_conn()
    rows = _rows(conn)
    assert len(rows) >= 2  # first-run wrote user.created and setup.done
    assert rows[0]["prev_hash"] == audit.GENESIS_HASH
    for prev_row, row in zip(rows, rows[1:]):
        assert row["prev_hash"] == prev_row["hash"]
    assert audit.verify(conn) is None


def test_record_appends_linked_rows(admin_client):
    conn = dbmod.get_conn()
    before = audit.count(conn)
    audit.record(conn, "tester", "login.success", "tester", {"note": "x"}, "10.0.0.9")
    audit.record(conn, "tester", "logout", "tester", None, "10.0.0.9")
    rows = _rows(conn)
    assert len(rows) == before + 2
    assert rows[-1]["prev_hash"] == rows[-2]["hash"]
    assert json.loads(rows[-2]["detail"]) == {"note": "x"}
    assert rows[-1]["detail"] == "{}"
    assert audit.verify(conn) is None


def test_long_detail_is_capped_and_still_verifies(admin_client):
    conn = dbmod.get_conn()
    audit.record(conn, "tester", "logout", "tester", {"blob": "z" * 5000}, "")
    row = conn.execute("SELECT detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    assert len(row["detail"]) <= audit.DETAIL_MAX
    assert audit.verify(conn) is None


def test_verify_finds_an_edited_row(admin_client, tmp_path):
    conn = dbmod.get_conn()
    audit.record(conn, "admin", "sensor.created", "scanner-1", None, "")
    edited = conn.execute("SELECT MAX(id) FROM audit_log").fetchone()[0]
    raw = sqlite3.connect(_copy_db(conn, tmp_path))
    raw.execute("DROP TRIGGER audit_log_no_update")
    raw.execute("UPDATE audit_log SET action='hacked' WHERE id=?", (edited,))
    raw.commit()
    assert audit.verify(raw) == edited


def test_verify_finds_a_deleted_row(admin_client, tmp_path):
    conn = dbmod.get_conn()
    for _ in range(3):
        audit.record(conn, "admin", "logout", "admin", None, "")
    raw = sqlite3.connect(_copy_db(conn, tmp_path))
    middle = raw.execute("SELECT id FROM audit_log ORDER BY id LIMIT 1 OFFSET 1").fetchone()[0]
    raw.execute("DROP TRIGGER audit_log_no_delete")
    raw.execute("DELETE FROM audit_log WHERE id=?", (middle,))
    raw.commit()
    assert audit.verify(raw) == middle + 1


def test_triggers_refuse_update_and_delete(admin_client):
    conn = dbmod.get_conn()
    row_id = conn.execute("SELECT MAX(id) FROM audit_log").fetchone()[0]
    before = conn.execute("SELECT action FROM audit_log WHERE id=?", (row_id,)).fetchone()[0]
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE audit_log SET action='x' WHERE id=?", (row_id,))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM audit_log WHERE id=?", (row_id,))
    after = conn.execute("SELECT action FROM audit_log WHERE id=?", (row_id,)).fetchone()[0]
    assert after == before


# --- every listed action writes one row ------------------------------------

def test_every_listed_action_writes_one_row(admin_client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    csrf = csrf_of(admin_client)

    # user created, by an admin through registration
    dbmod.set_setting(conn, "allow_register", "1")
    before = _count(conn, "user.created")
    r = admin_client.post("/register", data={"username": "newbie",
                                             "password": "newbie password 12",
                                             "confirm": "newbie password 12"},
                          follow_redirects=False)
    assert r.status_code == 303
    assert _count(conn, "user.created") == before + 1

    # password change
    before = _count(conn, "password.changed")
    r = admin_client.post("/api/account/password",
                          json={"current": SETUP_PW, "new": NEW_PW},
                          headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200
    assert _count(conn, "password.changed") == before + 1

    # logout comes after the lockout work, while the admin session is intact
    make_user(conn, "victim", "victim password long")

    before = _count(conn, "login.failed")
    assert _login(admin_client, "victim", "wrong password here").status_code == 200
    assert _count(conn, "login.failed") == before + 1

    # lockout: the account crosses the limit, the next attempt is refused
    for _ in range(9):
        _login(admin_client, "victim", "wrong password here")
    before = _count(conn, "login.locked")
    r = _login(admin_client, "victim", "victim password long")
    assert "Too many failed sign-in attempts" in r.text
    assert _count(conn, "login.locked") == before + 1

    # admin unlock, while the admin session is still signed in
    csrf = csrf_of(admin_client)
    before = _count(conn, "account.unlocked")
    r = admin_client.post("/admin/unlock", data={"csrf": csrf, "username": "victim"},
                          follow_redirects=False)
    assert r.status_code == 303
    assert _count(conn, "account.unlocked") == before + 1

    # logout, then a successful sign-in for victim and its logout
    before = _count(conn, "logout")
    assert _logout(admin_client).status_code == 303
    assert _count(conn, "logout") == before + 1

    before = _count(conn, "login.success")
    assert _login(admin_client, "victim", "victim password long").status_code == 303
    assert _count(conn, "login.success") == before + 1
    before = _count(conn, "logout")
    assert _logout(admin_client).status_code == 303
    assert _count(conn, "logout") == before + 1
    assert _login(admin_client, "admin", NEW_PW).status_code == 303
    csrf = csrf_of(admin_client)

    # sensor created and its key revoked
    before = _count(conn, "sensor.created")
    r = admin_client.post("/sensors", data={"csrf": csrf, "name": "audit-sensor",
                                            "kind": "scanner", "label": "",
                                            "sources": "127.0.0.1", "interval_s": 900})
    assert r.status_code == 200
    assert _count(conn, "sensor.created") == before + 1
    sensor_pk = conn.execute("SELECT id FROM sensors WHERE name='audit-sensor'").fetchone()[0]
    before = _count(conn, "sensor.key_revoked")
    r = admin_client.post(f"/sensors/{sensor_pk}/revoke", data={"csrf": csrf},
                          follow_redirects=False)
    assert r.status_code == 303
    assert _count(conn, "sensor.key_revoked") == before + 1

    # finding suppressed, resolved, reopened and unsuppressed
    conn.execute(
        "INSERT INTO findings (key, kind, severity, target, title, fix, state, "
        "first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?)",
        ("audit-test-1", "test", "high", "10.0.0.1", "test finding", "fix it",
         "open", "2026-12-12T00:00:00+00:00", "2026-12-12T00:00:00+00:00"),
    )
    conn.commit()
    finding_pk = conn.execute("SELECT id FROM findings WHERE key='audit-test-1'").fetchone()[0]
    for action, url in (("finding.suppressed", "/findings/suppress"),
                        ("finding.resolved", "/findings/resolve"),
                        ("finding.reopened", "/findings/reopen"),
                        ("finding.unsuppressed", "/findings/unsuppress")):
        before = _count(conn, action)
        r = admin_client.post(url, data={"csrf": csrf, "finding_pk": finding_pk, "reason": "lab decoy"},
                              follow_redirects=False)
        assert r.status_code == 303
        assert _count(conn, action) == before + 1

    # retention changed
    before = _count(conn, "retention.changed")
    r = admin_client.post("/findings/retention", data={"csrf": csrf, "days": 45},
                          follow_redirects=False)
    assert r.status_code == 303
    assert _count(conn, "retention.changed") == before + 1

    # integration settings saved and a user-started run
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(tmp_path / "none"))
    before = _count(conn, "integration.settings_saved")
    r = admin_client.post("/integrations/repograph/settings",
                          data={"csrf": csrf, "ui_url": ""}, follow_redirects=False)
    assert r.status_code == 303
    assert _count(conn, "integration.settings_saved") == before + 1
    before = _count(conn, "integration.run_started")
    r = admin_client.post("/integrations/repograph/sync", data={"csrf": csrf})
    assert r.status_code == 200
    assert _count(conn, "integration.run_started") == before + 1

    # first-run actions were written during setup
    assert _count(conn, "setup.done") == 1
    assert audit.verify(conn) is None


# --- no secret in any detail ------------------------------------------------

def test_no_password_token_or_key_in_any_detail(client):
    conn = dbmod.get_conn()
    token = setup_token(client)
    r = client.post("/setup", data={"username": "admin", "password": SETUP_PW,
                                    "confirm": SETUP_PW, "token": token},
                    follow_redirects=False)
    assert r.status_code == 303
    csrf = csrf_of(client)
    r = client.post("/api/account/password", json={"current": SETUP_PW, "new": NEW_PW},
                    headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200
    r = client.post("/sensors", data={"csrf": csrf, "name": "secret-sensor",
                                      "kind": "scanner", "label": "",
                                      "sources": "127.0.0.1", "interval_s": 900})
    assert r.status_code == 200
    key = conn.execute("SELECT key FROM sensor_keys").fetchone()[0]
    # a secret-shaped detail key is masked even if a caller slips one in
    audit.record(conn, "admin", "test.secret", "t", {"password": "plain-text-secret"}, "")
    blob = "\n".join(r["detail"] + r["actor"] + r["target"] for r in _rows(conn))
    for secret in (SETUP_PW, NEW_PW, key, token, "plain-text-secret"):
        assert secret not in blob


def test_redact_masks_secrets_at_any_depth(admin_client):
    conn = dbmod.get_conn()
    detail = {
        "outer": {"token": "nested-token", "keep": "ok"},
        "rows": [
            {"password": "list-password", "name": "alice"},
            {"api_key": "list-api-key"},
            ["plain", {"secret": "deep-secret", "nested": {"credential": "visible"}}],
        ],
        "headers": ({"key": "tuple-key"},),
    }
    audit.record(conn, "admin", "test.secret", "t", detail, "")
    stored = json.loads(conn.execute(
        "SELECT detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()["detail"])
    assert stored["outer"] == {"token": "[redacted]", "keep": "ok"}
    assert stored["rows"][0] == {"password": "[redacted]", "name": "alice"}
    assert stored["rows"][1] == {"api_key": "[redacted]"}
    assert stored["rows"][2][1] == {"secret": "[redacted]", "nested": {"credential": "visible"}}
    assert stored["headers"] == [{"key": "[redacted]"}]
    blob = json.dumps(stored)
    for secret in ("nested-token", "list-password", "list-api-key",
                   "deep-secret", "tuple-key"):
        assert secret not in blob
    assert audit.verify(conn) is None


# --- the admin page ---------------------------------------------------------

def test_audit_page_is_admin_only(admin_client):
    conn = dbmod.get_conn()
    make_user(conn, "member", "member password 1")
    assert _logout(admin_client).status_code == 303
    assert _login(admin_client, "member", "member password 1").status_code == 303
    assert admin_client.get("/audit").status_code == 404
    assert _logout(admin_client).status_code == 303
    # signed out: the page redirects to login, it does not reveal itself
    r = admin_client.get("/audit", follow_redirects=False)
    assert r.status_code == 303


def test_audit_page_shows_chain_state_and_last_hash(admin_client):
    conn = dbmod.get_conn()
    audit.record(conn, "admin", "logout", "admin", None, "")
    page = admin_client.get("/audit")
    assert page.status_code == 200
    assert "chain intact" in page.text
    assert "Audit log" in page.text
    assert audit.last_hash(conn) in page.text
    assert "logout" in page.text
    # the sidebar shows the link to admins
    assert 'href="/audit"' in admin_client.get("/dashboard").text


def test_audit_page_says_when_the_chain_is_broken(admin_client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    audit.record(conn, "admin", "logout", "admin", None, "")
    copy = _copy_db(conn, tmp_path)
    raw = sqlite3.connect(copy)
    raw.execute("DROP TRIGGER audit_log_no_update")
    raw.execute("UPDATE audit_log SET action='hacked' WHERE id=1")
    raw.commit()
    raw.close()
    # point the app at the tampered copy and reload the page
    monkeypatch.setattr(config, "DB_PATH", copy)
    dbmod._local = threading.local()
    page = admin_client.get("/audit")
    assert page.status_code == 200
    assert "chain broken at row 1" in page.text


# --- the CLI ----------------------------------------------------------------

def test_cli_verify_reports_intact_chain(admin_client):
    conn = dbmod.get_conn()
    audit.record(conn, "admin", "logout", "admin", None, "")
    out = subprocess.run([sys.executable, str(SCRIPT), "--db", str(config.DB_PATH)],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert "chain intact" in out.stdout
    assert "rows:" in out.stdout
    assert audit.last_hash(conn) in out.stdout


def test_cli_verify_reports_broken_chain(admin_client, tmp_path):
    conn = dbmod.get_conn()
    copy = _copy_db(conn, tmp_path)
    raw = sqlite3.connect(copy)
    raw.execute("DROP TRIGGER audit_log_no_update")
    raw.execute("UPDATE audit_log SET action='hacked' WHERE id=1")
    raw.commit()
    raw.close()
    out = subprocess.run([sys.executable, str(SCRIPT), "--db", str(copy)],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 1
    assert "chain broken at row 1" in out.stderr


def test_cli_verify_usage_errors(client, tmp_path):
    out = subprocess.run([sys.executable, str(SCRIPT), "--bogus"],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 2
    out = subprocess.run([sys.executable, str(SCRIPT), "--db", str(tmp_path / "nope.db")],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 2
    # a database without the table cannot prove anything: broken, not intact
    empty = sqlite3.connect(tmp_path / "empty.db")
    empty.close()
    out = subprocess.run([sys.executable, str(SCRIPT), "--db", str(tmp_path / "empty.db")],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 1