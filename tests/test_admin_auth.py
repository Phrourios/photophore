"""Admin second factor (TOTP, recovery codes, require_2fa) and API tokens."""
import json
import re
from datetime import datetime, timedelta, timezone

from app import api_tokens as tokens_mod
from app import db as dbmod
from app import mfa, totp
from tests.conftest import csrf_of
from tests.helpers import make_user

ADMIN_PW = "correct horse battery"


def _login(client, username, password):
    return client.post("/login", data={"username": username, "password": password},
                       follow_redirects=False)


def _logout(client):
    client.post("/logout", data={"csrf": csrf_of(client)}, follow_redirects=False)


def _create_token(client, name="script", scopes=("read:findings",), days=90, sources=""):
    r = client.post(
        "/security/tokens",
        data={"csrf": csrf_of(client), "name": name, "scopes": list(scopes),
              "days": str(days), "sources": sources},
    )
    assert r.status_code == 200
    m = re.search(r'class="mono">(pph_[^<]+)<', r.text)
    assert m, "token value not shown once"
    return m.group(1), r.text


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def _enrol(client, username="admin"):
    """Enrol TOTP through the page and return (secret, recovery_codes)."""
    r = client.post("/security/2fa/start", data={"csrf": csrf_of(client)})
    assert r.status_code == 200
    m = re.search(r'<p class="mono">([A-Z2-7]+)</p>', r.text)
    assert m
    secret = m.group(1)
    code = totp.hotp(secret, int(datetime.now(timezone.utc).timestamp() // 30))
    r = client.post(
        "/security/2fa/confirm",
        data={"csrf": csrf_of(client), "code": code},
    )
    assert r.status_code == 200
    # recover codes are 5-5 hex pairs
    codes = re.findall(r"\b[0-9a-f]{5}-[0-9a-f]{5}\b", r.text)
    assert len(codes) == 10
    return secret, codes


def _start_2fa_login(client, username="admin", password=ADMIN_PW):
    _logout(client)
    r = _login(client, username, password)
    assert r.status_code == 200
    m = re.search(r'name="challenge" value="([^"]+)"', r.text)
    assert m, "login did not ask for a second factor"
    return m.group(1)


# --- API tokens -----------------------------------------------------------

def test_token_scopes_enforced(admin_client):
    read_token, _ = _create_token(admin_client, scopes=("read:findings",))
    r = admin_client.get("/api/v1/findings", headers=_auth(read_token))
    assert r.status_code == 200
    assert "findings" in r.json()
    r = admin_client.get("/api/v1/events", headers=_auth(read_token))
    assert r.status_code == 403
    r = admin_client.post("/api/v1/cases", json={"title": "x"}, headers=_auth(read_token))
    assert r.status_code == 403

    write_token, _ = _create_token(admin_client, name="writer", scopes=("write:cases",))
    r = admin_client.post("/api/v1/cases", json={"title": "api case"}, headers=_auth(write_token))
    assert r.status_code == 201
    assert r.json()["case"]["title"] == "api case"
    r = admin_client.get("/api/v1/findings", headers=_auth(write_token))
    assert r.status_code == 403


def test_expired_and_revoked_tokens_refused(admin_client):
    token, html = _create_token(admin_client, name="short", scopes=("read:audit",))
    row = dbmod.get_conn().execute("SELECT id FROM api_tokens WHERE name='short'").fetchone()
    assert row
    dbmod.get_conn().execute(
        "UPDATE api_tokens SET expires_at=? WHERE id=?",
        ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds"), row["id"]),
    )
    dbmod.get_conn().commit()
    r = admin_client.get("/api/v1/audit", headers=_auth(token))
    assert r.status_code == 401
    assert r.json() == {"error": "invalid token"}

    dbmod.get_conn().execute(
        "UPDATE api_tokens SET expires_at=? WHERE id=?",
        ((datetime.now(timezone.utc) + timedelta(days=1)).isoformat(timespec="seconds"), row["id"]),
    )
    dbmod.get_conn().commit()
    r = admin_client.get("/api/v1/audit", headers=_auth(token))
    assert r.status_code == 200

    r = admin_client.post(
        f"/security/tokens/{row['id']}/revoke",
        data={"csrf": csrf_of(admin_client)},
        follow_redirects=False,
    )
    assert r.status_code == 303
    r = admin_client.get("/api/v1/audit", headers=_auth(token))
    assert r.status_code == 401


def test_token_never_works_on_html_pages_or_session_post(admin_client):
    token, _ = _create_token(admin_client, scopes=("read:findings",))
    # No session cookie: a bearer token must not open an admin page.
    admin_client.cookies.clear()
    r = admin_client.get("/dashboard", headers=_auth(token), follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"
    r = admin_client.post("/admin/unlock", data={"username": "x"},
                          headers=_auth(token), follow_redirects=False)
    assert r.status_code == 303
    # And a session cookie must not open the token API.
    admin_client.post("/login", data={"username": "admin", "password": ADMIN_PW},
                      follow_redirects=False)
    r = admin_client.get("/api/v1/findings")
    assert r.status_code == 401


def test_token_value_never_in_audit_or_db_plaintext(admin_client):
    token, _ = _create_token(admin_client, name="secret-check", scopes=("read:findings",))
    admin_client.get("/api/v1/findings", headers=_auth(token))
    admin_client.get("/api/v1/findings", headers=_auth(token))
    admin_client.get("/api/v1/findings", headers=_auth(token + "x"))
    row = dbmod.get_conn().execute("SELECT id, token_hash, prefix FROM api_tokens WHERE name='secret-check'").fetchone()
    assert row["token_hash"] != token
    assert row["prefix"] == token[:12]
    audit_rows = dbmod.get_conn().execute("SELECT actor, action, target, detail, ip FROM audit_log").fetchall()
    actions = {r["action"] for r in audit_rows}
    assert "api_token.created" in actions
    assert "api_token.first_use" in actions
    assert "api_token.use_failed" in actions
    dump = json.dumps([dict(r) for r in audit_rows])
    assert token not in dump
    assert token + "x" not in dump
    # token_hash is not the token value either
    assert row["token_hash"] not in dump


def test_token_sources_lan_only_and_enforced(admin_client):
    try:
        tokens_mod.parse_sources("8.8.8.8/32")
        raise AssertionError("public address accepted")
    except ValueError:
        pass
    assert tokens_mod.parse_sources("192.168.1.40/32") == ["192.168.1.40/32"]
    token = tokens_mod.create_token(
        dbmod.get_conn(), 1, "lan-only", ["read:audit"], 30, "192.168.1.40/32"
    )
    r = admin_client.get("/api/v1/audit", headers=_auth(token["token"]))
    assert r.status_code == 403


def test_token_failures_rate_limited(admin_client):
    for _ in range(tokens_mod.FAIL_MAX):
        r = admin_client.get("/api/v1/audit", headers=_auth("pph_wrong"))
        assert r.status_code == 401
    r = admin_client.get("/api/v1/audit", headers=_auth("pph_wrong"))
    assert r.status_code == 429


# --- second factor --------------------------------------------------------

def test_totp_valid_and_replay_refused(admin_client):
    secret, codes = _enrol(admin_client)
    conn = dbmod.get_conn()
    user_id = conn.execute("SELECT id FROM users WHERE username='admin'").fetchone()["id"]
    now = datetime.now(timezone.utc).timestamp()
    step = int(now // 30)
    # Enrolment used the current window, so the next counter is the next valid code.
    code = totp.hotp(secret, step + 1)
    assert mfa.verify_login(conn, user_id, code, now=now) is True
    # Replay in the same window is refused.
    assert mfa.verify_login(conn, user_id, code, now=now) is False
    # A later counter still works.
    assert mfa.verify_login(conn, user_id, totp.hotp(secret, step + 2), now=now + 30) is True
    # The secret at rest is wrapped, not clear.
    stored = conn.execute("SELECT secret FROM user_totp WHERE user_id=?", (user_id,)).fetchone()["secret"]
    assert stored.startswith("v1:") and secret not in stored


def test_totp_step_up_at_login_and_recovery_code_once(admin_client):
    secret, codes = _enrol(admin_client)
    challenge = _start_2fa_login(admin_client)
    now = int(datetime.now(timezone.utc).timestamp() // 30)
    r = admin_client.post(
        "/login/2fa",
        data={"challenge": challenge, "code": totp.hotp(secret, now + 1)},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert admin_client.get("/dashboard").status_code == 200
    assert admin_client.get("/security?view=advanced").status_code == 200

    # Recovery code: one use, then refused.
    challenge = _start_2fa_login(admin_client)
    r = admin_client.post(
        "/login/2fa", data={"challenge": challenge, "code": codes[0]}, follow_redirects=False
    )
    assert r.status_code == 303
    challenge = _start_2fa_login(admin_client)
    r = admin_client.post(
        "/login/2fa", data={"challenge": challenge, "code": codes[0]}, follow_redirects=False
    )
    assert r.status_code == 200
    assert "Wrong code" in r.text
    # Still needs a second factor: no new session was made.
    assert admin_client.get("/dashboard", follow_redirects=False).status_code == 303


def test_wrong_totp_code_locks_account(admin_client):
    secret, _codes = _enrol(admin_client)
    challenge = _start_2fa_login(admin_client)
    now = int(datetime.now(timezone.utc).timestamp() // 30)
    real = totp.hotp(secret, now + 1)
    wrong = "000000" if real != "000000" else "111111"
    for _ in range(10):
        r = admin_client.post("/login/2fa", data={"challenge": challenge, "code": wrong})
        assert r.status_code == 200
    r = admin_client.post("/login/2fa", data={"challenge": challenge, "code": real})
    assert r.status_code == 200
    assert "Too many failed sign-in attempts" in r.text


def test_require_2fa_forces_enrolment(admin_client):
    conn = dbmod.get_conn()
    dbmod.set_setting(conn, mfa.REQUIRE_2FA_SETTING, "1")
    r = admin_client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/security"
    # The security page and sign-out stay open.
    assert admin_client.get("/security").status_code == 200
    _enrol(admin_client)
    assert admin_client.get("/dashboard").status_code == 200


def test_basic_and_advanced_security_views(admin_client):
    r = admin_client.get("/security?view=basic")
    assert r.status_code == 200
    assert "Turn on two-step login" in r.text
    r = admin_client.get("/security?view=advanced")
    assert r.status_code == 200
    assert "API tokens" in r.text
    assert "read:findings" in r.text


def _fake_request(peer, forwarded=None):
    from starlette.requests import Request

    headers = [(b"host", b"localhost")]
    if forwarded is not None:
        headers.append((b"x-forwarded-for", forwarded.encode()))
    return Request({
        "type": "http", "http_version": "1.1", "method": "GET", "scheme": "http",
        "path": "/", "raw_path": b"/", "root_path": "", "query_string": b"",
        "headers": headers, "client": (peer, 12345), "server": ("127.0.0.1", 8420),
    })


def test_client_ip_trusts_forwarded_only_from_loopback_when_enabled(monkeypatch):
    from app import auth as auth_mod
    from app import config

    monkeypatch.setattr(config, "TRUST_PROXY", True)
    assert auth_mod.client_ip(_fake_request("127.0.0.1", "10.0.0.5, 192.168.1.40")) == "192.168.1.40"
    # a LAN peer cannot spoof the header
    assert auth_mod.client_ip(_fake_request("192.168.1.99", "192.168.1.40")) == "192.168.1.99"
    monkeypatch.setattr(config, "TRUST_PROXY", False)
    assert auth_mod.client_ip(_fake_request("127.0.0.1", "192.168.1.40")) == "127.0.0.1"


def test_api_token_source_and_lockout_use_forwarded_loopback_client(admin_client, monkeypatch):
    from fastapi.testclient import TestClient

    from app import config

    conn = dbmod.get_conn()
    user_id = conn.execute("SELECT id FROM users WHERE username='admin'").fetchone()["id"]
    scoped = tokens_mod.create_token(conn, user_id, "lan-src", ["read:audit"], 30, "192.168.1.40/32")
    opened = tokens_mod.create_token(conn, user_id, "open-tok", ["read:audit"], 30, "")
    monkeypatch.setattr(config, "TRUST_PROXY", True)

    with TestClient(admin_client.app, client=("127.0.0.1", 50000)) as loop:
        r = loop.get("/api/v1/audit",
                     headers={**_auth(scoped["token"]), "X-Forwarded-For": "192.168.1.40"})
        assert r.status_code == 200
        r = loop.get("/api/v1/audit",
                     headers={**_auth(scoped["token"]), "X-Forwarded-For": "192.168.1.41"})
        assert r.status_code == 403
        for _ in range(tokens_mod.FAIL_MAX):
            r = loop.get("/api/v1/audit",
                         headers={**_auth("pph_wrong"), "X-Forwarded-For": "192.168.1.60"})
            assert r.status_code == 401
        r = loop.get("/api/v1/audit",
                     headers={**_auth("pph_wrong"), "X-Forwarded-For": "192.168.1.60"})
        assert r.status_code == 429
        # a different client behind the same proxy is not locked out
        r = loop.get("/api/v1/audit",
                     headers={**_auth(opened["token"]), "X-Forwarded-For": "192.168.1.61"})
        assert r.status_code == 200

    with TestClient(admin_client.app, client=("192.168.1.99", 50000)) as lan:
        r = lan.get("/api/v1/audit",
                    headers={**_auth(scoped["token"]), "X-Forwarded-For": "192.168.1.40"})
        assert r.status_code == 403

    monkeypatch.setattr(config, "TRUST_PROXY", False)
    with TestClient(admin_client.app, client=("127.0.0.1", 50000)) as loop:
        r = loop.get("/api/v1/audit",
                     headers={**_auth(scoped["token"]), "X-Forwarded-For": "192.168.1.40"})
        assert r.status_code == 403
