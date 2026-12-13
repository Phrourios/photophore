"""Phase 0a hardening: headers, sessions, cookie, throttle, setup token, passwords."""
import hashlib
from datetime import datetime, timedelta, timezone

from app import auth as auth_mod
from app import db as dbmod
from tests.conftest import csrf_of, setup_token
from tests.helpers import make_user

ADMIN_PW = "correct horse battery"


def _iso(offset_s=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_s)).isoformat(timespec="seconds")


def _row(conn, token):
    return conn.execute(
        "SELECT * FROM sessions WHERE token_hash=?",
        (hashlib.sha256(token.encode()).hexdigest(),),
    ).fetchone()


def _login(client, username, password, **kwargs):
    return client.post(
        "/login", data={"username": username, "password": password},
        follow_redirects=False, **kwargs,
    )


def _logout(client):
    client.post("/logout", data={"csrf": csrf_of(client)}, follow_redirects=False)


# --- A1: security headers ------------------------------------------------

def test_security_headers_are_set(client):
    r = client.get("/login")
    assert r.status_code == 200
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["cross-origin-opener-policy"] == "same-origin"
    assert "camera=()" in r.headers["permissions-policy"]
    csp = r.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "form-action 'self'" in csp
    assert "script-src 'self' 'nonce-" in csp


def test_hsts_only_on_https(client):
    assert "strict-transport-security" not in client.get("/login").headers
    r = client.get("/login", headers={"x-forwarded-proto": "https"})
    assert r.headers["strict-transport-security"] == "max-age=31536000"


def test_inline_script_uses_header_nonce(admin_client):
    r = admin_client.get("/dashboard")
    csp = r.headers["content-security-policy"]
    nonce = csp.split("'nonce-", 1)[1].split("'", 1)[0]
    assert nonce
    assert f'nonce="{nonce}"' in r.text
    # every inline script carries the nonce, no bare <script> tag remains
    assert "<script>" not in r.text


# --- A2: sessions --------------------------------------------------------

def test_session_idle_timeout_differs_for_admin_and_user(client):
    conn = dbmod.get_conn()
    admin = make_user(conn, "idleadmin", ADMIN_PW, is_admin=1)
    user = make_user(conn, "idleuser", "user password long")
    admin_token = auth_mod.create_session(conn, admin["id"])
    user_token = auth_mod.create_session(conn, user["id"])
    # 12 minutes idle: past the admin's 10-minute limit, inside the user's 15.
    # The stored deadline is last request + idle, so place it relative to now.
    conn.execute("UPDATE sessions SET expires_at=? WHERE token_hash=?",
                 (_iso(-2 * 60), hashlib.sha256(admin_token.encode()).hexdigest()))
    conn.execute("UPDATE sessions SET expires_at=? WHERE token_hash=?",
                 (_iso(3 * 60), hashlib.sha256(user_token.encode()).hexdigest()))
    conn.commit()
    client.cookies.clear()
    client.cookies.set("photophore_session", admin_token)
    assert client.get("/dashboard", follow_redirects=False).status_code == 303
    client.cookies.clear()
    client.cookies.set("photophore_session", user_token)
    assert client.get("/dashboard", follow_redirects=False).status_code == 200


def test_session_absolute_lifetime(client):
    conn = dbmod.get_conn()
    user = make_user(conn, "olduser", "user password long")
    token = auth_mod.create_session(conn, user["id"])
    conn.execute(
        "UPDATE sessions SET created_at=?, expires_at=? WHERE token_hash=?",
        (_iso(-13 * 3600), _iso(3600), hashlib.sha256(token.encode()).hexdigest()),
    )
    conn.commit()
    client.cookies.clear()
    client.cookies.set("photophore_session", token)
    assert client.get("/dashboard", follow_redirects=False).status_code == 303


def test_login_issues_a_new_token(admin_client):
    first = admin_client.cookies.get("photophore_session")
    _logout(admin_client)
    assert _login(admin_client, "admin", ADMIN_PW).status_code == 303
    second = admin_client.cookies.get("photophore_session")
    assert first and second and first != second


def test_password_change_ends_other_sessions(admin_client):
    conn = dbmod.get_conn()
    me = conn.execute("SELECT id FROM users WHERE username='admin'").fetchone()["id"]
    other = auth_mod.create_session(conn, me, "other-device")
    assert auth_mod.session_user(conn, other) is not None
    r = admin_client.post(
        "/api/account/password",
        json={"current": ADMIN_PW, "new": "a much longer password"},
        headers={"X-CSRF-Token": csrf_of(admin_client)},
    )
    assert r.status_code == 200
    assert auth_mod.session_user(conn, other) is None
    # the session that made the change survives
    assert admin_client.get("/dashboard").status_code == 200


# --- A3: cookie ----------------------------------------------------------

def _set_cookie_for(client, headers=None):
    _logout(client)
    r = _login(client, "admin", ADMIN_PW, headers=headers or {})
    assert r.status_code == 303
    return r.headers.get("set-cookie", "")


def test_cookie_plain_http_keeps_name(admin_client):
    value = _set_cookie_for(admin_client)
    assert value.startswith("photophore_session=")
    assert "HttpOnly" in value
    assert "SameSite=lax" in value
    assert "Secure" not in value
    assert "Max-Age=43200" in value


def test_cookie_uses_host_prefix_over_tls(admin_client):
    value = _set_cookie_for(admin_client, headers={"x-forwarded-proto": "https"})
    assert value.startswith("__Host-photophore_session=")
    assert "Secure" in value
    assert "Path=/" in value


# --- A4: login throttle --------------------------------------------------

def test_login_locks_after_ten_failures_and_admin_unlocks(admin_client):
    make_user(dbmod.get_conn(), "victim", "victim password long")
    for _ in range(10):
        r = _login(admin_client, "victim", "wrong password here")
        assert r.status_code == 200
    # the correct password is refused while locked
    r = _login(admin_client, "victim", "victim password long")
    assert r.status_code == 200
    assert "Too many failed sign-in attempts" in r.text

    # admin clears the lock from the dashboard route
    r = admin_client.post(
        "/admin/unlock",
        data={"csrf": csrf_of(admin_client), "username": "victim"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    r = _login(admin_client, "victim", "victim password long")
    assert r.status_code == 303


def test_non_admin_cannot_unlock(admin_client):
    make_user(dbmod.get_conn(), "member", "member password 1")
    _logout(admin_client)
    assert _login(admin_client, "member", "member password 1").status_code == 303
    r = admin_client.post(
        "/admin/unlock", data={"csrf": csrf_of(admin_client), "username": "admin"},
        follow_redirects=False,
    )
    assert r.status_code == 404


def test_successful_login_clears_failures(admin_client):
    ip = "testclient"
    for _ in range(3):
        _login(admin_client, "admin", "wrong password here")
    assert _login(admin_client, "admin", ADMIN_PW).status_code == 303
    assert not auth_mod.login_locked(dbmod.get_conn(), "admin", ip)


# --- A5: first-run setup token ------------------------------------------

def test_setup_requires_the_one_time_token(client):
    token = setup_token(client)
    assert token
    r = client.post(
        "/setup",
        data={"username": "admin", "password": ADMIN_PW, "confirm": ADMIN_PW},
    )
    assert r.status_code == 200
    assert "Setup token is wrong" in r.text
    assert client.get("/dashboard", follow_redirects=False).status_code == 303

    conn = dbmod.get_conn()
    stored = dbmod.setting(conn, auth_mod.SETUP_TOKEN_KEY)
    assert stored == hashlib.sha256(token.encode()).hexdigest()
    assert token not in stored

    r = client.post(
        "/setup",
        data={"username": "admin", "password": ADMIN_PW, "confirm": ADMIN_PW, "token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert dbmod.setting(conn, auth_mod.SETUP_TOKEN_KEY) is None


def test_setup_token_is_not_leaked_in_the_page(client):
    r = client.get("/setup")
    assert setup_token(client) not in r.text


# --- A6: minimum password length ----------------------------------------

def test_setup_rejects_fourteen_character_password(client):
    fourteen = "a" * 14
    r = client.post(
        "/setup",
        data={"username": "admin", "password": fourteen, "confirm": fourteen,
              "token": setup_token(client)},
    )
    assert r.status_code == 200
    assert "at least 15" in r.text


def test_register_rejects_fourteen_character_password(client):
    conn = dbmod.get_conn()
    make_user(conn, "owner", ADMIN_PW, is_admin=1)
    dbmod.set_setting(conn, "first_run_done", "1")
    dbmod.set_setting(conn, "allow_register", "1")
    fourteen = "a" * 14
    r = client.post(
        "/register",
        data={"username": "newbie", "password": fourteen, "confirm": fourteen},
    )
    assert r.status_code == 200
    assert "at least 15" in r.text


def test_change_password_rejects_fourteen_characters(admin_client):
    fourteen = "b" * 14
    r = admin_client.post(
        "/api/account/password",
        json={"current": ADMIN_PW, "new": fourteen},
        headers={"X-CSRF-Token": csrf_of(admin_client)},
    )
    assert r.status_code == 400
    assert "at least 15" in r.json()["error"]


def test_csp_allows_declared_browser_egress(client):
    from app import config

    csp = client.get("/login").headers["content-security-policy"]
    connect = next(p for p in csp.split(";") if p.strip().startswith("connect-src"))
    assert "'self'" in connect
    for host in config.BROWSER_EGRESS:
        assert f"https://{host}" in connect


def test_loopback_ip_does_not_lock_other_users(client):
    # Behind tailscale serve every client is 127.0.0.1: failures for one
    # name must not lock a different account through the shared IP.
    conn = dbmod.get_conn()
    for i in range(12):
        auth_mod.record_login_failure(conn, f"guess{i}", "127.0.0.1")
    assert not auth_mod.login_locked(conn, "admin", "127.0.0.1")
    for _ in range(10):
        auth_mod.record_login_failure(conn, "admin", "127.0.0.1")
    assert auth_mod.login_locked(conn, "admin", "127.0.0.1")
