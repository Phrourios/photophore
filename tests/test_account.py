from app.auth import change_password
from app import db as dbmod
from tests.conftest import csrf_of, setup_token


def _setup(client):
    client.post(
        "/setup",
        data={"username": "admin", "password": "correct horse battery",
              "confirm": "correct horse battery", "token": setup_token(client)},
        follow_redirects=False,
    )


def test_change_password_requires_auth(client):
    r = client.post("/api/account/password", json={"current": "x", "new": "y"})
    assert r.status_code == 401


def test_change_password_requires_csrf(admin_client):
    r = admin_client.post("/api/account/password", json={"current": "correct horse battery", "new": " newPassword123"})
    assert r.status_code == 403


def test_change_password_wrong_current(admin_client):
    r = admin_client.post(
        "/api/account/password",
        json={"current": "wrongpassword", "new": "newpassword123"},
        headers={"X-CSRF-Token": csrf_of(admin_client)},
    )
    assert r.status_code == 400
    assert "current password is wrong" in r.json()["error"]


def test_change_password_short_new(admin_client):
    r = admin_client.post(
        "/api/account/password",
        json={"current": "correct horse battery", "new": "short"},
        headers={"X-CSRF-Token": csrf_of(admin_client)},
    )
    assert r.status_code == 400


def test_change_password_works(admin_client):
    h = {"X-CSRF-Token": csrf_of(admin_client)}
    r = admin_client.post(
        "/api/account/password",
        json={"current": "correct horse battery", "new": "brand new password"},
        headers=h,
    )
    assert r.status_code == 200
    # old password no longer works, new one does
    admin_client.post("/logout", data={"csrf": csrf_of(admin_client)}, follow_redirects=False)
    r = admin_client.post("/login", data={"username": "admin", "password": "correct horse battery"}, follow_redirects=False)
    assert r.status_code == 200
    assert "Wrong username or password" in r.text
    r = admin_client.post("/login", data={"username": "admin", "password": "brand new password"}, follow_redirects=False)
    assert r.status_code == 303


def test_change_password_helper_direct(client):
    conn = dbmod.get_conn()
    from tests.helpers import make_user

    user = make_user(conn, "direct", "initialpassword1")
    ok, err = change_password(conn, user["id"], "initialpassword1", "replacedpassword1")
    assert ok and err == ""
    ok, err = change_password(conn, user["id"], "wrong", "whatever12345")
    assert not ok
    row = conn.execute("SELECT pw_hash FROM users WHERE username='direct'").fetchone()
    import bcrypt

    assert bcrypt.checkpw(b"replacedpassword1", row["pw_hash"].encode())