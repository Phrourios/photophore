from app import db as dbmod
from tests.conftest import csrf_of, setup_token
from tests.helpers import make_user


def _setup(client):
    client.post(
        "/setup",
        data={"username": "admin", "password": "correct horse battery",
              "confirm": "correct horse battery", "token": setup_token(client)},
        follow_redirects=False,
    )


def test_users_cannot_see_eachothers_ledger(client):
    _setup(client)
    conn = dbmod.get_conn()
    make_user(conn, "alice", "alicepassword1")
    make_user(conn, "bob", "bobpassword123")
    alice = conn.execute("SELECT * FROM users WHERE username='alice'").fetchone()
    bob = conn.execute("SELECT * FROM users WHERE username='bob'").fetchone()
    conn.execute(
        "INSERT INTO ledger (user_id, ts, host, purpose, method, url, status) VALUES (?,?,?,?,?,?,?)",
        (alice["id"], "2026-01-01T00:00:00+00:00", "alice.example", "alice call", "GET", "https://alice.example/", "ok"),
    )
    conn.execute(
        "INSERT INTO ledger (user_id, ts, host, purpose, method, url, status) VALUES (?,?,?,?,?,?,?)",
        (bob["id"], "2026-01-01T00:00:00+00:00", "bob.example", "bob call", "GET", "https://bob.example/", "ok"),
    )
    conn.commit()

    client.post("/logout", data={"csrf": csrf_of(client)}, follow_redirects=False)
    r = client.post("/login", data={"username": "alice", "password": "alicepassword1"}, follow_redirects=False)
    assert r.status_code == 303
    html = client.get("/ledger").text
    assert "alice.example" in html
    assert "bob.example" not in html


def test_admin_sees_all_ledger_rows(client):
    _setup(client)
    conn = dbmod.get_conn()
    make_user(conn, "carol", "carolpassword1")
    carol = conn.execute("SELECT * FROM users WHERE username='carol'").fetchone()
    conn.execute(
        "INSERT INTO ledger (user_id, ts, host, purpose, method, url, status) VALUES (?,?,?,?,?,?,?)",
        (carol["id"], "2026-01-01T00:00:00+00:00", "carol.example", "carol call", "GET", "https://carol.example/", "ok"),
    )
    conn.commit()
    html = client.get("/ledger").text
    assert "carol.example" in html
    assert "carol" in html  # admin sees the user column