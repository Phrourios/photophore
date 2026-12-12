from app import db as dbmod
from app.optout_brokers import BROKERS
from tests.conftest import csrf_of
from tests.helpers import make_user

PROFILE = {
    "full_name": "Jane Q. Public",
    "address": "123 Main St",
    "city": "Springfield",
    "state": "IL",
    "zip": "62701",
    "email": "jane@example.com",
    "phone": "2175550100",
    "notes": "alias J.Q. Public",
}


def _save_profile(client, profile=PROFILE):
    return client.post(
        "/api/optout/profile",
        json=profile,
        headers={"X-CSRF-Token": csrf_of(client)},
    )


def test_page_requires_auth(client):
    r = client.get("/optout", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_page_lists_brokers(admin_client):
    html = admin_client.get("/optout").text
    assert "Whitepages" in html
    assert "Spokeo" in html
    assert len(BROKERS) >= 8


def test_profile_saves_and_shows(admin_client):
    r = _save_profile(admin_client)
    assert r.status_code == 200
    html = admin_client.get("/optout").text
    assert "Jane Q. Public" in html
    assert "123 Main St" in html


def test_letter_requires_name(admin_client):
    r = admin_client.post(
        "/api/optout/whitepages/letter", headers={"X-CSRF-Token": csrf_of(admin_client)}
    )
    assert r.status_code == 400


def test_letter_contains_profile_and_broker(admin_client):
    _save_profile(admin_client)
    r = admin_client.post(
        "/api/optout/spokeo/letter", headers={"X-CSRF-Token": csrf_of(admin_client)}
    )
    assert r.status_code == 200
    letter = r.json()["letter"]
    assert "Jane Q. Public" in letter
    assert "Spokeo" in letter
    assert "1798.105" in letter  # the deletion right it cites
    assert "jane@example.com" in letter
    # stored on the row
    conn = dbmod.get_conn()
    row = conn.execute("SELECT * FROM optouts WHERE user_id=1 AND broker_key='spokeo'").fetchone()
    assert row["letter"] == letter
    assert row["status"] == "todo"


def test_status_updates(admin_client):
    h = {"X-CSRF-Token": csrf_of(admin_client)}
    r = admin_client.post("/api/optout/radaris/status", json={"status": "sent"}, headers=h)
    assert r.status_code == 200
    conn = dbmod.get_conn()
    row = conn.execute("SELECT * FROM optouts WHERE user_id=1 AND broker_key='radaris'").fetchone()
    assert row["status"] == "sent"

    r = admin_client.post("/api/optout/radaris/status", json={"status": "bogus"}, headers=h)
    assert r.status_code == 400

    r = admin_client.post("/api/optout/nonexistent/status", json={"status": "sent"}, headers=h)
    assert r.status_code == 404


def test_letters_and_status_are_per_user(admin_client):
    _save_profile(admin_client)
    admin_client.post(
        "/api/optout/whitepages/letter", headers={"X-CSRF-Token": csrf_of(admin_client)}
    )
    conn = dbmod.get_conn()
    make_user(conn, "bob2", "bob2password1")
    admin_client.post("/logout", data={"csrf": csrf_of(admin_client)}, follow_redirects=False)
    admin_client.post("/login", data={"username": "bob2", "password": "bob2password1"}, follow_redirects=False)

    # bob2 has no letter of his own and cannot see jane's
    r = admin_client.post(
        "/api/optout/whitepages/letter", headers={"X-CSRF-Token": csrf_of(admin_client)}
    )
    assert r.status_code == 400  # bob2 has no profile name yet

    html = admin_client.get("/optout").text
    assert "Jane Q. Public" not in html

    # bob2 setting his status does not touch jane's row
    admin_client.post(
        "/api/optout/whitepages/status",
        json={"status": "confirmed"},
        headers={"X-CSRF-Token": csrf_of(admin_client)},
    )
    row = conn.execute("SELECT * FROM optouts WHERE broker_key='whitepages' AND user_id=1").fetchone()
    assert row["status"] == "todo"
    row2 = conn.execute("SELECT * FROM optouts WHERE broker_key='whitepages' AND user_id=2").fetchone()
    assert row2["status"] == "confirmed"


def test_broker_table_is_sane():
    keys = [b["key"] for b in BROKERS]
    assert len(keys) == len(set(keys))
    for b in BROKERS:
        assert b["name"] and b["url"].startswith("https://") and b["method"]