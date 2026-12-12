from app import db as dbmod
from tests.conftest import csrf_of
from tests.helpers import make_user

H = lambda client: {"X-CSRF-Token": csrf_of(client)}


def _add(client, kind, value, label=""):
    return client.post(
        "/api/watch/targets",
        json={"kind": kind, "value": value, "label": label},
        headers=H(client),
    )


def test_page_requires_auth(client):
    r = client.get("/watch", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_target_validation(admin_client):
    assert _add(admin_client, "phone", "2175550100").status_code == 400
    assert _add(admin_client, "email", "not-an-email").status_code == 400
    assert _add(admin_client, "domain", "not a domain!").status_code == 400
    assert _add(admin_client, "email", "me@example.com").status_code == 200
    assert _add(admin_client, "email", "me@example.com").status_code == 409  # duplicate
    assert _add(admin_client, "domain", "example.com").status_code == 200
    assert _add(admin_client, "username", "jsmith99").status_code == 200


def test_run_without_targets(admin_client):
    r = admin_client.post("/api/watch/run", headers=H(admin_client))
    assert r.status_code == 200
    assert r.json() == {"checked": 0, "events": 0, "skipped": []}


def test_email_target_skipped_without_key(admin_client):
    _add(admin_client, "email", "me@example.com")
    data = admin_client.post("/api/watch/run", headers=H(admin_client)).json()
    assert data["checked"] == 0
    assert data["skipped"][0]["why"] == "no HIBP API key set"
    conn = dbmod.get_conn()
    assert conn.execute("SELECT COUNT(*) c FROM watch_events").fetchone()["c"] == 0


def test_email_target_finds_breaches(admin_client, monkeypatch):
    import app.watchlib as w

    admin_client.post(
        "/api/scorecard/hibp-key", json={"key": "k"}, headers=H(admin_client)
    )
    _add(admin_client, "email", "me@example.com")

    class FakeResp:
        status_code = 200

        def json(self):
            return [{"Name": "Adobe"}, {"Name": "Collectors"}]

    calls = []

    def fake_fetch(conn, user_id, host, purpose, **kw):
        calls.append((host, purpose))
        return FakeResp()

    monkeypatch.setattr(w, "fetch", fake_fetch)
    data = admin_client.post("/api/watch/run", headers=H(admin_client)).json()
    assert data["checked"] == 1
    assert data["events"] == 1
    assert calls[0][0] == "haveibeenpwned.com"
    conn = dbmod.get_conn()
    ev = conn.execute("SELECT * FROM watch_events").fetchone()
    assert "Adobe" in ev["detail"]
    assert "Collectors" in ev["detail"]


def test_email_target_clean_on_404(admin_client, monkeypatch):
    import app.watchlib as w

    admin_client.post(
        "/api/scorecard/hibp-key", json={"key": "k"}, headers=H(admin_client)
    )
    _add(admin_client, "email", "clean@example.com")

    class FakeResp:
        status_code = 404

        def json(self):
            return {}

    monkeypatch.setattr(w, "fetch", lambda *a, **kw: FakeResp())
    data = admin_client.post("/api/watch/run", headers=H(admin_client)).json()
    assert data["checked"] == 1
    assert data["events"] == 0


def test_domain_baseline_then_change(admin_client, monkeypatch):
    import app.watchlib as w

    _add(admin_client, "domain", "example.com")
    state = {"mx": "10 mail.example.com."}

    class FakeResp:
        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    def fake_fetch(conn, user_id, host, purpose, **kw):
        assert host == "dns.google"
        rtype = kw["params"]["type"]
        if rtype == "MX":
            return FakeResp({"Answer": [{"type": 15, "data": state["mx"]}]})
        return FakeResp({"Answer": [{"type": 16, "data": '"v=spf1 -all"'}]})

    monkeypatch.setattr(w, "fetch", fake_fetch)

    # first run: baseline, no event
    data = admin_client.post("/api/watch/run", headers=H(admin_client)).json()
    assert data["checked"] == 1 and data["events"] == 0

    # second run, unchanged: no event
    data = admin_client.post("/api/watch/run", headers=H(admin_client)).json()
    assert data["events"] == 0

    # MX changes: event
    state["mx"] = "20 newmail.evil.example."
    data = admin_client.post("/api/watch/run", headers=H(admin_client)).json()
    assert data["events"] == 1
    conn = dbmod.get_conn()
    ev = conn.execute("SELECT * FROM watch_events ORDER BY id DESC LIMIT 1").fetchone()
    assert "MX changed" in ev["detail"]


def test_username_target_skipped(admin_client):
    _add(admin_client, "username", "jsmith99")
    data = admin_client.post("/api/watch/run", headers=H(admin_client)).json()
    assert data["checked"] == 0
    assert "no source for usernames yet" in data["skipped"][0]["why"]


def test_delete_target_is_owner_only(admin_client):
    _add(admin_client, "email", "me@example.com")
    conn = dbmod.get_conn()
    t = conn.execute("SELECT id FROM watch_targets").fetchone()
    # admin (user 1) deletes it
    r = admin_client.delete(f"/api/watch/targets/{t['id']}", headers=H(admin_client))
    assert r.status_code == 200
    assert conn.execute("SELECT COUNT(*) c FROM watch_targets").fetchone()["c"] == 0
    # deleting again, or someone else's, is 404
    assert admin_client.delete(f"/api/watch/targets/{t['id']}", headers=H(admin_client)).status_code == 404


def test_run_watch_cli(tmp_path, admin_client, monkeypatch):
    import json
    import os
    import subprocess
    import sys
    from pathlib import Path

    _add(admin_client, "username", "jsmith99")
    monkeypatch.setenv("PHOTOPHORE_DATA", str(tmp_path))
    root = Path(__file__).resolve().parent.parent
    env = dict(os.environ)
    script = str(root / "scripts" / "run_watch.py")
    r = subprocess.run([sys.executable, script, "admin"], capture_output=True, text=True, env=env, cwd=root)
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert data["skipped"][0]["why"] == "no source for usernames yet"
    r = subprocess.run([sys.executable, script, "nobody"], capture_output=True, text=True, env=env, cwd=root)
    assert r.returncode == 1


def test_watch_page_shows_targets_and_events(admin_client, monkeypatch):
    import app.watchlib as w

    admin_client.post(
        "/api/scorecard/hibp-key", json={"key": "k"}, headers=H(admin_client)
    )
    _add(admin_client, "email", "leak@example.com", label="old account")

    class FakeResp:
        status_code = 200

        def json(self):
            return [{"Name": "MySpace"}]

    monkeypatch.setattr(w, "fetch", lambda *a, **kw: FakeResp())
    admin_client.post("/api/watch/run", headers=H(admin_client))
    html = admin_client.get("/watch").text
    assert "leak@example.com" in html
    assert "MySpace" in html