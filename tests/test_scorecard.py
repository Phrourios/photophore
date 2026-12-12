from app import db as dbmod
from tests.conftest import csrf_of


class FakeResp:
    def __init__(self, status, json_data=None, text=""):
        self.status_code = status
        self._json = json_data
        self.text = text

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


def _run(client, browser=None, email="", domain=""):
    return client.post(
        "/api/scorecard/run",
        json={"browser": browser or {}, "email": email, "domain": domain},
        headers={"X-CSRF-Token": csrf_of(client)},
    )


def test_page_requires_auth(client):
    r = client.get("/scorecard", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_page_renders_after_setup(admin_client):
    r = admin_client.get("/scorecard")
    assert r.status_code == 200
    assert "Scorecard" in r.text


def test_run_requires_csrf(admin_client):
    r = admin_client.post("/api/scorecard/run", json={"browser": {}})
    assert r.status_code == 403


def test_run_with_browser_checks_only(admin_client):
    browser = {
        "breach": {"checked": 2, "breached": 0},
        "strength": {"level": "strong"},
        "webrtc": {"exposed": False, "ips": 0},
        "fingerprint": {"class": "common"},
    }
    r = _run(admin_client, browser=browser)
    assert r.status_code == 200
    data = r.json()
    # email (20) and domain (15) skipped: they earn 0, ceiling stays 100
    assert data["score"] == 65
    by_name = {c["name"]: c for c in data["checks"]}
    assert by_name["Password breaches"]["status"] == "pass"
    assert by_name["Email breaches"]["status"] == "skipped"
    assert by_name["Domain posture"]["status"] == "skipped"


def test_run_breached_passwords_fail(admin_client):
    browser = {"breach": {"checked": 3, "breached": 1}}
    data = _run(admin_client, browser=browser).json()
    by_name = {c["name"]: c for c in data["checks"]}
    assert by_name["Password breaches"]["status"] == "fail"
    assert data["score"] == 0  # fail earns 0, everything else was skipped


def test_rejects_bad_email(admin_client):
    r = _run(admin_client, email="not-an-email")
    assert r.status_code == 400


def test_hibp_key_is_stored_and_never_shown(admin_client):
    r = admin_client.post(
        "/api/scorecard/hibp-key",
        json={"key": "secret-key-abc"},
        headers={"X-CSRF-Token": csrf_of(admin_client)},
    )
    assert r.status_code == 200
    assert r.json() == {"ok": True, "set": True}
    assert "secret-key-abc" not in admin_client.get("/scorecard").text
    from app.auth import get_user_secret

    assert get_user_secret(dbmod.get_conn(), 1, "hibp_api_key") == "secret-key-abc"


def test_email_check_pass_on_404(admin_client, monkeypatch):
    import app.routers.scorecard as sc

    calls = []

    def fake_fetch(conn, user_id, host, purpose, **kw):
        calls.append((host, purpose, kw.get("path")))
        return FakeResp(404)

    monkeypatch.setattr(sc, "fetch", fake_fetch)
    admin_client.post(
        "/api/scorecard/hibp-key",
        json={"key": "k"},
        headers={"X-CSRF-Token": csrf_of(admin_client)},
    )
    data = _run(admin_client, email="someone@example.com").json()
    by_name = {c["name"]: c for c in data["checks"]}
    assert by_name["Email breaches"]["status"] == "pass"
    assert calls and calls[0][0] == "haveibeenpwned.com"


def test_email_check_fails_on_breaches(admin_client, monkeypatch):
    import app.routers.scorecard as sc

    monkeypatch.setattr(
        sc, "fetch", lambda *a, **kw: FakeResp(200, json_data=[{"Name": "Adobe"}, {"Name": "Collection1"}])
    )
    admin_client.post(
        "/api/scorecard/hibp-key",
        json={"key": "k"},
        headers={"X-CSRF-Token": csrf_of(admin_client)},
    )
    data = _run(admin_client, email="someone@example.com").json()
    by_name = {c["name"]: c for c in data["checks"]}
    assert by_name["Email breaches"]["status"] == "fail"
    assert "Adobe" in by_name["Email breaches"]["detail"]


def test_domain_check_warns_on_missing_dmarc(admin_client, monkeypatch):
    import app.routers.scorecard as sc

    def fake_fetch(conn, user_id, host, purpose, **kw):
        assert host == "dns.google"
        name = kw["params"]["name"]
        if name == "example.com":
            return FakeResp(200, json_data={"Answer": [{"type": 16, "data": '"v=spf1 -all"'}]})
        return FakeResp(200, json_data={"Answer": []})

    monkeypatch.setattr(sc, "fetch", fake_fetch)
    data = _run(admin_client, domain="example.com").json()
    by_name = {c["name"]: c for c in data["checks"]}
    assert by_name["Domain posture"]["status"] == "warn"
    assert "DMARC" in by_name["Domain posture"]["detail"]


def test_audit_is_persisted(admin_client):
    _run(admin_client, browser={"breach": {"checked": 1, "breached": 0}})
    html = admin_client.get("/scorecard").text
    assert "History" in html
    conn = dbmod.get_conn()
    row = conn.execute("SELECT COUNT(*) c FROM audits WHERE user_id=1").fetchone()
    assert row["c"] == 1