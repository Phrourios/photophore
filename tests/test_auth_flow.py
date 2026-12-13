from tests.conftest import csrf_of, setup_token


def _setup(client, username="admin", password="correct horse battery"):
    r = client.post(
        "/setup",
        data={"username": username, "password": password, "confirm": password,
              "token": setup_token(client)},
        follow_redirects=False,
    )
    assert r.status_code == 303
    return r


def test_first_run_redirects_to_setup(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/setup"


def test_setup_creates_admin_and_signs_in(client):
    _setup(client)
    assert client.cookies.get("photophore_session")
    r = client.get("/dashboard")
    assert r.status_code == 200
    assert "admin" in r.text


def test_setup_rejects_short_password(client):
    r = client.post(
        "/setup",
        data={"username": "admin", "password": "short", "confirm": "short",
              "token": setup_token(client)},
    )
    assert r.status_code == 200
    assert "at least" in r.text


def test_setup_runs_once(client):
    _setup(client)
    r = client.get("/setup", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_login_wrong_password(client):
    _setup(client)
    client.post("/logout", data={"csrf": csrf_of(client)}, follow_redirects=False)
    r = client.post("/login", data={"username": "admin", "password": "wrongwrongwrong"}, follow_redirects=False)
    assert r.status_code == 200
    assert "Wrong username or password" in r.text


def test_login_good_password(client):
    _setup(client)
    client.post("/logout", data={"csrf": csrf_of(client)}, follow_redirects=False)
    r = client.post("/login", data={"username": "admin", "password": "correct horse battery"}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/dashboard"


def test_logout_requires_csrf(client):
    _setup(client)
    r = client.post("/logout", data={"csrf": "bogus"}, follow_redirects=False)
    assert r.status_code == 403
    # session survived the forged request
    assert client.get("/dashboard").status_code == 200


def test_logout_works_with_csrf(client):
    _setup(client)
    r = client.post("/logout", data={"csrf": csrf_of(client)}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"
    assert client.get("/dashboard", follow_redirects=False).status_code == 303


def test_register_disabled_by_default(admin_client):
    assert admin_client.get("/register").status_code == 403