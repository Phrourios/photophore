import hashlib
import re
import threading
from pathlib import Path

from app import config, db as dbmod
from tests.conftest import csrf_of
from tests.helpers import make_user

BODY = b"\x00" * 12 + b"secret-ciphertext-bytes"


def _upload(client, body=BODY, name="test.bin", mode="key", **extra):
    params = {"name": name, "mode": mode, **extra}
    return client.post(
        "/api/drop", params=params, content=body,
        headers={"X-CSRF-Token": csrf_of(client)},
    )


def test_upload_requires_auth_and_csrf(client):
    r = client.post("/api/drop", params={"name": "x"}, content=BODY)
    assert r.status_code == 401


def test_upload_requires_csrf(admin_client):
    r = admin_client.post("/api/drop", params={"name": "x"}, content=BODY)
    assert r.status_code == 403


def test_upload_key_mode_stores_ciphertext_only(admin_client):
    r = _upload(admin_client)
    assert r.status_code == 200
    data = r.json()
    assert data["ok"] and data["token"] and data["url"].startswith("/drop/")

    conn = dbmod.get_conn()
    row = conn.execute("SELECT * FROM drops WHERE id=?", (data["id"],)).fetchone()
    blob = config.DROPS_DIR / f"{row['blob_uuid']}.bin"
    assert blob.exists()
    assert oct(blob.stat().st_mode)[-3:] == "600"
    assert blob.read_bytes() == BODY
    assert row["mode"] == "key"

    # the token is stored only as a hash
    link = conn.execute("SELECT * FROM drop_links WHERE drop_id=?", (data["id"],)).fetchone()
    assert link["token_hash"] == hashlib.sha256(data["token"].encode()).hexdigest()
    assert data["token"] not in link["token_hash"]


def test_blob_download_and_limit(admin_client):
    data = _upload(admin_client, max_downloads="1").json()
    url = f"/api/drop/{data['token']}/blob"
    r1 = admin_client.get(url)
    assert r1.status_code == 200
    assert r1.content == BODY
    r2 = admin_client.get(url)
    assert r2.status_code == 410  # limit reached
    assert r2.json()["error"] == "download limit reached"


def test_parallel_claims_let_exactly_the_limit_through(admin_client):
    # The claim is one conditional UPDATE, so racing requests get exactly
    # max_downloads slots and the rest are refused. Driving the real claim
    # helper from threads proves the gate without HTTP-layer noise.
    from app.routers.drop import _claim_slot

    data = _upload(admin_client, max_downloads="2").json()
    conn = dbmod.get_conn()
    link_id = conn.execute(
        "SELECT id FROM drop_links WHERE drop_id=?", (data["id"],)
    ).fetchone()["id"]

    n = 6
    barrier = threading.Barrier(n)
    claimed = []
    lock = threading.Lock()

    def worker():
        barrier.wait(timeout=10)
        c = dbmod.get_conn()  # its own thread-local connection
        ok = _claim_slot(c, link_id)
        c.commit()
        with lock:
            claimed.append(ok)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sum(claimed) == 2, claimed
    uses = dbmod.get_conn().execute(
        "SELECT uses FROM drop_links WHERE id=?", (link_id,)
    ).fetchone()["uses"]
    assert uses == 2


def test_js_kdf_constant_matches_config():
    # The node drop-crypto test pins the iteration count; it must stay in sync
    # with app/config.py so the two ends of a password drop agree.
    js = (Path(__file__).resolve().parent / "js" / "drop-crypto.test.mjs").read_text()
    m = re.search(r"KDF_ITERS\s*=\s*(\d+)", js)
    assert m, "KDF_ITERS constant not found in drop-crypto.test.mjs"
    assert int(m.group(1)) == config.KDF_ITERS


def test_expired_link_is_gone(admin_client):
    data = _upload(admin_client).json()
    conn = dbmod.get_conn()
    conn.execute("UPDATE drops SET expires_at='2020-01-01T00:00:00+00:00' WHERE id=?", (data["id"],))
    conn.execute("UPDATE drop_links SET expires_at='2020-01-01T00:00:00+00:00' WHERE drop_id=?", (data["id"],))
    conn.commit()
    r = admin_client.get(f"/api/drop/{data['token']}/blob")
    assert r.status_code == 410


def test_password_mode_needs_salt_and_stores_it(admin_client):
    r = _upload(admin_client, mode="password")
    assert r.status_code == 400  # no kdf_salt
    data = _upload(admin_client, mode="password", kdf_salt="c2FsdHNhbHRzYWx0MTI=", max_downloads="0").json()
    conn = dbmod.get_conn()
    row = conn.execute("SELECT * FROM drops WHERE id=?", (data["id"],)).fetchone()
    assert row["kdf_salt"] == "c2FsdHNhbHRzYWx0MTI="
    meta = admin_client.get(f"/api/drop/{data['token']}/meta").json()
    assert meta["kdf_salt"] == "c2FsdHNhbHRzYWx0MTI="
    assert meta["kdf_iters"] == config.KDF_ITERS


def test_view_page_and_bad_token(admin_client):
    data = _upload(admin_client, name="holiday.jpg").json()
    r = admin_client.get(f"/drop/{data['token']}")
    assert r.status_code == 200
    assert "holiday.jpg" in r.text
    assert admin_client.get("/drop/deadbeef").status_code == 404


def test_delete_removes_blob_and_rows(admin_client):
    data = _upload(admin_client).json()
    conn = dbmod.get_conn()
    row = conn.execute("SELECT blob_uuid FROM drops WHERE id=?", (data["id"],)).fetchone()
    blob = config.DROPS_DIR / f"{row['blob_uuid']}.bin"
    assert blob.exists()

    r = admin_client.delete(f"/api/drop/{data['id']}", headers={"X-CSRF-Token": csrf_of(admin_client)})
    assert r.status_code == 200
    assert not blob.exists()
    assert conn.execute("SELECT COUNT(*) c FROM drops WHERE id=?", (data["id"],)).fetchone()["c"] == 0
    assert conn.execute("SELECT COUNT(*) c FROM drop_links WHERE drop_id=?", (data["id"],)).fetchone()["c"] == 0


def test_non_owner_cannot_delete(admin_client):
    data = _upload(admin_client).json()
    conn = dbmod.get_conn()
    make_user(conn, "mallory", "mallorypassword1")
    admin_client.post("/logout", data={"csrf": csrf_of(admin_client)}, follow_redirects=False)
    r = admin_client.post("/login", data={"username": "mallory", "password": "mallorypassword1"}, follow_redirects=False)
    assert r.status_code == 303
    r = admin_client.delete(
        f"/api/drop/{data['id']}", headers={"X-CSRF-Token": csrf_of(admin_client)}
    )
    assert r.status_code == 404  # existence not leaked


def test_empty_and_oversize_rejected(admin_client, monkeypatch):
    r = _upload(admin_client, body=b"")
    assert r.status_code == 400

    monkeypatch.setattr(config, "MAX_UPLOAD_BYTES", 10)
    conn = dbmod.get_conn()
    before = set(config.DROPS_DIR.glob("*.bin"))
    r = _upload(admin_client, body=b"x" * 50)
    assert r.status_code == 413
    after = set(config.DROPS_DIR.glob("*.bin"))
    assert after == before  # no orphan blob left behind


def test_drop_page_lists_own_drops(admin_client):
    _upload(admin_client, name="listed.txt")
    html = admin_client.get("/drop").text
    assert "listed.txt" in html