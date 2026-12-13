"""Key wrapping (app/keystore.py), the startup migration, sensor key
rotation with overlap, and scripts/keys.py. NIST SC-12, SC-28, IA-5(2)."""
import json
import os
import stat
import threading
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from app import keystore, signing

from tests.conftest import csrf_of


@pytest.fixture()
def kek(tmp_path, monkeypatch):
    """An isolated KEK file for one test. Never touches ~/.config."""
    path = tmp_path / "hub.kek"
    monkeypatch.setenv("PHOTOPHORE_KEK_FILE", str(path))
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    keystore.reset()
    yield path
    keystore.reset()


@pytest.fixture()
def dbconn(tmp_path, monkeypatch, kek):
    """A scratch database with the schema and the migration already run."""
    from app import config, db as dbmod

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", tmp_path / "drops")
    dbmod._local = threading.local()
    dbmod.init_schema()
    yield dbmod.get_conn()
    dbmod._local = threading.local()


def add_legacy_rows(conn):
    """Rows the way an install before key wrapping would hold them."""
    conn.execute(
        "INSERT INTO users (username, pw_hash, is_admin, created_at) "
        "VALUES ('legacy','x',0,'2026-01-01T00:00:00Z')"
    )
    cur = conn.execute(
        "INSERT INTO sensors (site_id, name, kind, label, allowed_sources, interval_s, created_at) "
        "VALUES (1,'legacy-1','scanner','','[\"192.168.1.40\"]',900,'2026-01-01T00:00:00Z')"
    )
    conn.execute(
        "INSERT INTO sensor_keys (sensor_pk, key, created_at) VALUES (?, 'legacy-plain-key', '2026-01-01T00:00:00Z')",
        (cur.lastrowid,),
    )
    conn.execute("INSERT INTO settings (key, value) VALUES ('server_secret', 'legacy-plain-secret')")
    conn.execute(
        "INSERT INTO user_secrets (user_id, name, value) VALUES (1, 'hibp_api_key', 'legacy-plain-user')"
    )
    conn.commit()


# ---------------------------------------------------------------- primitives

def test_wrap_unwrap_roundtrip(kek):
    ks = keystore.get_store()
    wrapped = ks.wrap("abc123", "sensor_key:7")
    assert wrapped.startswith("v1:")
    assert ks.unwrap(wrapped, "sensor_key:7") == "abc123"


def test_created_kek_is_mode_0600(kek):
    keystore.get_store()
    assert stat.S_IMODE(kek.stat().st_mode) == 0o600


def test_kek_mode_0644_is_refused(kek):
    keystore.create_kek(kek)
    os.chmod(kek, 0o644)
    keystore.reset()
    with pytest.raises(keystore.KeystoreError):
        keystore.get_store()


def test_wrong_kek_size_is_refused(kek):
    kek.write_bytes(b"short")
    os.chmod(kek, 0o600)
    keystore.reset()
    with pytest.raises(keystore.KeystoreError):
        keystore.get_store()


def test_wrong_associated_data_fails(kek):
    ks = keystore.get_store()
    wrapped = ks.wrap("secret-material", "sensor_key:1")
    with pytest.raises(keystore.KeystoreError):
        ks.unwrap(wrapped, "sensor_key:2")


def test_wrapped_value_copied_to_another_row_fails(kek):
    ks = keystore.get_store()
    wrapped = ks.wrap("secret-material", "user_secret:1:hibp_api_key")
    with pytest.raises(keystore.KeystoreError):
        ks.unwrap(wrapped, "user_secret:2:hibp_api_key")


def test_plaintext_value_is_refused(kek):
    ks = keystore.get_store()
    with pytest.raises(keystore.KeystoreError):
        ks.unwrap("a-plaintext-value", "server_secret")


def test_copied_database_without_the_kek_cannot_open_keys(tmp_path, monkeypatch):
    """The attack the design answers: copy the database, hold no KEK."""
    import sqlite3

    from app import config, db as dbmod, platform_store as store

    first, second = tmp_path / "a", tmp_path / "b"
    monkeypatch.setattr(config, "DATA_DIR", first)
    monkeypatch.setattr(config, "DB_PATH", first / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", first / "drops")
    monkeypatch.setenv("PHOTOPHORE_KEK_FILE", str(tmp_path / "a.kek"))
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    keystore.reset()
    dbmod._local = threading.local()
    dbmod.init_schema()
    store.register_sensor(dbmod.get_conn(), "copy-1", "scanner", "", ["127.0.0.1"], 900)

    # The copy lands on another host with a different KEK. The backup API
    # folds the WAL into one self-contained file, as a real copy would be.
    second.mkdir()
    src = sqlite3.connect(str(first / "photophore.db"))
    dst = sqlite3.connect(str(second / "photophore.db"))
    src.backup(dst)
    dst.close()
    src.close()
    monkeypatch.setattr(config, "DATA_DIR", second)
    monkeypatch.setattr(config, "DB_PATH", second / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", second / "drops")
    monkeypatch.setenv("PHOTOPHORE_KEK_FILE", str(tmp_path / "b.kek"))
    keystore.reset()
    dbmod._local = threading.local()
    with pytest.raises(keystore.KeystoreError):
        store.active_sensor(dbmod.get_conn(), "copy-1")
    dbmod._local = threading.local()


# ---------------------------------------------------------------- migration

def test_migration_wraps_plaintext_and_is_idempotent(dbconn):
    from app import platform_store as store

    add_legacy_rows(dbconn)
    counts = store.migrate_wrapped(dbconn)
    assert counts == {"sensor_keys": 1, "server_secret": 1, "user_secrets": 1}
    row = dbconn.execute("SELECT key FROM sensor_keys WHERE sensor_pk=1").fetchone()
    assert keystore.is_wrapped(row["key"])
    assert keystore.get_store().unwrap(row["key"], "sensor_key:1") == "legacy-plain-key"
    again = store.migrate_wrapped(dbconn)
    assert again == {"sensor_keys": 0, "server_secret": 0, "user_secrets": 0}


def test_reads_refuse_plaintext(dbconn):
    """A plaintext value is refused, not used: migration is the only path in."""
    from app import platform_store as store

    add_legacy_rows(dbconn)
    with pytest.raises(keystore.KeystoreError):
        store.active_sensor(dbconn, "legacy-1")


def test_server_secret_is_stored_wrapped(dbconn):
    from app import auth

    plain = auth.server_secret(dbconn)
    row = dbconn.execute("SELECT value FROM settings WHERE key='server_secret'").fetchone()
    assert keystore.is_wrapped(row["value"])
    assert plain not in row["value"]
    assert auth.server_secret(dbconn) == plain


def test_user_secret_roundtrip(dbconn):
    from app import auth

    dbconn.execute(
        "INSERT INTO users (username, pw_hash, is_admin, created_at) "
        "VALUES ('secret-user','x',0,'2026-01-01T00:00:00Z')"
    )
    dbconn.commit()
    auth.set_user_secret(dbconn, 1, "hibp_api_key", "secret-key-abc")
    row = dbconn.execute("SELECT value FROM user_secrets WHERE user_id=1").fetchone()
    assert keystore.is_wrapped(row["value"])
    assert auth.get_user_secret(dbconn, 1, "hibp_api_key") == "secret-key-abc"


def test_ingest_accepts_a_signed_batch_after_migration(tmp_path, monkeypatch, kek):
    """A legacy install upgrades: plaintext rows get wrapped at startup and
    the sensor's original key still verifies."""
    from app import config, db as dbmod

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", tmp_path / "drops")
    dbmod._local = threading.local()
    dbmod.init_schema()
    add_legacy_rows(dbmod.get_conn())

    from app.ingest import create_ingest_app

    with TestClient(create_ingest_app(), client=("192.168.1.40", 50000)) as c:
        body = json.dumps({"events": [{
            "v": 1, "sensor_id": "legacy-1", "event_id": str(uuid.uuid4()),
            "ts": "2026-12-12T15:04:05Z", "kind": "scan.diff", "severity": "medium",
            "target": "192.168.1.20:9090", "summary": "new open port", "data": {"port": 9090},
        }]}).encode()
        headers = signing.signed_headers("legacy-1", "legacy-plain-key", body)
        headers["content-type"] = "application/json"
        r = c.post("/ingest/v1/events", content=body, headers=headers)
    assert r.status_code == 200
    assert r.json()["accepted"] == 1
    dbmod._local = threading.local()


# ---------------------------------------------------------------- rotation

def test_rotation_overlap_accepts_both_keys(dbconn):
    from app import platform_store as store

    key = store.register_sensor(dbconn, "rot-1", "scanner", "", ["127.0.0.1"], 900)
    sensor = store.active_sensor(dbconn, "rot-1")
    assert store.key_candidates(dbconn, sensor) == [key]

    new_key = store.rotate_sensor_key(dbconn, sensor["id"])
    assert new_key != key
    sensor = store.active_sensor(dbconn, "rot-1")
    candidates = store.key_candidates(dbconn, sensor)
    assert new_key in candidates and key in candidates

    # Both keys verify the same signed batch inside the window.
    body = b'{"events": []}'
    ts = int(time.time())
    nonce = "rotationtest" + "0123456789"
    for k in (key, new_key):
        sig = signing.sign(k, ts, nonce, body)
        assert signing.check(k, str(ts), nonce, sig, body) is None

    # After the window the retired key stops verifying.
    dbconn.execute("UPDATE sensor_key_retired SET expires_at=?", (time.time() - 1,))
    dbconn.commit()
    sensor = store.active_sensor(dbconn, "rot-1")
    assert store.key_candidates(dbconn, sensor) == [new_key]
    sig = signing.sign(key, ts, nonce, body)
    assert signing.check(key, str(ts), nonce, sig, body) is None  # the signature is still valid
    # The hub, though, no longer offers the old key to signing.check.
    assert key not in store.key_candidates(dbconn, sensor)


def test_rotation_end_to_end_through_ingest(tmp_path, monkeypatch, kek):
    from app import config, db as dbmod, platform_store as store

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", tmp_path / "drops")
    dbmod._local = threading.local()
    dbmod.init_schema()
    conn = dbmod.get_conn()
    key = store.register_sensor(conn, "rot-2", "scanner", "", ["192.168.1.40"], 900)

    from app.ingest import create_ingest_app

    with TestClient(create_ingest_app(), client=("192.168.1.40", 50000)) as c:
        def post(k):
            body = json.dumps({"events": [{
                "v": 1, "sensor_id": "rot-2", "event_id": str(uuid.uuid4()),
                "ts": "2026-12-12T15:04:05Z", "kind": "scan.diff", "severity": "medium",
                "target": "192.168.1.20:9090", "summary": "new open port", "data": {"port": 9090},
            }]}).encode()
            headers = signing.signed_headers("rot-2", k, body)
            headers["content-type"] = "application/json"
            return c.post("/ingest/v1/events", content=body, headers=headers)

        sensor = store.active_sensor(conn, "rot-2")
        new_key = store.rotate_sensor_key(conn, sensor["id"])
        assert post(key).status_code == 200      # old key, inside the window
        assert post(new_key).status_code == 200  # new key
        conn.execute("UPDATE sensor_key_retired SET expires_at=?", (time.time() - 1,))
        conn.commit()
        assert post(key).status_code == 401      # window closed
    dbmod._local = threading.local()


def test_rotate_route_shows_the_key_once(admin_client):
    from app import db as dbmod

    csrf = csrf_of(admin_client)
    r = admin_client.post("/sensors", data={
        "csrf": csrf, "name": "rot-page", "kind": "scanner", "label": "",
        "sources": "127.0.0.1", "interval_s": "900",
    })
    assert r.status_code == 200
    assert "rotate" in r.text
    row = dbmod.get_conn().execute("SELECT id FROM sensors WHERE name='rot-page'").fetchone()
    r = admin_client.post(f"/sensors/{row['id']}/rotate", data={"csrf": csrf})
    assert r.status_code == 200
    assert "The old key keeps working for 24 hours" in r.text
    # A plain page load shows no key.
    r = admin_client.get("/sensors")
    assert "Copy this key into the sensor" not in r.text
    audit = dbmod.get_conn().execute(
        "SELECT target, detail FROM audit_log WHERE action='sensor.key_rotated'").fetchall()
    assert [a["target"] for a in audit] == ["rot-page"]
    assert "overlap_hours" in audit[0]["detail"]


def test_rotate_route_needs_csrf_and_admin(client):
    from app import db as dbmod
    from app.auth import create_session, create_user

    r = client.post("/sensors/1/rotate", data={"csrf": ""}, follow_redirects=False)
    assert r.status_code == 303  # signed out: to /login
    conn = dbmod.get_conn()
    create_user(conn, "plain-user", "passwordpassword1", 0)
    user = conn.execute("SELECT id FROM users WHERE username='plain-user'").fetchone()
    client.cookies.set("photophore_session", create_session(conn, user["id"], "test"))
    r = client.post("/sensors/1/rotate", data={"csrf": ""})
    assert r.status_code == 404  # a non-admin cannot see the page exists


# ---------------------------------------------------------------- CLI

def test_keys_cli_status_and_rewrap(tmp_path, monkeypatch, kek, dbconn):
    import subprocess
    import sys

    from app import platform_store as store

    store.register_sensor(dbconn, "cli-1", "scanner", "", ["127.0.0.1"], 900)
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = os.path.join(repo, "scripts", "keys.py")
    env = dict(os.environ)
    env["PHOTOPHORE_DATA"] = str(tmp_path)
    env["PHOTOPHORE_KEK_FILE"] = str(kek)
    r = subprocess.run([sys.executable, script, "status"], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "sensor_keys: 1 wrapped, 0 plaintext" in r.stdout
    assert "cli-1" not in r.stdout  # never prints keys

    new_kek = tmp_path / "new.kek"
    r = subprocess.run([sys.executable, script, "rewrap", str(kek), str(new_kek)],
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert stat.S_IMODE(new_kek.stat().st_mode) == 0o600
    # The old KEK no longer opens the database.
    keystore.reset()
    with pytest.raises(keystore.KeystoreError):
        store.active_sensor(dbconn, "cli-1")
    # The new KEK opens it again and the sensor key is intact.
    monkeypatch.setenv("PHOTOPHORE_KEK_FILE", str(new_kek))
    keystore.reset()
    sensor = store.active_sensor(dbconn, "cli-1")
    assert isinstance(sensor["key"], str) and len(sensor["key"]) > 20

def test_kek_create_leaves_no_temp_file_and_refuses_existing(tmp_path):
    from app import keystore

    path = tmp_path / "hub.kek"
    first = keystore.create_kek(path)
    assert path.read_bytes() == first
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert [p.name for p in tmp_path.iterdir()] == ["hub.kek"]
    with pytest.raises(FileExistsError):
        keystore.create_kek(path)
    assert path.read_bytes() == first
    assert [p.name for p in tmp_path.iterdir()] == ["hub.kek"]
