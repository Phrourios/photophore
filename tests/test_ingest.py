"""The ingest app: signed batches in, nothing else."""
import ast
import json
import threading
import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import platform_store as store
from app import signing

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def ingest(tmp_path, monkeypatch):
    from app import config, db as dbmod

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", tmp_path / "drops")
    dbmod._local = threading.local()
    from app.ingest import create_ingest_app

    with TestClient(create_ingest_app(), client=("192.168.1.40", 50000)) as c:
        yield c


def conn():
    from app import db as dbmod

    return dbmod.get_conn()


def make_sensor(name="scanner-1", sources=("192.168.1.40",), kind="scanner"):
    return store.register_sensor(conn(), name, kind, "", list(sources), 900)


def event(sensor="scanner-1", **over):
    ev = {
        "v": 1, "sensor_id": sensor, "event_id": str(uuid.uuid4()),
        "ts": "2026-12-12T15:04:05Z", "kind": "scan.diff", "severity": "medium",
        "target": "192.168.1.20:9090", "summary": "new open port", "data": {"port": 9090},
    }
    ev.update(over)
    return ev


def post(client, key, events, sensor="scanner-1", **sig):
    body = json.dumps({"events": events}).encode()
    headers = signing.signed_headers(sensor, key, body, **sig)
    headers["content-type"] = "application/json"
    return client.post("/ingest/v1/events", content=body, headers=headers)


def test_signed_batch_is_stored(ingest):
    key = make_sensor()
    r = post(ingest, key, [event(), event()])
    assert r.status_code == 200
    assert r.json() == {"accepted": 2, "duplicates": 0, "rejected": []}
    row = conn().execute("SELECT * FROM sensors WHERE name='scanner-1'").fetchone()
    assert row["accepted"] == 2 and row["last_seen"] is not None
    assert conn().execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


def test_resend_is_idempotent(ingest):
    key = make_sensor()
    ev = event()
    post(ingest, key, [ev])
    r = post(ingest, key, [ev])
    assert r.json() == {"accepted": 0, "duplicates": 1, "rejected": []}
    assert conn().execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


@pytest.mark.parametrize("case", ["unknown", "badsig", "tampered", "old", "revoked", "source"])
def test_auth_failures_are_generic_401(ingest, case):
    key = make_sensor()
    body = json.dumps({"events": [event()]}).encode()
    headers = signing.signed_headers("scanner-1", key, body)
    if case == "unknown":
        headers[signing.HEADER_SENSOR] = "nobody-here"
    elif case == "badsig":
        headers = signing.signed_headers("scanner-1", "not-the-key", body)
    elif case == "tampered":
        body = body.replace(b"new open port", b"all quiet")
    elif case == "old":
        headers = signing.signed_headers("scanner-1", key, body, ts=int(time.time()) - 301)
    elif case == "revoked":
        store.revoke_sensor(conn(), conn().execute("SELECT id FROM sensors").fetchone()[0])
    elif case == "source":
        store.revoke_sensor(conn(), conn().execute("SELECT id FROM sensors").fetchone()[0])
        key = make_sensor("scanner-2", sources=("192.168.1.99",))
        body = json.dumps({"events": [event("scanner-2")]}).encode()
        headers = signing.signed_headers("scanner-2", key, body)
    r = ingest.post("/ingest/v1/events", content=body, headers=headers)
    assert r.status_code == 401
    assert r.json() == {"error": "unauthorized"}
    assert conn().execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


def test_rejection_reason_reaches_the_admin_not_the_caller(ingest):
    make_sensor()
    body = json.dumps({"events": [event()]}).encode()
    r = ingest.post("/ingest/v1/events", content=body,
                    headers=signing.signed_headers("scanner-1", "wrong", body))
    assert "signature" not in r.text
    row = conn().execute("SELECT rejected, last_error FROM sensors").fetchone()
    assert row["rejected"] == 1 and row["last_error"] == "bad signature"


def test_replayed_nonce_is_refused(ingest):
    key = make_sensor()
    body = json.dumps({"events": [event()]}).encode()
    headers = signing.signed_headers("scanner-1", key, body, nonce="n" * 20)
    assert ingest.post("/ingest/v1/events", content=body, headers=headers).status_code == 200
    assert ingest.post("/ingest/v1/events", content=body, headers=headers).status_code == 401


def test_cidr_source_allowed(ingest):
    key = make_sensor(sources=("192.168.1.32/28",))
    assert post(ingest, key, [event()]).status_code == 200


def test_bad_events_are_rejected_one_by_one(ingest):
    key = make_sensor()
    bad = [
        event(kind="rm -rf"),
        event(severity="urgent"),
        event(sensor_id="someone-else"),
        event(event_id="not-a-uuid"),
        event(ts="yesterday"),
        event(summary="x" * 513),
        event(target="a\nb"),
        event(data={"raw_payload": "y" * 4097}),
        event(extra="field"),
        {"not": "an event"},
    ]
    r = post(ingest, key, [event()] + bad)
    out = r.json()
    assert out["accepted"] == 1
    assert len(out["rejected"]) == len(bad)
    assert conn().execute("SELECT rejected FROM sensors").fetchone()[0] == len(bad)


def test_body_and_batch_caps(ingest):
    key = make_sensor()
    huge = [event(data={"raw_x": "z" * 4000}) for _ in range(300)]  # over 1 MiB
    assert post(ingest, key, huge).status_code == 413
    many = [event() for _ in range(store.MAX_BATCH + 1)]
    assert post(ingest, key, many).status_code == 413
    assert conn().execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


def test_non_json_and_wrong_shape(ingest):
    key = make_sensor()
    for body in (b"not json", b'{"events": "nope"}', b"[1,2]"):
        headers = signing.signed_headers("scanner-1", key, body)
        assert ingest.post("/ingest/v1/events", content=body, headers=headers).status_code == 400


def test_scan_run_writes_the_scan_ledger(ingest):
    key = make_sensor()
    run = event(kind="scan.run", severity="info", data={
        "target": "192.168.1.0/24", "ports": "top-1000", "check": "discovery",
        "started_at": "2026-12-12T15:00:00Z", "ended_at": "2026-12-12T15:03:00Z", "result_count": 17,
    })
    incomplete = event(kind="scan.run", severity="info", data={"target": "192.168.1.0/24"})
    out = post(ingest, key, [run, incomplete]).json()
    assert out["accepted"] == 1 and len(out["rejected"]) == 1
    row = conn().execute("SELECT * FROM scan_ledger").fetchone()
    assert (row["target"], row["check_name"], row["result_count"]) == ("192.168.1.0/24", "discovery", 17)


def test_rate_limit_per_sensor(tmp_path, monkeypatch):
    from app import config, db as dbmod
    from app.ingest import create_ingest_app

    monkeypatch.setattr(config, "DB_PATH", tmp_path / "rl.db")
    dbmod._local = threading.local()
    with TestClient(create_ingest_app(sensor_rate=0.0, sensor_burst=2), client=("192.168.1.40", 1)) as c:
        key = make_sensor()
        codes = [post(c, key, [event()]).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_other_paths_are_404(ingest):
    for path in ("/", "/login", "/dashboard", "/sensors", "/events", "/docs", "/openapi.json", "/static/css/app.css"):
        assert ingest.get(path).status_code == 404, path
    assert ingest.get("/ingest/v1/events").status_code == 405


def test_metrics_need_a_token(ingest):
    assert ingest.get("/metrics").status_code == 404  # no token set yet
    token = store.new_metrics_token(conn())
    assert ingest.get("/metrics").status_code == 401
    assert ingest.get("/metrics", headers={"authorization": "Bearer wrong"}).status_code == 401
    key = make_sensor()
    post(ingest, key, [event(data={"raw_ua": '"} evil{label="x'})])
    r = ingest.get("/metrics", headers={"authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert 'photophore_sensor_up{sensor="scanner-1",kind="scanner"} 1' in r.text
    assert 'photophore_events{kind="scan.diff",severity="medium"} 1' in r.text
    assert "photophore_alerts_unread 0" in r.text
    assert "photophore_alerts_pending 0" in r.text
    assert "evil" not in r.text
    assert conn().execute("SELECT value FROM settings WHERE key=?", (store.METRICS_TOKEN_SETTING,)).fetchone()[0] != token


def test_sensor_up_goes_stale(ingest):
    make_sensor()
    conn().execute("UPDATE sensors SET last_seen=1000")
    up = 'photophore_sensor_up{sensor="scanner-1",kind="scanner"}'
    assert f"{up} 1" in store.metrics_text(conn(), now=1000 + 2 * 900)
    assert f"{up} 0" in store.metrics_text(conn(), now=1000 + 2 * 900 + 1)
    store.revoke_sensor(conn(), 1)
    assert "scanner-1" not in store.metrics_text(conn(), now=1000)


def test_ingest_process_does_not_load_httpx(tmp_path):
    """The sensor-facing process must not gain an HTTP client through alerts."""
    import os
    import subprocess
    import sys

    env = dict(os.environ, PHOTOPHORE_DATA=str(tmp_path))
    out = subprocess.run(
        [sys.executable, "-c", "import app.ingest, sys; print('httpx' in sys.modules)"],
        capture_output=True, text=True, env=env, cwd=str(ROOT), timeout=30,
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "False"


def test_ingest_app_imports_only_what_it_may():
    """The ingest app must not reach user data: no routers, auth, egress or other table modules.
    app.findings is allowed: it reads only sensor events and the findings table.
    app.rollups is allowed: it only folds telemetry events into net_rollups, with no
    network, credentials or user tables (docs/TELEMETRY.md).
    app.outbox is allowed: it writes the outbox row and wakes local stream waiters, with
    no network, credentials or user tables (docs/LIVE.md)."""
    allowed = {"app.db", "app.platform_store", "app.signing", "app.config", "app.findings",
               "app.rollups", "app.keystore", "app.outbox"}
    # app.keystore holds no tables, no network and no credentials of its own;
    # it wraps and unwraps the values platform_store reads and writes.
    for path in (ROOT / "app" / "ingest.py", ROOT / "app" / "platform_store.py", ROOT / "app" / "signing.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level > 0:
                names = [f"app.{node.module}" if node.module else f"app.{a.name}" for a in node.names] \
                    if node.module is None else [f"app.{node.module}"]
                for name in names:
                    assert name in allowed, f"{path.name} imports {name}"
            if isinstance(node, ast.Import):
                for a in node.names:
                    assert not a.name.startswith("app."), f"{path.name} imports {a.name}"
                    assert a.name not in ("httpx", "requests", "urllib.request", "socket"), f"{path.name} imports {a.name}"
            if isinstance(node, ast.ImportFrom) and node.module in ("httpx", "requests", "urllib.request", "socket"):
                raise AssertionError(f"{path.name} imports {node.module}")


def test_run_ingest_refuses_wildcard_and_public_binds():
    import importlib.util

    spec = importlib.util.spec_from_file_location("run_ingest", ROOT / "scripts" / "run_ingest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.check_bind("127.0.0.1") == "127.0.0.1"
    assert mod.check_bind("192.168.1.40") == "192.168.1.40"
    for bad in ("0.0.0.0", "::", "8.8.8.8", "localhost", ""):
        with pytest.raises(ValueError):
            mod.check_bind(bad)


def test_bucket_spray_does_not_reset_a_limited_source():
    from app.ingest import TokenBucket

    b = TokenBucket(rate=0.0, burst=1, max_keys=50)
    assert b.allow("a", now=0) and not b.allow("a", now=0)
    for i in range(500):
        b.allow(f"s{i}", now=0)
        assert not b.allow("a", now=0)
    assert len(b._state) == 50


def test_honeypot_key_cannot_write_scanner_kinds(client):
    import uuid as _uuid
    from app import db as _db
    from app import platform_store as _ps

    conn = _db.get_conn()
    _ps.register_sensor(conn, "pot-x", "honeypot", "", ["192.168.1.13"], 900)
    s = _ps.active_sensor(conn, "pot-x")
    ev = {"v": 1, "sensor_id": "pot-x", "event_id": str(_uuid.uuid4()), "ts": "2026-12-12T16:00:00Z",
          "kind": "scan.run", "severity": "info", "target": "x", "summary": "x", "data": {}}
    out = _ps.ingest_batch(conn, s, [ev])
    assert out["accepted"] == 0 and "not allowed for a honeypot" in out["rejected"][0]["reason"]
    ev2 = dict(ev, kind="pot.hit", event_id=str(_uuid.uuid4()))
    assert _ps.ingest_batch(conn, s, [ev2])["accepted"] == 1
