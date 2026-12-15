"""Fleet: join tokens, pending nodes, approval, heartbeats and the Fleet page."""
import json
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from app import db as dbmod
from app import platform_store as store
from app import signing
from tests.conftest import csrf_of
from tests.helpers import make_user

NODE_ADDR = "192.168.1.40"


@pytest.fixture()
def ingest(admin_client):
    """The ingest app on the same database as the signed-in admin client."""
    from app.ingest import create_ingest_app

    with TestClient(create_ingest_app(), client=(NODE_ADDR, 50000)) as c:
        yield c


def conn():
    return dbmod.get_conn()


def token(role="code", team="payments", sources=("192.168.1.0/24",), hours=24, now=None):
    return store.create_join_token(conn(), role, team, "", list(sources), hours, "admin", now=now)


def heartbeat_body(name, versions=None):
    ev = {"v": 1, "sensor_id": name, "event_id": str(uuid.uuid4()), "ts": "2026-12-14T20:00:00Z",
          "kind": "node.heartbeat", "severity": "info", "target": name, "summary": "node heartbeat",
          "data": {"hostname": "dev-box", "platform": "Linux x86_64", "sdk": "0.2.0",
                   "versions": versions or {"phrour-repograph": "0.3.3"}}}
    return json.dumps({"events": [ev]}).encode()


def push(ingest, name, key, body):
    headers = signing.signed_headers(name, key, body)
    headers["content-type"] = "application/json"
    return ingest.post("/ingest/v1/events", content=body, headers=headers)


def join(ingest, tok, name="dev-alice"):
    return ingest.post("/ingest/v1/join", json={"token": tok, "name": name, "hostname": "dev-box"})


# ------------------------------------------------------------------ store

def test_token_shown_once_and_hashed(admin_client):
    tok = token()
    assert tok.startswith("ppj_")
    rows = conn().execute("SELECT token_hash FROM fleet_join_tokens").fetchall()
    assert len(rows) == 1 and tok not in rows[0]["token_hash"]


def test_token_input_checks(admin_client):
    for bad in ({"role": "root"}, {"team": "bad/team"}, {"hours": 0}, {"hours": 999}, {"sources": ()}):
        args = {"role": "code", "team": "", "sources": ("192.168.1.0/24",), "hours": 24}
        args.update(bad)
        with pytest.raises(ValueError):
            token(**args)


# ------------------------------------------------------------------ join

def test_join_creates_a_pending_node_bound_to_its_address(ingest):
    r = join(ingest, token())
    assert r.status_code == 201
    body = r.json()
    assert body["status"] == "pending" and body["role"] == "code" and body["team"] == "payments"
    sensor = store.active_sensor(conn(), "dev-alice")
    assert sensor["kind"] == "node"
    assert json.loads(sensor["allowed_sources"]) == [f"{NODE_ADDR}/32"]
    assert store.node_status(conn(), sensor["id"]) == "pending"


def test_token_works_once(ingest):
    tok = token()
    assert join(ingest, tok).status_code == 201
    assert join(ingest, tok, name="dev-bob").status_code == 401


def test_expired_revoked_unknown_and_wrong_source_tokens_are_refused(ingest):
    assert join(ingest, token(now=time.time() - 25 * 3600)).status_code == 401
    t = token()
    store.revoke_join_token(conn(), conn().execute("SELECT MAX(id) FROM fleet_join_tokens").fetchone()[0])
    assert join(ingest, t).status_code == 401
    assert join(ingest, "ppj_" + "x" * 32).status_code == 401
    assert join(ingest, "not-a-token").status_code == 401
    assert join(ingest, token(sources=("10.9.9.0/24",))).status_code == 401
    assert conn().execute("SELECT COUNT(*) FROM fleet_nodes").fetchone()[0] == 0


def test_name_clash_is_409_and_keeps_the_token(ingest):
    store.register_sensor(conn(), "dev-alice", "scanner", "", ["192.168.1.9/32"], 900)
    tok = token()
    r = join(ingest, tok)
    assert r.status_code == 409
    assert join(ingest, tok, name="dev-alice2").status_code == 201


def test_join_rejects_bad_bodies(ingest):
    assert ingest.post("/ingest/v1/join", content=b"nope", headers={"content-type": "application/json"}).status_code == 400
    assert ingest.post("/ingest/v1/join", content=b"[]", headers={"content-type": "application/json"}).status_code == 400
    assert ingest.post("/ingest/v1/join", content=b"x" * 5000).status_code == 413


def test_join_is_rate_limited(ingest):
    codes = [join(ingest, "ppj_guess%02d" % i).status_code for i in range(8)]
    assert 429 in codes


# ------------------------------------------------------------- approval

def test_pending_node_batch_refused_then_accepted_after_approval(ingest):
    key = join(ingest, token()).json()["key"]
    sensor = store.active_sensor(conn(), "dev-alice")
    r = push(ingest, "dev-alice", key, heartbeat_body("dev-alice"))
    assert r.status_code == 403
    assert "waiting for approval" in store.get_sensor(conn(), sensor["id"])["last_error"]
    assert store.approve_node(conn(), sensor["id"], "admin")
    r = push(ingest, "dev-alice", key, heartbeat_body("dev-alice", {"phrour-repograph": "0.3.3", "x" * 50: "y" * 90}))
    assert r.status_code == 200 and r.json()["accepted"] == 1
    node = conn().execute("SELECT * FROM fleet_nodes WHERE sensor_pk=?", (sensor["id"],)).fetchone()
    hb = json.loads(node["heartbeat"])
    assert hb["versions"]["phrour-repograph"] == "0.3.3"
    assert all(len(k) <= 40 and len(v) <= 64 for k, v in hb["versions"].items())
    assert node["last_heartbeat"] and node["hostname"] == "dev-box"


def test_node_may_send_only_heartbeat_kinds(ingest):
    key = join(ingest, token()).json()["key"]
    store.approve_node(conn(), store.active_sensor(conn(), "dev-alice")["id"], "admin")
    ev = {"v": 1, "sensor_id": "dev-alice", "event_id": str(uuid.uuid4()), "ts": "2026-12-14T20:00:00Z",
          "kind": "scan.diff", "severity": "high", "target": "x", "summary": "forged", "data": {}}
    r = push(ingest, "dev-alice", key, json.dumps({"events": [ev]}).encode())
    assert r.status_code == 200 and r.json()["accepted"] == 0
    assert "not allowed for a node sensor" in r.json()["rejected"][0]["reason"]


def test_heartbeat_from_another_sensor_kind_is_refused(ingest):
    key = store.register_sensor(conn(), "pot-1", "honeypot", "", [f"{NODE_ADDR}/32"], 900)
    r = push(ingest, "pot-1", key, heartbeat_body("pot-1"))
    assert r.json()["accepted"] == 0


def test_revoked_node_cannot_send(ingest):
    key = join(ingest, token()).json()["key"]
    pk = store.active_sensor(conn(), "dev-alice")["id"]
    store.approve_node(conn(), pk, "admin")
    store.revoke_node(conn(), pk)
    assert push(ingest, "dev-alice", key, heartbeat_body("dev-alice")).status_code == 401
    assert store.node_status(conn(), pk) == "revoked"


def test_node_kind_is_not_offered_on_the_sensors_form(admin_client):
    assert "node" not in store.SENSOR_KINDS
    with pytest.raises(ValueError):
        store.register_sensor(conn(), "fake-node", "node", "", ["192.168.1.5/32"], 900)


# ------------------------------------------------------------------ page

def test_fleet_page_admin_only(client):
    r = client.get("/fleet", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_fleet_page_non_admin_404(admin_client):
    make_user(conn(), "member", "member password 1")
    admin_client.cookies.clear()
    admin_client.post("/login", data={"username": "member", "password": "member password 1"})
    assert admin_client.get("/fleet").status_code == 404
    assert admin_client.post("/fleet/tokens", data={"role": "code"}).status_code == 404


def test_make_token_on_page_shows_it_once(admin_client):
    csrf = csrf_of(admin_client)
    r = admin_client.post("/fleet/tokens", data={"csrf": csrf, "role": "review", "team": "appsec",
                                                 "sources": "192.168.1.0/24", "hours": "12"})
    assert r.status_code == 200
    tok = r.text.split("ppj_", 1)[1].split("<", 1)[0]
    assert len(tok) >= 30
    page = admin_client.get("/fleet?view=advanced").text
    assert "ppj_" + tok not in page
    assert "appsec" in page and "open" in page
    audit = conn().execute("SELECT action, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    assert audit["action"] == "fleet.token_created" and "ppj_" not in (audit["detail"] or "")


def test_token_form_needs_csrf_and_valid_input(admin_client):
    assert admin_client.post("/fleet/tokens", data={"csrf": "x", "role": "code", "sources": "192.168.1.0/24"}).status_code == 403
    csrf = csrf_of(admin_client)
    for bad in ({"sources": "0.0.0.0/0"}, {"role": "root"}, {"hours": "0"}):
        data = {"csrf": csrf, "role": "code", "sources": "192.168.1.0/24", "hours": "24"}
        data.update(bad)
        assert admin_client.post("/fleet/tokens", data=data).status_code == 400, bad


def test_page_lists_members_and_approve_works(admin_client, ingest):
    store.register_sensor(conn(), "scanner-1", "scanner", "", ["192.168.1.2/32"], 900)
    join(ingest, token(), name="dev-alice")
    page = admin_client.get("/fleet").text
    assert "scanner-1" in page and "dev-alice" in page and "waits for approval" in page
    pk = store.active_sensor(conn(), "dev-alice")["id"]
    csrf = csrf_of(admin_client)
    r = admin_client.post(f"/fleet/nodes/{pk}/approve", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert store.node_status(conn(), pk) == "approved"
    assert admin_client.post(f"/fleet/nodes/{pk}/approve", data={"csrf": csrf}).status_code == 409
    r = admin_client.post(f"/fleet/nodes/{pk}/revoke", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and store.node_status(conn(), pk) == "revoked"
    # a plain sensor is not a node: the node routes answer 404
    spk = store.active_sensor(conn(), "scanner-1")["id"]
    assert admin_client.post(f"/fleet/nodes/{spk}/approve", data={"csrf": csrf}).status_code == 404


def test_view_switch_is_remembered(admin_client):
    r = admin_client.get("/fleet?view=advanced")
    assert "Join tokens" in r.text
    assert "Join tokens" in admin_client.get("/fleet").text
    assert "Join tokens" not in admin_client.get("/fleet?view=basic").text
    assert "Join tokens" not in admin_client.get("/fleet?view=bogus").text


def test_hostile_node_text_is_escaped(admin_client, ingest):
    ingest.post("/ingest/v1/join", json={"token": token(), "name": "dev-alice",
                                         "hostname": "<script>alert(1)</script>"})
    page = admin_client.get("/fleet?view=advanced").text
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
