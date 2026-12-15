"""Case handling over /api/v1 with a scoped bearer token."""
import json
import re
import uuid

from app import audit
from app import cases as cases_mod
from app import db as dbmod
from app import findings as findings_mod
from app import platform_store as store
from tests.conftest import csrf_of


def _token(client, scopes=("write:cases",)):
    r = client.post(
        "/security/tokens",
        data={"csrf": csrf_of(client), "name": "agent", "scopes": list(scopes),
              "days": "90", "sources": ""},
    )
    assert r.status_code == 200
    match = re.search(r'class="mono">(pph_[^<]+)<', r.text)
    assert match, "token value not shown once"
    return match.group(1)


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def _seed_event(conn, kind="ai.exposure", severity="high", target="192.168.1.10:9090",
                summary="llama-swap answers without authentication", data=None):
    store.register_sensor(conn, "scanner-1", "scanner", "", ["192.168.1.40"], 900)
    sensor = store.active_sensor(conn, "scanner-1")
    ev = {
        "v": 1, "sensor_id": "scanner-1", "event_id": str(uuid.uuid4()),
        "ts": "2026-12-15T10:00:00Z", "kind": kind, "severity": severity,
        "target": target, "summary": summary,
        "data": data if data is not None else {"service": "llama-swap", "finding": "no-auth"},
    }
    out = store.ingest_batch(conn, sensor, [ev])
    assert out["accepted"] == 1, out
    return conn.execute("SELECT id FROM events WHERE event_id=?", (ev["event_id"],)).fetchone()[0]


def _seed_finding(conn):
    _seed_event(conn)
    findings_mod.derive(conn)
    return findings_mod.list_findings(conn)[0]["id"]


def _audit_rows(conn, target):
    return [dict(r) for r in conn.execute(
        "SELECT action, detail FROM audit_log WHERE target=? AND action LIKE 'case.%' ORDER BY id",
        (target,),
    )]


def test_create_case_with_finding_and_note(admin_client):
    conn = dbmod.get_conn()
    finding_id = _seed_finding(conn)
    token = _token(admin_client)
    r = admin_client.post(
        "/api/v1/cases",
        json={"title": "Probe on NAS", "finding_id": finding_id, "note": "from the agent"},
        headers=_auth(token),
    )
    assert r.status_code == 201
    case = r.json()["case"]
    assert r.json() == {"case": cases_mod.get_case(conn, case["id"])}
    assert case["title"] == "Probe on NAS" and case["created_by"] == "admin"
    items = cases_mod.list_items(conn, case["id"])
    assert [i["entity_id"] for i in items] == [f"finding:{finding_id}"]
    assert items[0]["note"] == "from the agent"
    rows = _audit_rows(conn, f"case:{case['id']}")
    assert [row["action"] for row in rows] == ["case.created", "case.item_added"]
    assert json.loads(rows[1]["detail"]) == {"entity_id": f"finding:{finding_id}"}
    assert audit.verify(conn) is None


def test_create_case_with_note_only_adds_a_case_note(admin_client):
    conn = dbmod.get_conn()
    token = _token(admin_client)
    r = admin_client.post(
        "/api/v1/cases", json={"title": "Note case", "note": "first note"},
        headers=_auth(token),
    )
    assert r.status_code == 201
    case = r.json()["case"]
    notes = cases_mod.list_notes(conn, case["id"])
    assert len(notes) == 1 and notes[0]["body"] == "first note"
    rows = _audit_rows(conn, f"case:{case['id']}")
    assert [row["action"] for row in rows] == ["case.created", "case.note_added"]


def test_case_state_route_and_note(admin_client):
    conn = dbmod.get_conn()
    token = _token(admin_client)
    case = cases_mod.create_case(conn, "State case", "admin")
    cid = case["id"]
    r = admin_client.post(
        f"/api/v1/cases/{cid}/state",
        json={"state": "investigating", "note": "started looking"},
        headers=_auth(token),
    )
    assert r.status_code == 200
    assert r.json() == {"case": cases_mod.get_case(conn, cid)}
    assert r.json()["case"]["state"] == "investigating"
    notes = cases_mod.list_notes(conn, cid)
    assert [n["body"] for n in notes] == ["started looking"]
    rows = _audit_rows(conn, f"case:{cid}")
    assert [row["action"] for row in rows] == [
        "case.created", "case.state_changed", "case.note_added"]
    assert json.loads(rows[1]["detail"]) == {"from": "open", "to": "investigating"}
    # A move the state machine refuses is bad input, not a server error.
    r = admin_client.post(f"/api/v1/cases/{cid}/state", json={"state": "open"},
                          headers=_auth(token))
    assert r.status_code == 400 and "error" in r.json()
    r = admin_client.post(f"/api/v1/cases/9999/state", json={"state": "investigating"},
                          headers=_auth(token))
    assert r.status_code == 404 and r.json() == {"error": "case not found"}


def test_case_note_route(admin_client):
    conn = dbmod.get_conn()
    token = _token(admin_client)
    cid = cases_mod.create_case(conn, "Note case", "admin")["id"]
    r = admin_client.post(f"/api/v1/cases/{cid}/notes", json={"text": " checked the host "},
                          headers=_auth(token))
    assert r.status_code == 201
    note = r.json()["note"]
    assert r.json() == {"note": cases_mod.list_notes(conn, cid)[0]}
    assert note["body"] == "checked the host" and note["author"] == "admin"
    rows = _audit_rows(conn, f"case:{cid}")
    assert [row["action"] for row in rows] == ["case.created", "case.note_added"]
    assert json.loads(rows[1]["detail"]) == {"note_id": note["id"]}
    assert admin_client.post(f"/api/v1/cases/{cid}/notes", json={"text": "  "},
                             headers=_auth(token)).status_code == 400
    assert admin_client.post("/api/v1/cases/9999/notes", json={"text": "x"},
                             headers=_auth(token)).status_code == 404


def test_case_item_route_for_finding_and_event(admin_client):
    conn = dbmod.get_conn()
    token = _token(admin_client)
    event_id = _seed_event(conn)
    findings_mod.derive(conn)
    finding_id = findings_mod.list_findings(conn)[0]["id"]
    cid = cases_mod.create_case(conn, "Item case", "admin")["id"]

    r = admin_client.post(
        f"/api/v1/cases/{cid}/items",
        json={"kind": "finding", "ref_id": finding_id, "note": "main finding"},
        headers=_auth(token),
    )
    assert r.status_code == 201
    item = r.json()["item"]
    assert r.json() == {"item": cases_mod.list_items(conn, cid)[0]}
    assert item["entity_id"] == f"finding:{finding_id}" and item["note"] == "main finding"

    r = admin_client.post(
        f"/api/v1/cases/{cid}/items",
        json={"kind": "event", "ref_id": event_id},
        headers=_auth(token),
    )
    assert r.status_code == 201
    assert r.json()["item"]["entity_id"] == f"event:{event_id}"
    assert r.json()["item"]["note"] == ""

    rows = _audit_rows(conn, f"case:{cid}")
    assert [row["action"] for row in rows] == [
        "case.created", "case.item_added", "case.item_added"]
    assert [json.loads(row["detail"])["entity_id"] for row in rows[1:]] == [
        f"finding:{finding_id}", f"event:{event_id}"]

    # Duplicate item, bad kind, bad ref and unknown case.
    assert admin_client.post(
        f"/api/v1/cases/{cid}/items",
        json={"kind": "finding", "ref_id": finding_id}, headers=_auth(token)).status_code == 400
    for bad in ({"kind": "alert", "ref_id": 1}, {"kind": "finding", "ref_id": "1"},
                {"kind": "finding", "ref_id": 0}, {"kind": "event", "ref_id": True},
                {"kind": "finding", "ref_id": 999999}):
        r = admin_client.post(f"/api/v1/cases/{cid}/items", json=bad,
                              headers=_auth(token))
        assert r.status_code == 400, bad
    assert admin_client.post(
        "/api/v1/cases/9999/items", json={"kind": "event", "ref_id": event_id},
        headers=_auth(token)).status_code == 404


def test_case_write_routes_need_write_cases_scope(admin_client):
    conn = dbmod.get_conn()
    cid = cases_mod.create_case(conn, "Scoped", "admin")["id"]
    event_id = _seed_event(conn)
    read_token = _token(admin_client, scopes=("read:cases",))
    for path, body in (
        ("/api/v1/cases", {"title": "x"}),
        (f"/api/v1/cases/{cid}/state", {"state": "investigating"}),
        (f"/api/v1/cases/{cid}/notes", {"text": "x"}),
        (f"/api/v1/cases/{cid}/items", {"kind": "event", "ref_id": event_id}),
    ):
        r = admin_client.post(path, json=body, headers=_auth(read_token))
        assert r.status_code == 403, path


def test_case_routes_reject_bad_bodies(admin_client):
    conn = dbmod.get_conn()
    cid = cases_mod.create_case(conn, "Bad", "admin")["id"]
    token = _token(admin_client)
    for path in (f"/api/v1/cases/{cid}/state", f"/api/v1/cases/{cid}/notes",
                 f"/api/v1/cases/{cid}/items"):
        r = admin_client.post(path, content=b"not json", headers=_auth(token))
        assert r.status_code == 400, path
        r = admin_client.post(path, json=[], headers=_auth(token))
        assert r.status_code == 400, path
    for path, body in (
        (f"/api/v1/cases/{cid}/state", {}),
        (f"/api/v1/cases/{cid}/state", {"state": 1}),
        (f"/api/v1/cases/{cid}/notes", {}),
        (f"/api/v1/cases/{cid}/items", {}),
        (f"/api/v1/cases/{cid}/items", {"kind": "event"}),
    ):
        r = admin_client.post(path, json=body, headers=_auth(token))
        assert r.status_code == 400, (path, body)


def test_case_detail_lists_linked_items(admin_client):
    conn = dbmod.get_conn()
    cid = cases_mod.create_case(conn, "With items", "admin")["id"]
    finding_id = _seed_finding(conn)
    token = _token(admin_client, scopes=("read:cases", "write:cases"))
    r = admin_client.post(f"/api/v1/cases/{cid}/items",
                          json={"kind": "finding", "ref_id": finding_id}, headers=_auth(token))
    assert r.status_code == 201
    r = admin_client.get(f"/api/v1/cases/{cid}", headers=_auth(token))
    assert r.status_code == 200
    body = r.json()
    assert body["items"][0]["entity_id"] == f"finding:{finding_id}"
    assert body["items"][0]["note"] == ""


def test_list_cases_by_linked_entity(admin_client):
    conn = dbmod.get_conn()
    finding_id = _seed_finding(conn)
    cid = cases_mod.create_case(conn, "Linked", "admin")["id"]
    token = _token(admin_client, scopes=("read:cases", "write:cases"))
    r = admin_client.post(f"/api/v1/cases/{cid}/items",
                          json={"kind": "finding", "ref_id": finding_id}, headers=_auth(token))
    assert r.status_code == 201
    r = admin_client.get(f"/api/v1/cases?entity=finding:{finding_id}", headers=_auth(token))
    assert r.status_code == 200
    assert [c["id"] for c in r.json()["cases"]] == [cid]
    r = admin_client.get("/api/v1/cases?entity=finding:999999", headers=_auth(token))
    assert r.status_code == 200 and r.json()["cases"] == []
    r = admin_client.get("/api/v1/cases?entity=nope", headers=_auth(token))
    assert r.status_code == 400


def test_read_routes_validate_filters_and_page(admin_client):
    conn = dbmod.get_conn()
    _seed_finding(conn)
    sensor = store.active_sensor(conn, "scanner-1")
    ev = {"v": 1, "sensor_id": "scanner-1", "event_id": str(uuid.uuid4()),
          "ts": "2026-12-15T10:00:01Z", "kind": "ai.exposure", "severity": "medium",
          "target": "192.168.1.11:9090", "summary": "second exposure",
          "data": {"service": "llama-swap", "finding": "no-auth"}}
    assert store.ingest_batch(conn, sensor, [ev])["accepted"] == 1
    cid = cases_mod.create_case(conn, "Filtered", "admin")["id"]
    token = _token(admin_client, scopes=("read:findings", "read:events", "read:cases"))
    r = admin_client.get("/api/v1/findings?state=bogus", headers=_auth(token))
    assert r.status_code == 400 and "state" in r.json()["error"]
    r = admin_client.get("/api/v1/findings?severity=bogus", headers=_auth(token))
    assert r.status_code == 400 and "severity" in r.json()["error"]
    r = admin_client.get("/api/v1/findings?limit=1&offset=0", headers=_auth(token))
    body = r.json()
    assert r.status_code == 200
    assert body["total"] >= 1 and body["returned"] == 1 and len(body["findings"]) == 1
    assert "confidence" in body["findings"][0] and "coverage" in body["findings"][0]
    assert body["truncated"] is True
    r = admin_client.get("/api/v1/events?kind=bogus", headers=_auth(token))
    assert r.status_code == 400
    r = admin_client.get("/api/v1/events?since=yesterday", headers=_auth(token))
    assert r.status_code == 400
    r = admin_client.get("/api/v1/events?limit=1&offset=1", headers=_auth(token))
    body = r.json()
    assert r.status_code == 200 and body["total"] >= 2 and body["returned"] == 1
    r = admin_client.get("/api/v1/events?since=2030-01-01T00:00:00Z", headers=_auth(token))
    assert r.status_code == 200 and r.json()["total"] == 0
    r = admin_client.get("/api/v1/cases?state=bogus", headers=_auth(token))
    assert r.status_code == 400
    r = admin_client.get("/api/v1/cases?state=open", headers=_auth(token))
    assert r.status_code == 200 and any(c["id"] == cid for c in r.json()["cases"])

