"""Cases pages, tag forms and exports over HTTP."""
import json

from app import db as dbmod
from app import findings as findings_mod
from tests.conftest import csrf_of
from tests.helpers import make_user
from tests.test_platform_admin import add, make_sensor


def _seed(conn):
    scanner = make_sensor(conn)
    add(conn, scanner, "ai.exposure", "high", "192.168.1.10:9090",
        "llama-swap answers without authentication",
        {"service": "llama-swap", "finding": "no-auth",
         "domain": "evil.example", "raw_prompt": "call 203.0.113.5"},
        ts="2026-12-15T10:00:00Z")
    findings_mod.derive(conn)
    return findings_mod.list_findings(conn)[0]


def test_cases_list_create_and_detail(admin_client):
    conn = dbmod.get_conn()
    csrf = csrf_of(admin_client)
    page = admin_client.get("/cases")
    assert page.status_code == 200
    assert "Cases" in page.text and "New case" in page.text

    bad = admin_client.post("/cases", data={"title": "x", "csrf": "wrong"})
    assert bad.status_code == 403
    made = admin_client.post("/cases", data={"title": "Probe", "csrf": csrf},
                             follow_redirects=False)
    assert made.status_code == 303 and made.headers["location"] == "/cases/1"
    detail = admin_client.get("/cases/1")
    assert detail.status_code == 200
    assert "Probe" in detail.text
    assert "case:1" in detail.text
    assert "/cases/1/timeline.jsonl" in detail.text
    assert "/cases/1/timeline.md" in detail.text
    assert "Start investigating" in detail.text
    assert admin_client.get("/cases/999").status_code == 404
    assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 1


def test_cases_require_admin_and_csrf(admin_client):
    conn = dbmod.get_conn()
    csrf = csrf_of(admin_client)
    made = admin_client.post("/cases", data={"title": "Probe", "csrf": csrf},
                             follow_redirects=False)
    cid = int(made.headers["location"].rsplit("/", 1)[1])
    assert admin_client.post(f"/cases/{cid}/state",
                             data={"new_state": "investigating", "csrf": "bad"}).status_code == 403
    assert admin_client.post(f"/cases/{cid}/notes",
                             data={"body": "x", "csrf": "bad"}).status_code == 403
    assert admin_client.post(f"/cases/{cid}/items",
                             data={"entity_id": "event:1", "csrf": "bad"}).status_code == 403
    assert admin_client.post("/cases/tag",
                             data={"entity_id": "event:1", "new_title": "x", "csrf": "bad"}).status_code == 403

    # A signed-out visitor goes to login; a non-admin gets 404.
    admin_client.post("/logout", data={"csrf": csrf}, follow_redirects=False)
    out = admin_client.get("/cases", follow_redirects=False)
    assert out.status_code == 303 and out.headers["location"] == "/login"
    make_user(conn, "analyst", "analystpassword1", is_admin=0)
    login = admin_client.post("/login",
                              data={"username": "analyst", "password": "analystpassword1"},
                              follow_redirects=False)
    assert login.status_code == 303
    assert admin_client.get("/cases").status_code == 404


def test_tag_forms_exist_on_finding_event_and_alert_pages(admin_client):
    conn = dbmod.get_conn()
    _seed(conn)
    findings_page = admin_client.get("/findings").text
    assert 'action="/cases/tag"' in findings_page
    assert 'value="finding:1"' in findings_page
    alerts_page = admin_client.get("/alerts").text
    assert 'action="/cases/tag"' in alerts_page
    assert 'value="alert:1"' in alerts_page
    events_page = admin_client.get("/events").text
    assert 'action="/cases/tag"' in events_page
    assert 'value="event:1"' in events_page


def test_tag_to_new_and_existing_case(admin_client):
    conn = dbmod.get_conn()
    finding = _seed(conn)
    csrf = csrf_of(admin_client)
    r = admin_client.post("/cases/tag", data={
        "entity_id": f"finding:{finding['id']}", "case_id": "",
        "new_title": "NAS probe", "note": "first", "csrf": csrf,
    }, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/cases/1"
    item = conn.execute("SELECT * FROM case_items").fetchone()
    assert item["entity_id"] == f"finding:{finding['id']}"
    assert item["note"] == "first"

    r = admin_client.post("/cases/tag", data={
        "entity_id": "event:1", "case_id": "1", "note": "same host", "csrf": csrf,
    }, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/cases/1"
    assert conn.execute("SELECT COUNT(*) FROM case_items WHERE case_id=1").fetchone()[0] == 2

    assert admin_client.post("/cases/tag", data={
        "entity_id": "event:1", "case_id": "1", "csrf": csrf,
    }).status_code == 400
    assert admin_client.post("/cases/tag", data={
        "entity_id": "event:9999", "new_title": "x", "csrf": csrf,
    }).status_code == 400
    assert admin_client.post("/cases/tag", data={
        "entity_id": "event:1", "case_id": "99", "csrf": csrf,
    }).status_code == 404
    assert admin_client.post("/cases/tag", data={
        "entity_id": "event:1", "new_title": "", "csrf": csrf,
    }).status_code == 400
    detail = admin_client.get("/cases/1").text
    assert "finding:1" in detail and "event:1" in detail
    assert "same host" in detail


def test_item_note_and_state_routes(admin_client):
    conn = dbmod.get_conn()
    _seed(conn)
    csrf = csrf_of(admin_client)
    admin_client.post("/cases", data={"title": "Probe", "csrf": csrf},
                      follow_redirects=False)

    added = admin_client.post("/cases/1/notes", data={"body": "Checked logs", "csrf": csrf},
                              follow_redirects=False)
    assert added.status_code == 303
    assert "Checked logs" in admin_client.get("/cases/1").text
    assert admin_client.post("/cases/1/notes", data={"body": "  ", "csrf": csrf}).status_code == 400

    item = admin_client.post("/cases/1/items", data={
        "entity_id": "event:1", "note": "seen", "csrf": csrf,
    }, follow_redirects=False)
    assert item.status_code == 303
    assert "event:1" in admin_client.get("/cases/1").text
    assert admin_client.post("/cases/1/items", data={
        "entity_id": "event:1", "csrf": csrf,
    }).status_code == 400

    ok = admin_client.post("/cases/1/state",
                           data={"new_state": "investigating", "csrf": csrf},
                           follow_redirects=False)
    assert ok.status_code == 303
    detail = admin_client.get("/cases/1").text
    assert "investigating" in detail and "Mark contained" in detail
    assert "Close case" in detail
    bad = admin_client.post("/cases/1/state",
                            data={"new_state": "open", "csrf": csrf})
    assert bad.status_code == 400
    assert "cannot change case" in bad.text
    assert admin_client.post("/cases/999/state",
                             data={"new_state": "closed", "csrf": csrf}).status_code == 404


def test_export_routes(admin_client):
    conn = dbmod.get_conn()
    _seed(conn)
    csrf = csrf_of(admin_client)
    admin_client.post("/cases", data={"title": "Probe", "csrf": csrf},
                      follow_redirects=False)
    admin_client.post("/cases/1/items", data={"entity_id": "event:1", "csrf": csrf},
                      follow_redirects=False)
    j = admin_client.get("/cases/1/timeline.jsonl")
    assert j.status_code == 200
    assert "application/x-ndjson" in j.headers["content-type"]
    rows = [json.loads(line) for line in j.text.splitlines() if line]
    assert rows and all(set(r) == {"message", "datetime", "timestamp_desc"} for r in rows)
    m = admin_client.get("/cases/1/timeline.md")
    assert m.status_code == 200
    assert "text/markdown" in m.headers["content-type"]
    assert "## Indicators" in m.text and "192.168.1.10" in m.text
    assert admin_client.get("/cases/999/timeline.jsonl").status_code == 404
    assert admin_client.get("/cases/999/timeline.md").status_code == 404
