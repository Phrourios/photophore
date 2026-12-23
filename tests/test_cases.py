"""Cases: state machine, audit rows, timeline and exports."""
import json

import pytest

from app import alerts as alerts_mod
from app import audit
from app import cases as cases_mod
from app import db as dbmod
from app import findings as findings_mod
from app import platform_store as store
from tests.test_platform_admin import add, make_sensor


def _seed_event(conn, ts="2026-12-15T10:00:00Z", target="192.168.1.10:9090",
                severity="high", data=None,
                summary="llama-swap answers without authentication"):
    scanner = make_sensor(conn)
    data = data if data is not None else {
        "service": "llama-swap", "finding": "no-auth",
        "domain": "evil.example", "raw_prompt": "call 203.0.113.5",
    }
    return add(conn, scanner, "ai.exposure", severity, target, summary, data, ts=ts)


def test_create_case_and_audit(admin_client):
    conn = dbmod.get_conn()
    case = cases_mod.create_case(conn, "  Probe on NAS  ", "admin", ip="127.0.0.1")
    assert case["title"] == "Probe on NAS"
    assert case["state"] == "open"
    assert case["created_by"] == "admin"
    assert case["site_id"] == 1
    row = conn.execute(
        "SELECT * FROM audit_log WHERE action='case.created' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert row["target"] == f"case:{case['id']}"
    assert json.loads(row["detail"])["title"] == "Probe on NAS"
    assert audit.verify(conn) is None
    with pytest.raises(ValueError):
        cases_mod.create_case(conn, "   ", "admin")


def test_state_machine_accepts_only_allowed_moves(admin_client):
    conn = dbmod.get_conn()
    case = cases_mod.create_case(conn, "Probe", "admin")
    cid = case["id"]

    cases_mod.set_state(conn, cid, "investigating", "admin")
    cases_mod.set_state(conn, cid, "contained", "admin")
    cases_mod.set_state(conn, cid, "closed", "admin")
    reopened = cases_mod.set_state(conn, cid, "open", "admin")
    assert reopened["state"] == "open"

    with pytest.raises(ValueError):
        cases_mod.set_state(conn, cid, "open", "admin")

    cases_mod.set_state(conn, cid, "closed", "admin")
    for bad in ("investigating", "contained", "closed", "bogus"):
        with pytest.raises(ValueError):
            cases_mod.set_state(conn, cid, bad, "admin")
    assert cases_mod.get_case(conn, cid)["state"] == "closed"
    with pytest.raises(LookupError):
        cases_mod.set_state(conn, 9999, "open", "admin")

    actions = [r["action"] for r in conn.execute(
        "SELECT action FROM audit_log WHERE target=? ORDER BY id", (f"case:{cid}",)
    )]
    assert actions.count("case.created") == 1
    assert actions.count("case.state_changed") == 5
    assert audit.verify(conn) is None


def test_a_duplicate_item_does_not_leave_the_database_locked(admin_client):
    conn = dbmod.get_conn()
    case = cases_mod.create_case(conn, "Twice", "admin")
    event = _seed_event(conn)
    cases_mod.add_item(conn, case["id"], f"event:{event}", "admin")
    with pytest.raises(ValueError, match="already in the case"):
        cases_mod.add_item(conn, case["id"], f"event:{event}", "admin")
    assert not conn.in_transaction


def test_items_notes_duplicates_and_audit(admin_client):
    conn = dbmod.get_conn()
    event_pk = _seed_event(conn)
    case = cases_mod.create_case(conn, "Probe", "admin")
    cid = case["id"]

    item = cases_mod.add_item(conn, cid, f"event:{event_pk}", "admin", "first hit")
    assert item["entity_id"] == f"event:{event_pk}"
    assert item["note"] == "first hit"
    assert [i["entity_id"] for i in cases_mod.list_items(conn, cid)] == [f"event:{event_pk}"]
    with pytest.raises(ValueError, match="already"):
        cases_mod.add_item(conn, cid, f"event:{event_pk}", "admin")
    with pytest.raises(ValueError, match="unknown entity"):
        cases_mod.add_item(conn, cid, "event:99999", "admin")
    with pytest.raises(LookupError):
        cases_mod.add_item(conn, 999, f"event:{event_pk}", "admin")

    note = cases_mod.add_note(conn, cid, "admin", "Checked the host.")
    assert note["body"] == "Checked the host."
    assert [n["body"] for n in cases_mod.list_notes(conn, cid)] == ["Checked the host."]
    with pytest.raises(ValueError):
        cases_mod.add_note(conn, cid, "admin", "  ")
    with pytest.raises(LookupError):
        cases_mod.add_note(conn, 999, "admin", "text")

    actions = [r["action"] for r in conn.execute(
        "SELECT action FROM audit_log WHERE target=? ORDER BY id", (f"case:{cid}",)
    )]
    assert "case.item_added" in actions and "case.note_added" in actions
    assert audit.verify(conn) is None


def test_timeline_is_ordered_deduplicated_and_deterministic(admin_client):
    conn = dbmod.get_conn()
    event_pk = _seed_event(conn, ts="2026-12-15T10:00:00Z")
    findings_mod.derive(conn)
    finding = findings_mod.list_findings(conn)[0]
    alert = alerts_mod.list_alerts(conn)[0]
    scan_pk = add(conn, store.active_sensor(conn, "scanner-1"), "scan.host", "info",
                  "192.168.1.10", "host up", {}, ts="2026-12-15T09:00:00Z")
    asset = conn.execute("SELECT id FROM assets WHERE address='192.168.1.10'").fetchone()

    case = cases_mod.create_case(conn, "Probe", "admin")
    cid = case["id"]
    cases_mod.add_item(conn, cid, f"finding:{finding['id']}", "admin")
    cases_mod.add_item(conn, cid, f"alert:{alert['id']}", "admin")
    cases_mod.add_item(conn, cid, f"event:{event_pk}", "admin")
    cases_mod.add_item(conn, cid, f"asset:{asset['id']}", "admin")

    first = cases_mod.timeline(conn, cid)
    second = cases_mod.timeline(conn, cid)
    assert first == second
    times = [e["ts"] for e in first]
    assert times == sorted(times)
    ids = [e["entity_id"] for e in first]
    assert len(ids) == len(set(ids))
    assert f"finding:{finding['id']}" in ids
    assert f"alert:{alert['id']}" in ids
    assert f"event:{event_pk}" in ids
    assert f"asset:{asset['id']}" in ids
    assert f"event:{scan_pk}" in ids
    assert first[0]["ts"] == "2026-12-15T09:00:00Z"
    assert {e["entity_id"] for e in first[:2]} == {f"asset:{asset['id']}", f"event:{scan_pk}"}
    scan_entry = next(e for e in first if e["entity_id"] == f"event:{scan_pk}")
    assert scan_entry["timestamp_desc"] == "Event time"
    finding_entry = next(e for e in first if e["entity_id"] == f"finding:{finding['id']}")
    assert finding_entry["timestamp_desc"] == "Finding first seen"
    with pytest.raises(LookupError):
        cases_mod.timeline(conn, 9999)


def test_jsonl_export_is_timesketch_shape(admin_client):
    conn = dbmod.get_conn()
    event_pk = _seed_event(conn)
    case = cases_mod.create_case(conn, "Probe", "admin")
    cases_mod.add_item(conn, case["id"], f"event:{event_pk}", "admin")
    text = cases_mod.jsonl_export(conn, case["id"])
    lines = [line for line in text.splitlines() if line]
    assert len(lines) == 1
    row = json.loads(lines[0])
    assert set(row) == {"message", "datetime", "timestamp_desc"}
    assert row["datetime"] == "2026-12-15T10:00:00Z"
    assert row["timestamp_desc"] == "Event time"
    assert "llama-swap" in row["message"]


def test_extract_indicators_validates_and_filters_files():
    text = ("host 192.168.1.5 called evil.example.com and api.bad.example:443 "
            "file model.gguf config.yaml 999.1.1.1")
    ips, domains = cases_mod.extract_indicators(text)
    assert "192.168.1.5" in ips
    assert "999.1.1.1" not in ips
    assert "evil.example.com" in domains
    assert "api.bad.example" in domains
    assert "model.gguf" not in domains
    assert "config.yaml" not in domains


def test_markdown_export_has_timeline_and_indicators(admin_client):
    conn = dbmod.get_conn()
    event_pk = _seed_event(conn)
    case = cases_mod.create_case(conn, "Probe", "admin")
    cases_mod.add_item(conn, case["id"], f"event:{event_pk}", "admin")
    text = cases_mod.markdown_export(conn, case["id"])
    assert "# Case 1: Probe" in text
    assert "## Timeline" in text
    assert "## Indicators" in text
    assert "### IPs" in text and "192.168.1.10" in text and "203.0.113.5" in text
    assert "### Domains" in text and "evil.example" in text
    assert "Event time" in text


def test_markdown_export_makes_attacker_text_inert(admin_client):
    conn = dbmod.get_conn()
    hostile = "banner ![x](https://track.example/p.png) <img src=x onerror=alert(1)> [click](javascript:alert(1)) # fake heading `code`"
    event_pk = _seed_event(conn, summary=hostile)
    case = cases_mod.create_case(conn, "Title <b>bold</b> [link](https://x.example)", "admin")
    cases_mod.add_item(conn, case["id"], f"event:{event_pk}", "admin")
    text = cases_mod.markdown_export(conn, case["id"])
    for bad in ("![x](", "<img", "<b>", "](javascript:", "](https://x.example)", "\n# fake", " # fake"):
        assert bad not in text, bad
    assert "&lt;img src=x onerror=alert\\(1\\)&gt;" in text
