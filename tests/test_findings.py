"""Findings: derive from events, resolve, suppress, and the admin page."""
import pytest

from app import db as dbmod
from app import findings
from app import platform_store as store
from tests.conftest import csrf_of
from tests.helpers import make_user
from tests.test_platform_admin import add, make_sensor


def test_derive_upserts_and_updates_last_seen(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    first = add(conn, scanner, "ai.exposure", "high", "192.168.1.10:9090",
                "llama-swap found, auth none", {"service": "llama-swap", "auth": "none", "finding": "no-auth"})
    counts = findings.derive(conn)
    assert counts["open"] == 1
    row = conn.execute("SELECT * FROM findings").fetchone()
    assert row["kind"] == "ai.exposure" and row["target"] == "192.168.1.10:9090"
    assert row["state"] == "open" and row["severity"] == "high"
    assert row["first_seen"] == row["last_seen"]
    assert "Set apiKeys in llama-swap's config" in row["fix"]
    assert findings.list_findings(conn)[0]["evidence"] == [first]

    second = add(conn, scanner, "ai.exposure", "high", "192.168.1.10:9090",
                 "still no auth", {"service": "llama-swap", "auth": "none", "finding": "no-auth"},
                 ts="2030-01-01T00:00:00Z")
    findings.derive(conn)
    rows = conn.execute("SELECT * FROM findings").fetchall()
    assert len(rows) == 1
    assert rows[0]["first_seen"] < rows[0]["last_seen"]
    assert findings.list_findings(conn)[0]["evidence"] == [first, second]


def test_derive_resolves_on_ai_gone(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "ai.exposure", "high", "192.168.1.10:8000",
        "vllm found, auth none", {"service": "vllm", "auth": "none", "finding": "no-auth"})
    findings.derive(conn)
    add(conn, scanner, "scan.diff", "info", "192.168.1.10:8000",
        "vllm no longer found", {"change": "ai-gone", "proof": "checked"})
    findings.derive(conn)
    row = conn.execute("SELECT * FROM findings").fetchone()
    assert row["state"] == "resolved"
    assert findings.list_findings(conn) == []
    assert [f["state"] for f in findings.list_findings(conn, state="resolved")] == ["resolved"]


def test_derive_resolves_port_open_on_port_closed(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "scan.diff", "medium", "192.168.1.10:8080",
        "port 8080/tcp opened", {"change": "port-open", "service": "http"})
    findings.derive(conn)
    assert findings.list_findings(conn)[0]["state"] == "open"
    add(conn, scanner, "scan.diff", "info", "192.168.1.10:8080",
        "port 8080/tcp closed", {"change": "port-closed"})
    findings.derive(conn)
    assert findings.list_findings(conn) == []


def test_derive_reads_vuln_and_pot_events(admin_client):
    conn = dbmod.get_conn()
    make_sensor(conn)
    store.record_integration_events(conn, "exploitgraph", [(
        "vuln.match", "high", "192.168.1.10:8000",
        "ExploitGraph: vulnerable version reachable",
        {"source": "exploitgraph", "classification": "reachable",
         "raw_vuln_id": "CVE-2026-0001", "raw_package": "vllm", "raw_version": "0.1"},
    )])
    pot = make_sensor(conn, "pot-1", "honeypot")
    add(conn, pot, "pot.hit", "high", "decoy:11434", "prompt to /api/generate",
        {"raw_prompt": "hello"})
    findings.derive(conn)
    by_kind = {f["kind"]: f for f in findings.list_findings(conn)}
    assert set(by_kind) == {"vuln.match", "pot.hit"}
    assert "CVE-2026-0001" in by_kind["vuln.match"]["title"]
    assert "Update the package" in by_kind["vuln.match"]["fix"]
    assert by_kind["pot.hit"]["target"] == "decoy:11434"


def test_suppress_wins_over_new_sightings(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "ai.exposure", "high", "192.168.1.10:9090",
        "llama-swap answers without authentication",
        {"service": "llama-swap", "auth": "none", "finding": "no-auth"})
    findings.derive(conn)
    pk = conn.execute("SELECT id FROM findings").fetchone()[0]
    findings.suppress(conn, pk)
    add(conn, scanner, "ai.exposure", "high", "192.168.1.10:9090", "no auth again",
        {"service": "llama-swap", "auth": "none", "finding": "no-auth"})
    findings.derive(conn)
    assert conn.execute("SELECT state FROM findings").fetchone()[0] == "suppressed"
    findings.unsuppress(conn, pk)
    assert conn.execute("SELECT state FROM findings").fetchone()[0] == "open"
    with pytest.raises(ValueError):
        findings.set_state(conn, 999999, "open")
    with pytest.raises(ValueError):
        findings.set_state(conn, pk, "hidden")


def test_page_auth_matches_platform_pages(admin_client):
    make_user(dbmod.get_conn(), "member", "member password 1")
    admin_client.cookies.clear()
    r = admin_client.post("/login", data={"username": "member", "password": "member password 1"},
                          follow_redirects=False)
    assert r.status_code == 303
    assert admin_client.get("/findings").status_code == 404
    assert admin_client.post("/findings/suppress", data={"finding_pk": 1}).status_code == 404


def test_signed_out_findings_goes_to_login(client):
    for path in ("/findings", "/findings?state=resolved"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login", path
    r = client.post("/findings/suppress", data={"finding_pk": 1}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_page_shows_finding_and_suppress_needs_csrf(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "ai.exposure", "high", "192.168.1.10:9090",
        "llama-swap answers without authentication",
        {"service": "llama-swap", "auth": "none", "finding": "no-auth"})
    page = admin_client.get("/findings").text
    assert "llama-swap answers without authentication" in page
    assert "Suppress" in page

    pk = conn.execute("SELECT id FROM findings").fetchone()[0]
    assert f'href="/findings/{pk}"' in page
    assert "scanner-1" in admin_client.get(f"/findings/{pk}").text  # the evidence event
    assert admin_client.post("/findings/suppress",
                             data={"csrf": "nope", "finding_pk": pk}).status_code == 403
    r = admin_client.post("/findings/suppress", data={"csrf": csrf_of(admin_client), "finding_pk": pk,
                                                      "reason": "behind the proxy"},
                          follow_redirects=False)
    assert r.status_code == 303 and "state=suppressed" in r.headers["location"]
    assert conn.execute("SELECT state FROM findings").fetchone()[0] == "suppressed"
    assert "Unsuppress" in admin_client.get("/findings?state=suppressed").text

    r = admin_client.post("/findings/unsuppress", data={"csrf": csrf_of(admin_client), "finding_pk": pk},
                          follow_redirects=False)
    assert r.status_code == 303
    assert conn.execute("SELECT state FROM findings").fetchone()[0] == "open"
    assert admin_client.post("/findings/unsuppress",
                             data={"csrf": csrf_of(admin_client), "finding_pk": 999999}).status_code == 404


def test_page_escapes_attacker_text(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "ai.exposure", "high", "<script>alert(1)</script>:9090",
        "<img src=x onerror=alert(1)>", {"service": "ollama", "finding": "no-auth"})
    page = admin_client.get("/findings").text
    assert "<script>alert(1)</script>" not in page
    assert "<img src=x onerror=alert(1)>" not in page
    assert "&lt;script&gt;" in page


def test_events_page_filters_by_target(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "scan.diff", "medium", "192.168.1.10:8080",
        "port 8080/tcp opened", {"change": "port-open"})
    add(conn, scanner, "scan.diff", "medium", "192.168.1.11:8080",
        "port 8080/tcp opened", {"change": "port-open"})
    page = admin_client.get("/events?target=192.168.1.10:8080").text
    assert "192.168.1.10:8080" in page
    assert "192.168.1.11:8080" not in page


def test_a_later_low_hit_does_not_downgrade_an_open_finding(client):
    from app import db as dbmod
    from app import findings as fm

    conn = dbmod.get_conn()
    make_sensor(conn)
    pot = make_sensor(conn, "pot-1", "honeypot")
    add(conn, pot, "pot.hit", "high", "192.168.1.50", "decoy tool call",
        {"route": "/mcp", "tool": "run_shell"})
    add(conn, pot, "pot.hit", "medium", "192.168.1.50", "model create",
        {"route": "/api/create"})
    fm.derive(conn)
    row = conn.execute("SELECT severity FROM findings WHERE target='192.168.1.50'").fetchone()
    assert row["severity"] == "high"
    # a decoy finding resolves by hand, never by a scan; once resolved, a new
    # low hit opens it at low
    conn.execute("UPDATE findings SET state='resolved' WHERE target='192.168.1.50'")
    conn.commit()
    add(conn, pot, "pot.hit", "low", "192.168.1.50", "enumeration", {"route": "/"})
    fm.derive(conn)
    row = conn.execute("SELECT severity, state FROM findings WHERE target='192.168.1.50'").fetchone()
    assert row["state"] == "open" and row["severity"] == "low"


def test_host_exposure_becomes_a_finding(client):
    from app import db as dbmod
    from app import findings as fm

    conn = dbmod.get_conn()
    make_sensor(conn, "host-1", "host")
    host = store.active_sensor(conn, "host-1")
    add(conn, host, "host.exposure", "high", "0.0.0.0:11434", "ollama listens on every interface",
        {"code": "wildcard-bind", "fix": "Bind Ollama to 127.0.0.1 or a LAN address.", "port": 11434})
    fm.derive(conn)
    row = fm.list_findings(conn)[0]
    assert row["kind"] == "host.exposure" and row["severity"] == "high"
    assert row["fix"].startswith("Bind Ollama")


def test_auth_back_resolves_the_lost_auth_finding(admin_client):
    from app import db as dbmod
    from app import findings as fm

    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "ai.exposure", "high", "192.168.1.30:9090", "no auth",
        {"service": "llama-swap", "finding": "no-auth"})
    add(conn, scanner, "scan.diff", "high", "192.168.1.30:9090", "auth lost", {"change": "auth-lost"})
    fm.derive(conn)
    open_before = {r["key"]: r for r in fm.list_findings(conn)}
    assert any(r["state"] == "open" for r in open_before.values())
    add(conn, scanner, "scan.diff", "info", "192.168.1.30:9090", "auth back", {"change": "auth-back"})
    fm.derive(conn)
    resolved = [r for r in fm.list_findings(conn, state="resolved") if r["target"] == "192.168.1.30:9090"]
    assert any(r["kind"] == "scan.diff" for r in resolved)


def test_manual_resolve_and_reopen(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "ai.exposure", "medium", "192.168.1.31:9090", "no auth",
        {"service": "llama-swap", "finding": "no-auth"})
    findings.derive(conn)
    pk = conn.execute("SELECT id FROM findings").fetchone()["id"]
    csrf = csrf_of(admin_client)
    assert admin_client.post("/findings/resolve", data={"csrf": "bad", "finding_pk": pk}).status_code == 403
    r = admin_client.post("/findings/resolve", data={"csrf": csrf, "finding_pk": pk}, follow_redirects=False)
    assert r.status_code == 303
    assert conn.execute("SELECT state FROM findings WHERE id=?", (pk,)).fetchone()["state"] == "resolved"
    admin_client.post("/findings/reopen", data={"csrf": csrf, "finding_pk": pk})
    assert conn.execute("SELECT state FROM findings WHERE id=?", (pk,)).fetchone()["state"] == "open"


def test_advisories_on_our_own_decoy_are_information(client):
    from app import db as dbmod
    from app import findings as fm
    from app import platform_store as store

    conn = dbmod.get_conn()
    make_sensor(conn)
    store.register_sensor(conn, "pot-1", "honeypot", "", ["192.168.1.13"], 900)
    out = store.record_integration_events(conn, "exploitgraph", [
        ("vuln.match", "medium", "http://192.168.1.13:11434", "GO-1 affects ollama",
         {"raw_vuln_id": "GO-1", "raw_package": "github.com/ollama/ollama"}),
        ("vuln.match", "medium", "http://192.168.1.40:11434", "GO-1 affects ollama",
         {"raw_vuln_id": "GO-1", "raw_package": "github.com/ollama/ollama"}),
    ])
    assert out["accepted"] == 2, out
    fm.derive(conn)
    rows = {r["target"]: r for r in fm.list_findings(conn)}
    assert rows["http://192.168.1.13:11434"]["severity"] == "info"
    assert rows["http://192.168.1.13:11434"]["title"].startswith("Decoy advertises")
    assert rows["http://192.168.1.40:11434"]["severity"] == "medium"


def _insert_finding(conn, key, kind, severity, last_seen):
    conn.execute(
        "INSERT INTO findings (key, kind, severity, target, title, fix, evidence_event_ids, "
        "state, first_seen, last_seen) VALUES (?,?,?,?,?,?,'[]','open',?,?)",
        (key, kind, severity, "192.168.1.10:8080", "t", "f", last_seen, last_seen))
    conn.commit()


def test_list_findings_sorts_before_the_row_limit(admin_client):
    conn = dbmod.get_conn()
    for i in range(500):
        _insert_finding(conn, f"k-old-{i}", "ai.exposure", "high", "2026-12-01T00:00:00Z")
    _insert_finding(conn, "k-new", "ai.exposure", "high", "2026-12-15T00:00:00Z")
    rows = findings.list_findings(conn, state=findings.STATE_OPEN)
    assert len(rows) == 500
    assert rows[0]["key"] == "k-new"
    assert any(r["key"] == "k-new" for r in rows)


def test_dashboard_links_to_all_high_findings(admin_client):
    conn = dbmod.get_conn()
    for i in range(5):
        _insert_finding(conn, f"k-high-confirmed-{i}", "ai.exposure", "high",
                        "2026-12-15T00:00:00Z")
    _insert_finding(conn, "k-high-possible", "unknown.kind", "high", "2026-12-14T00:00:00Z")
    page = admin_client.get("/dashboard").text
    assert 'href="/findings?severity=high&amp;state=open"' in page
    assert "6 high" in page
    all_high = admin_client.get("/findings?severity=high&state=open").text
    assert "k-high-possible" in all_high or "unknown.kind" in all_high


def test_hv_posture_findings_are_confirmed_and_direct(admin_client):
    conn = dbmod.get_conn()
    store.record_integration_events(conn, "hypervisors", [(
        "hv.posture", "high", "pve1/100", "Guest NIC firewall is off",
        {"code": "nic-firewall-off"},
    )])
    findings.derive(conn)
    rows = findings.list_findings(conn, state=findings.STATE_OPEN)
    hv = [r for r in rows if r["kind"] == "hv.posture"]
    assert hv and hv[0]["confidence"] == "confirmed" and hv[0]["coverage"] == "direct"


def test_new_low_confidence_high_finding_survives_the_row_limit(admin_client):
    # Pre-merge review 2026-12-15: 500 high confirmed rows hid a newer high
    # finding of a kind with lower confidence.
    conn = dbmod.get_conn()
    for i in range(500):
        _insert_finding(conn, f"k-conf-{i}", "ai.exposure", "high", "2026-12-01T00:00:00Z")
    _insert_finding(conn, "k-possible", "unknown.kind", "high", "2026-12-15T00:00:00Z")
    rows = findings.list_findings(conn, state=findings.STATE_OPEN)
    assert len(rows) == 500
    assert any(r["key"] == "k-possible" for r in rows)
