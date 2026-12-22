"""Console UI helpers and the 2026-12-16 polish on Overview and Alerts."""
import json
import sqlite3

from app import alerts as alerts_mod
from app import db as dbmod
from app import ui
from tests.test_platform_admin import add, make_sensor


def test_utc_stamps_and_compact_ages():
    stamp = "2026-12-16T03:09:31+00:00"
    assert ui.utc_stamp(stamp) == "2026-12-16 03:09:31"
    assert ui.utc_stamp("2026-12-16T03:09:31Z") == "2026-12-16 03:09:31"
    now = 1765854571
    assert ui.age_compact(now - 30, now=now) == "just now"
    assert ui.age_compact(now - 55 * 60, now=now) == "55m ago"
    assert ui.age_compact(now - 5 * 3600, now=now) == "5h ago"
    assert ui.age_short(now - 11 * 60, now=now) == "11m"
    assert ui.age_short(None) == "never"
    assert ui.utc_clock_now(now).endswith(" UTC")


def test_paths_and_alert_titles():
    path = "/home/alice/.config/opencode/skills/skills-gate/SKILL.md"
    assert ui.short_path(path) == "~/.config/opencode/…/skills-gate/SKILL.md"
    assert ui.short_path("192.168.1.10:9090") == "192.168.1.10:9090"
    url = "https://photophore.example.test/a/very/long/path/admin/settings"
    assert ui.short_path(url) == "https://photophore.example.test/…/admin/settings"
    assert ui.home_user(path) == "alice"
    assert ui.home_user("/etc/photophore/photophore.env") == ""
    assert ui.strip_target(
        f"Agent instruction or config file changed: {path}", path
    ) == "Agent instruction or config file changed"
    assert ui.strip_target("llama exposed", "192.168.1.10:9090") == "llama exposed"


def test_query_url_skips_empty_values():
    assert ui.query_url("/alerts") == "/alerts"
    assert ui.query_url("/alerts", state="new", severity="", q="a b") == "/alerts?state=new&q=a+b"


def test_finding_targets_uses_evidence_and_asset_address():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE assets (id INTEGER PRIMARY KEY, address TEXT)")
    conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, data TEXT)")
    conn.execute("INSERT INTO assets (id, address) VALUES (41, '192.168.1.106')")
    conn.execute(
        "INSERT INTO events (id, data) VALUES (?, ?)",
        (10, json.dumps({"node": "node-a", "guest": "guest-a"})),
    )
    rows = ui.finding_targets(conn, [
        {"target": "asset:41", "title": "Guest guest-a NIC net0 on node-a has firewall=0",
         "evidence": [10]},
        {"target": "asset:41", "title": "Guest docker NIC net0 on node-b has firewall=0",
         "evidence": []},
        {"target": "192.168.1.10:9090", "title": "llama exposed", "evidence": []},
    ])
    assert rows[0]["target_label"] == "node-a / guest-a"
    assert rows[0]["target_code"] == "asset:41"
    assert rows[1]["target_label"] == "node-b / docker"
    assert rows[2]["target_label"] == "192.168.1.10:9090"
    assert rows[2]["target_code"] == ""


def test_alerts_filters_and_inbox_summary(admin_client):
    conn = dbmod.get_conn()
    path = "/home/alice/.config/opencode/skills/skills-gate/SKILL.md"
    clean = "Agent instruction or config file changed"
    assert alerts_mod.record_alert(
        conn, kind="host.exposure", severity="medium", target=path,
        title=f"{clean}: {path}", delivery="learning",
    )
    assert alerts_mod.record_alert(
        conn, kind="ai.exposure", severity="high", target="192.168.1.10:9090",
        title="llama exposed", delivery="local",
    )
    conn.commit()
    summary = alerts_mod.inbox_summary(conn)
    assert summary == {"unread": 2, "actionable": 1, "high": 1}

    assert [a["severity"] for a in alerts_mod.list_alerts(conn, severity="high")] == ["high"]
    assert [a["delivery"] for a in alerts_mod.list_alerts(conn, delivery="learning")] == ["learning"]
    assert [a["severity"] for a in alerts_mod.list_alerts(conn, delivery="live")] == ["high"]
    found = alerts_mod.list_alerts(conn, q="skills-gate")
    assert len(found) == 1 and found[0]["severity"] == "medium"
    assert alerts_mod.list_alerts(conn, q="%") == []

    page = admin_client.get("/alerts").text
    assert "Group bursts" in page
    assert "Filter target or rule" in page
    assert "Learning only" in page
    assert "Actions" in page
    assert 'data-alert-row' in page
    assert 'data-group-toggle' in page
    assert clean in page
    assert "~/.config/opencode/…/skills-gate/SKILL.md" in page
    assert 'data-copy="' + path + '"' in page
    assert "llama exposed" in page

    only_high = admin_client.get("/alerts?severity=high").text
    assert "llama exposed" in only_high and clean not in only_high
    only_filtered = admin_client.get("/alerts?q=skills-gate").text
    assert clean in only_filtered and "llama exposed" not in only_filtered


def test_overview_chrome_and_triage_groups(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "sensor.health", "low", "scanner-1", "run finished", {})
    page = admin_client.get("/dashboard").text
    assert "PHOTOPHORE" in page
    assert "Triage" in page and "Network" in page and "Code evidence" in page
    assert "Privacy tools" in page and "System" in page
    assert "Live stream" in page and ">Events</span>" in page
    assert "Sanitizer" in page and "Encrypted drops" in page and "Opt-outs" in page
    assert "Breach watch" in page and "Egress ledger" in page and "Access &amp; TLS" in page
    assert "SOURCE: SENSORS" in page
    assert 'href="/fleet"' in page and "scanner-1" in page
    assert "pulse-strip" in page and "data-pulse-toggle" in page
    assert "console.js" in page
