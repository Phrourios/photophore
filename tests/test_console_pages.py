"""Console pages on the demo network, and the scripts the pages load."""
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import cases, console_views, db as dbmod, findings
from app import platform_store as store
from scripts import demo as demo_mod

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def demo(admin_client):
    demo_mod.Demo(datetime.now(timezone.utc).replace(microsecond=0)).build()
    return admin_client


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize("path", sorted((ROOT / "static" / "js").glob("*.js")), ids=lambda p: p.name)
def test_every_console_script_parses(path, tmp_path):
    # The sanitizer page shipped with a syntax error, so it did nothing.
    copy = tmp_path / (path.stem + (".mjs" if re.search(r"^(import|export) ", path.read_text(), re.M) else ".js"))
    copy.write_text(path.read_text())
    done = subprocess.run(["node", "--check", str(copy)], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr


def test_the_demo_fills_every_page(demo):
    for page in ("/dashboard", "/activity", "/live", "/alerts", "/findings", "/cases", "/cases/1", "/events",
                 "/fleet", "/sensors", "/integrations", "/learning", "/scan-ledger", "/audit", "/security",
                 "/ledger"):
        assert demo.get(page).status_code == 200, page
    page = demo.get("/dashboard").text
    assert "No open findings" not in page and 'class="bar-high"' in page and "comfyui" in page


def test_findings_search_filters_and_pages(demo):
    conn = dbmod.get_conn()
    page = demo.get("/findings").text
    assert "vllm 0.10.1 matches 8 known advisories" in page and "Update vllm to 0.32.0 or later" in page
    by_member = demo.get("/findings", params={"q": "ghsa-94f4"}).text
    assert "vllm 0.10.1" in by_member and "comfyui" not in by_member
    assert "No finding matches" in demo.get("/findings", params={"q": "%' OR 1=1"}).text
    assert "comfyui" not in demo.get("/findings", params={"kind": "pot.hit"}).text
    assert demo.get("/findings", params={"kind": "nope", "page": 999}).status_code == 200
    assert len(findings.list_findings(conn, q="comfyui")) == 1


def test_finding_page_shows_fix_members_evidence_and_escapes(demo):
    conn = dbmod.get_conn()
    sensor = store.active_sensor(conn, "scanner-1")
    store.ingest_batch(conn, sensor, [{
        "v": 1, "sensor_id": "scanner-1", "event_id": "5a6b1a52-2f55-4a5e-9a51-0f3a7f6d1c11",
        "ts": store.now_iso(), "kind": "ai.exposure", "severity": "high", "target": "192.168.20.99:1234",
        "summary": "<img src=x onerror=alert(1)>", "data": {"service": "ollama", "finding": "no-auth"}}])
    findings.derive(conn)
    for row in findings.list_findings(conn):
        page = demo.get(f"/findings/{row['id']}")
        assert page.status_code == 200 and "What to do" in page.text and "<img src=x" not in page.text
        assert "retention window" not in page.text
    vuln = next(r for r in findings.list_findings(conn) if r["kind"] == "vuln.match")
    text = demo.get(f"/findings/{vuln['id']}").text
    assert "8 advisories" in text and "GHSA-94f4-hr76-p5j6" in text and "0.22.0" in text
    assert demo.get("/findings/99999").status_code == 404


def test_finding_page_needs_an_admin(client, admin_client):
    admin_client.cookies.clear()
    assert client.get("/findings/1", follow_redirects=False).status_code == 303


def test_events_page_splits_and_filters_integration_kinds(demo):
    first = demo.get("/events").text
    assert "Next" in first and "1 to 100 of" in first
    second = demo.get("/events", params={"page": 2}).text
    assert "101 to 200 of" in second and "Previous" in second
    assert "8 events" in demo.get("/events", params={"kind": "vuln.match"}).text


def test_trend_counts_days_and_stays_in_the_box(demo):
    trend = console_views.trend(dbmod.get_conn())
    assert len(trend["bars"]) == 14 and trend["total"] == sum(b["total"] for b in trend["bars"]) > 0
    for bar in trend["bars"]:
        for part in bar["segments"]:
            assert 0 <= part["y"] and part["y"] + part["h"] <= 100.01


def test_trend_on_an_empty_hub(admin_client):
    assert console_views.trend(dbmod.get_conn())["peak"] == 0
    assert "Register a sensor to start" in admin_client.get("/dashboard").text


def test_indicators_leave_out_event_kinds_and_local_addresses():
    ips, domains = cases.extract_indicators(
        "pot.hit high 0.0.0.0:8888 127.0.0.1 ::1 192.168.20.52 host.exposure evil.example.net")
    assert ips == {"192.168.20.52"} and domains == {"evil.example.net"}


def test_sensor_times_are_readable(demo):
    page = demo.get("/sensors").text
    assert "Unix" not in page and "every 12 h" in page and "on time" in page


@pytest.mark.parametrize("stop", [signal.SIGTERM, signal.SIGINT])
def test_the_demo_deletes_its_data_when_it_stops(tmp_path, stop):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    proc = subprocess.Popen([sys.executable, str(ROOT / "scripts" / "demo.py"), "--port", str(port)],
                            env=dict(os.environ, TMPDIR=str(tmp_path)), stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        for _ in range(300):
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    break
            assert proc.poll() is None
            time.sleep(0.1)
        assert list(tmp_path.glob("photophore-demo-*"))
        proc.send_signal(stop)
        proc.wait(20)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert not list(tmp_path.glob("photophore-demo-*"))
