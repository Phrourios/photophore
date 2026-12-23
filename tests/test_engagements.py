"""Scope files, labels for findings inside a test, and the finding appendix."""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from app import appendix, config, db as dbmod, decisions, engagements, findings
from app import platform_store as store
from tests.test_platform_admin import add, make_sensor

ROOT = Path(__file__).resolve().parent.parent


def doc(**change):
    out = {"schema": "photophore.engagement", "schema_version": "1.0", "slug": "lab-q4", "title": "Lab test",
           "starts_at": "2026-12-10T08:00:00Z", "ends_at": "2026-12-12T18:00:00Z",
           "targets": ["192.168.1.0/28", "192.168.1.40"]}
    out.update(change)
    return out


def write(name, value):
    engagements.folder().mkdir(exist_ok=True)
    path = engagements.folder() / name
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    return path


@pytest.fixture()
def conn(admin_client):
    return dbmod.get_conn()


def expose(conn, target, ts, kind="ai.exposure"):
    sensor = store.active_sensor(conn, "scanner-1") or make_sensor(conn)
    add(conn, sensor, kind, "high", target, f"no login on {target}", {"finding": "no-auth"}, ts=ts)
    findings.derive(conn)
    return conn.execute("SELECT * FROM findings WHERE target=?", (target,)).fetchone()


@pytest.mark.parametrize("change", [
    {"schema": "other"}, {"schema_version": "2.0"}, {"schema_version": 1}, {"slug": "../etc"}, {"slug": ""},
    {"slug": "A"}, {"starts_at": ""}, {"starts_at": "soon"}, {"starts_at": "2026-12-10"},
    {"starts_at": "2026-12-10T08:00:00"}, {"ends_at": "2026-12-01T00:00:00Z"}, {"targets": []},
    {"targets": "192.168.1.1"}, {"targets": ["0.0.0.0/0"]}, {"targets": ["::/0"]}, {"targets": ["host-1"]},
    {"targets": [1]}, {"targets": ["192.0.2.1"] * 5000}])
def test_a_bad_scope_is_refused(change):
    with pytest.raises(ValueError):
        engagements.parse(json.dumps(doc(**change)).encode())


def test_bytes_that_are_no_scope_are_refused():
    for raw in (b"", b"[]", b"\xff\xfe", b"[" * 100_000, b" " * (engagements.MAX_BYTES + 1)):
        with pytest.raises(ValueError):
            engagements.parse(raw)


def test_a_bad_file_is_named_and_the_last_good_copy_stays(conn, admin_client):
    path = write("a.json", doc())
    write("b.json", doc(title="same slug"))
    write("c.json", b"{")
    out = engagements.sync(conn)
    assert out["files"] == 1 and [e["file"] for e in out["errors"]] == ["b.json", "c.json"]
    kept = engagements.get(conn, "lab-q4")
    assert kept["title"] == "Lab test" and kept["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    path.write_text("{ broken")
    (engagements.folder() / "b.json").unlink()
    engagements.sync(conn)
    assert engagements.get(conn, "lab-q4")["title"] == "Lab test"
    page = admin_client.get("/engagements?slug=lab-q4").text
    assert "last copy the hub read" in page and "a.json" in page
    write("a.json", doc(title="Lab test, changed"))
    engagements.sync(conn)
    assert engagements.get(conn, "lab-q4")["title"] == "Lab test, changed"
    assert [r[0] for r in conn.execute("SELECT action FROM audit_log WHERE target='engagement:lab-q4' "
                                       "ORDER BY id")] == ["engagement.imported", "engagement.changed"]


def test_findings_in_scope_are_labelled_and_not_hidden(conn, admin_client):
    before = expose(conn, "192.168.1.2:80", "2026-12-01T00:00:00Z")
    expose(conn, "192.168.1.2:80", "2026-12-11T00:00:00Z")
    during = expose(conn, "192.168.1.3:80", "2026-12-11T00:00:00Z")
    outside = expose(conn, "192.168.1.20:80", "2026-12-11T00:00:00Z")
    after = expose(conn, "192.168.1.4:80", "2026-12-13T00:00:00Z")
    host = make_sensor(conn, "host-1", "host")  # its one address is 192.168.1.40
    add(conn, host, "host.exposure", "medium", ":::9090", "wildcard", {"code": "wildcard-bind"},
        ts="2026-12-11T00:00:00Z")
    write("a.json", doc(title="<b>Lab</b> test"))
    findings.derive(conn)
    rows = {r["target"]: r for r in map(dict, conn.execute("SELECT * FROM findings"))}
    labels = engagements.labels(conn, list(rows.values()))
    assert labels[before["key"]][0]["opened"] is False and labels[during["key"]][0]["opened"] is True
    assert outside["key"] not in labels and after["key"] not in labels
    assert labels[rows["host-1 :::9090"]["key"]]
    assert during["key"] in [f["key"] for f in decisions.queue(conn)]
    page = admin_client.get("/findings").text
    assert "Opened during test: &lt;b&gt;Lab" in page and "<b>Lab" not in page
    page = admin_client.get("/engagements?slug=lab-q4").text
    assert f'/findings/{during["id"]}"' in page and f'/findings/{outside["id"]}"' not in page
    assert admin_client.get("/engagements?slug=nope").status_code == 404


def test_the_scope_export_starts_a_file_but_authorises_nothing(conn, admin_client):
    scanner = make_sensor(conn)
    add(conn, scanner, "scan.run", "info", "192.168.1.0/24", "run", {
        "check": "discovery", "target": "192.168.1.0/24", "ports": "top-100", "started_at": "2026-12-11T00:00:00Z",
        "ended_at": "2026-12-11T00:01:00Z", "result_count": 1})
    add(conn, scanner, "scan.host", "info", "192.168.1.10", "host up", {"mac": "", "raw_services": ""})
    r = admin_client.get("/engagements/scope.json")
    seed = r.json()
    assert seed["targets"] == ["192.168.1.10"] and set(doc()) <= set(seed)
    assert seed["slug"] in r.headers["content-disposition"]
    with pytest.raises(ValueError, match="starts_at"):
        engagements.parse(r.content)
    seed.update(starts_at="2026-12-10T08:00:00Z", ends_at="")
    assert engagements.parse(json.dumps(seed).encode())["targets"] == ["192.168.1.10"]


HOSTILE = "x`\n# owned\n![a](https://evil.example/x) <img src=x> | [l](javascript:1) \u202eabc"


def test_the_appendix_holds_the_evidence_and_no_live_markup(conn, admin_client):
    sensor = make_sensor(conn)
    pk = add(conn, sensor, "ai.exposure", "high", "192.168.1.10:9090", "x",
             {"finding": "no-auth", "raw_banner": "``` # x"})
    # Ingest refuses control characters. The export must not depend on that.
    conn.execute("UPDATE events SET summary=? WHERE id=?", (HOSTILE, pk))
    findings.derive(conn)
    f = conn.execute("SELECT * FROM findings").fetchone()
    decisions.decide(conn, f["id"], "accepted", HOSTILE, "admin")
    response = admin_client.get(f"/findings/{f['id']}/appendix.md")
    text = response.text
    assert response.headers["content-type"].startswith("text/markdown")
    headings = [line for line in text.splitlines() if line.startswith("#")]
    assert headings[1:] == ["## Fix", "## Decision", "## Evidence"]
    assert "](https" not in text and "<img" not in text and "\u202e" not in text
    assert all(re.sub(r"\\.", "", line).count("`") % 2 == 0 for line in text.splitlines())
    # A reader can compute the hash again from the stored row.
    e = conn.execute("SELECT e.*, s.name AS sensor FROM events e JOIN sensors s ON s.id=e.sensor_pk "
                     "WHERE e.id=?", (pk,)).fetchone()
    raw = json.dumps({k: e[k] for k in appendix.HASHED}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert hashlib.sha256(raw.encode()).hexdigest() in text and e["event_id"] in text and "scanner-1" in text
    conn.execute("UPDATE events SET data='{}' WHERE id=?", (pk,))
    changed = conn.execute("SELECT e.*, s.name AS sensor FROM events e JOIN sensors s ON s.id=e.sensor_pk").fetchone()
    assert appendix.event_sha256(changed) not in text
    conn.rollback()
    assert admin_client.get("/findings/999/appendix.md").status_code == 404
    assert f"/findings/{f['id']}/appendix.md" in admin_client.get(f"/findings/{f['id']}").text


def test_the_appendix_says_when_evidence_is_gone(conn):
    f = expose(conn, "192.168.1.10:9090", "2026-12-11T00:00:00Z")
    conn.execute("DELETE FROM events")
    conn.commit()
    text = appendix.markdown(conn, f["id"])
    assert "1 older event passed the retention window" in text and "Decision: none" in text


def test_the_export_script_reads_only(conn):
    f = expose(conn, "192.168.1.10:9090", "2026-12-11T00:00:00Z")

    def run(*args):
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "export_finding.py"), *args,
                               "--db", str(config.DB_PATH)], capture_output=True, text=True, timeout=60)

    done = run(str(f["id"]))
    assert done.returncode == 0 and done.stdout.startswith(f"# Finding {f['id']}:"), done.stderr
    missing = run("999")
    assert missing.returncode == 2 and "no such finding" in missing.stderr
