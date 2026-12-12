"""Integrations: Repograph (read-only store, observed inventory) and ExploitGraph (inputs, run, matches)."""
import hashlib
import json
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from app import db as dbmod
from app import integrations as integ
from app import platform_store as store
from app.integrations import exploitgraph as eg
from app.integrations import repograph as rg
from tests.conftest import csrf_of
from tests.helpers import make_user

EG_SRC = Path.home() / "Work" / "phrourios" / "security" / "ExploitGraph"


def scan(conn, hosts: dict, sensor="scanner-1"):
    """Register a scanner (once) and store one discovery run plus scan.host events."""
    if store.active_sensor(conn, sensor) is None:
        store.register_sensor(conn, sensor, "scanner", "", ["192.168.1.15"], 86400)
    s = store.active_sensor(conn, sensor)

    def ev(kind, target, summary, data):
        return {"v": 1, "sensor_id": sensor, "event_id": str(uuid.uuid4()), "ts": "2026-12-12T16:00:00Z",
                "kind": kind, "severity": "info", "target": target, "summary": summary, "data": data}

    batch = [ev("scan.run", "192.168.1.0/24", "discovery", {
        "target": "192.168.1.0/24", "ports": "top", "check": "discovery", "started_at": "2026-12-12T15:00:00Z",
        "ended_at": "2026-12-12T15:05:00Z", "result_count": len(hosts)})]
    for ip, ports in hosts.items():
        lines = "\n".join("\t".join(str(x) for x in p) for p in ports)
        ai = [p[0] for p in ports if p[2] in ("ollama", "llama-swap", "open-webui")]
        batch.append(ev("scan.host", ip, "host up", {"mac": "", "vendor": "", "ports": [p[0] for p in ports],
                                                    "ai_ports": ai, "raw_services": lines}))
    assert store.ingest_batch(conn, s, batch)["rejected"] == []


def repograph_store(tmp: Path, targets: dict, vulns=()) -> Path:
    d = tmp / "rg"
    d.mkdir(exist_ok=True)
    g = sqlite3.connect(d / "graph.db")
    g.executescript("""
      CREATE TABLE IF NOT EXISTS nodes (key TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
        repo TEXT NOT NULL DEFAULT '', path TEXT, line INTEGER, attrs TEXT NOT NULL DEFAULT '{}');
      CREATE TABLE IF NOT EXISTS edges (src TEXT, dst TEXT, kind TEXT, provenance TEXT);
      DELETE FROM nodes;""")
    g.execute("INSERT INTO nodes (key, kind, name) VALUES ('repository:home', 'repository', 'home')")
    for key, name in vulns:
        g.execute("INSERT INTO nodes (key, kind, name) VALUES (?, 'vulnerability', ?)", (key, name))
    g.commit()
    g.close()
    o = sqlite3.connect(d / "observations.db")
    o.executescript("""
      CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, started TEXT NOT NULL, finished TEXT, targets INTEGER);
      CREATE TABLE IF NOT EXISTS observations (run_id INTEGER, target TEXT, name TEXT, node TEXT, address TEXT,
        port INTEGER, protocol TEXT DEFAULT 'tcp', state TEXT, latency_ms REAL, detail TEXT, observed_at TEXT);""")
    run = (o.execute("SELECT COALESCE(MAX(id), 0) FROM runs").fetchone()[0]) + 1
    o.execute("INSERT INTO runs VALUES (?, '2026-12-12T17:00:00Z', '2026-12-12T17:00:01Z', ?)", (run, len(targets)))
    for addr, (name, state) in targets.items():
        o.execute("INSERT INTO observations (run_id, target, name, address, port, state, observed_at) "
                  "VALUES (?,?,?,?,22,?,'x')", (run, addr, name, addr, state))
    o.commit()
    o.close()
    return d


def kinds(conn, sensor):
    return [(r[0], r[1], r[2]) for r in conn.execute(
        "SELECT e.kind, e.severity, e.target FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        "WHERE s.name=? ORDER BY e.id", (sensor,))]


# ------------------------------------------------------------------ inventory

def test_current_inventory_parses_raw_services_strictly(client):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(22, "ssh", "OpenSSH", "9.6p1 Ubuntu"), (9090, "http", "llama-swap", "v257")],
                "192.168.1.5": [(80, "http", "nginx", "1.24.0")]})
    conn.execute("UPDATE events SET data=json_set(data, '$.raw_services', 'garbage\nno tabs\n'||json_extract(data,'$.raw_services')) WHERE kind='scan.host'")
    inv = store.current_inventory(conn)
    assert [h["address"] for h in inv] == ["192.168.1.5", "192.168.1.20"]
    assert inv[1]["ports"][1] == {"port": 9090, "service": "http", "product": "llama-swap", "version": "v257"}
    assert inv[1]["ai_ports"] == [9090] and len(inv[1]["ports"]) == 2


def test_inventory_follows_the_latest_run(client):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.5": [(80, "http", "nginx", "1.24.0")], "192.168.1.6": []})
    scan(conn, {"192.168.1.5": [(80, "http", "nginx", "1.25.0")]})
    inv = store.current_inventory(conn)
    assert [h["address"] for h in inv] == ["192.168.1.5"] and inv[0]["ports"][0]["version"] == "1.25.0"


# ------------------------------------------------------------------ repograph

def test_repograph_status_and_sync(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(22, "ssh", "OpenSSH", "9.6p1")], "192.168.1.99": [(80, "http", "nginx", "1.24.0")]})
    d = repograph_store(tmp_path, {"192.168.1.20": ("workstation", "open"), "192.168.1.30": ("nas", "filtered")},
                        vulns=[("vulnerability:osv:GHSA-xxxx", "<b>bad</b> advisory")])
    graph_hash = hashlib.sha256((d / "graph.db").read_bytes()).hexdigest()
    integ.save_settings(conn, "repograph", {"store_dir": str(d), "ui_url": "", "export_path": str(tmp_path / "inv.json")})

    st = rg.status(conn, integ.settings_for(conn, "repograph"))
    assert st["available"] and st["graph"]["advisories"] == 1 and st["observations"] == {
        "run": st["observations"]["run"], "targets": 2, "up": 1}

    out = integ.run(conn, "repograph")
    assert out["status"] == "ok" and out["events"] == 3
    assert kinds(conn, "integ-repograph") == [
        ("asset.down", "low", "192.168.1.30"),
        ("asset.unlisted", "low", "192.168.1.99"),
        ("vuln.match", "medium", "vulnerability:osv:GHSA-xxxx")]
    assert hashlib.sha256((d / "graph.db").read_bytes()).hexdigest() == graph_hash  # read only

    inv = json.loads((tmp_path / "inv.json").read_text())
    assert inv["schema"] == "photophore.observed-inventory" and inv["schema_version"] == "1.0"
    assert [h["address"] for h in inv["hosts"]] == ["192.168.1.20", "192.168.1.99"]
    first = (tmp_path / "inv.json").read_bytes()

    # second sync: nothing new, same bytes
    assert integ.run(conn, "repograph")["events"] == 0
    assert (tmp_path / "inv.json").read_bytes() == first

    # the NAS comes back
    repograph_store(tmp_path, {"192.168.1.20": ("workstation", "open"), "192.168.1.30": ("nas", "closed")},
                    vulns=[("vulnerability:osv:GHSA-xxxx", "x")])
    integ.run(conn, "repograph")
    assert kinds(conn, "integ-repograph")[-1] == ("asset.down", "info", "192.168.1.30")


def test_repograph_missing_store_is_reported_not_raised(client, tmp_path):
    conn = dbmod.get_conn()
    integ.save_settings(conn, "repograph", {"store_dir": str(tmp_path / "nope")})
    assert integ.run(conn, "repograph")["status"] == "unavailable"


def test_integration_rows_cannot_ingest_and_kinds_are_hub_only(client):
    conn = dbmod.get_conn()
    store.integration_sensor(conn, "repograph")
    assert store.active_sensor(conn, "integ-repograph") is None  # keyless: the ingest app refuses it
    store.register_sensor(conn, "scanner-1", "scanner", "", ["192.168.1.15"], 900)
    s = store.active_sensor(conn, "scanner-1")
    bad = {"v": 1, "sensor_id": "scanner-1", "event_id": str(uuid.uuid4()), "ts": "2026-12-12T16:00:00Z",
           "kind": "vuln.match", "severity": "high", "target": "x", "summary": "x", "data": {}}
    assert store.ingest_batch(conn, s, [bad])["rejected"][0]["reason"] == "unknown kind"


# ------------------------------------------------------------------ exploitgraph

def test_mapping_and_versions():
    assert eg.package_for("ollama") == "github.com/ollama/ollama"
    assert eg.package_for("OpenSSH") == "openssh"
    assert eg.package_for("nginx 1.24") == "nginx"
    assert eg.package_for("Golang net/http server") is None
    assert eg.clean_version("9.6p1 Ubuntu 3ubuntu13.5") == "9.6p1"
    assert eg.clean_version("v257") == "257"
    assert eg.clean_version("") is None and eg.clean_version("unknown") is None


def test_build_inputs(client):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6"), (22, "ssh", "OpenSSH", "9.6p1"),
                                 (8080, "http", "Golang net/http server", "")]})
    pkgs, svcs, unmapped = eg.build_inputs(conn)
    assert pkgs == {"packages": [{"name": "github.com/ollama/ollama", "version": "0.12.6"},
                                 {"name": "openssh", "version": "9.6p1"}]}
    entry = {s["entry_points"][0]: s["packages"] for s in svcs["services"]}
    assert entry["http://192.168.1.20:11434"] == ["github.com/ollama/ollama"]
    assert entry["http://192.168.1.20:8080"] == [] and unmapped == ["Golang net/http server"]


def test_inputs_only_without_tool_or_feed(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    monkeypatch.setattr(eg, "command", lambda cfg: None)
    integ.save_settings(conn, "exploitgraph", {"out_dir": str(tmp_path / "eg")})
    out = integ.run(conn, "exploitgraph")
    assert out["status"] == "inputs-only" and (tmp_path / "eg" / "services.json").is_file()


def test_fake_runner_matches_become_events(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')
    cfg = {"osv_path": str(osv), "command": "exploit-graph", "out_dir": str(tmp_path / "eg")}
    seen = {}

    def runner(args, **kw):
        seen["args"], seen["kw"] = args, kw
        result = {"counts": {"reachable": 1}, "findings": [
            {"classification": "reachable", "severity": "high", "vuln_id": "GHSA-ollama-1",
             "package": "github.com/ollama/ollama", "installed_version": "0.12.6",
             "summary": "<script>x</script>", "entry_points": ["http://192.168.1.20:11434"], "confidence": 0.4},
            {"classification": "unknown", "vuln_id": "GHSA-2", "package": "p"}]}
        return subprocess.CompletedProcess(args, 0, json.dumps(result), "")

    out = eg.sync(conn, cfg, runner=runner)
    assert seen["args"][:2] == ["exploit-graph", "assess"] and "shell" not in seen["kw"]
    assert out["events"] == 1
    store.record_integration_run(conn, "exploitgraph", store.now_iso(), "ok", out)
    ev = kinds(conn, "integ-exploitgraph")
    assert ev == [("vuln.match", "high", "http://192.168.1.20:11434")]
    assert eg.sync(conn, cfg, runner=runner)["events"] == 0  # same match is not raised twice


@pytest.mark.skipif(not (EG_SRC / "src" / "exploitgraph").is_dir(), reason="ExploitGraph source not present")
def test_real_exploitgraph_run(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text(json.dumps({"vulns": [{
        "id": "TEST-OLLAMA-0001", "summary": "test advisory",
        "affected": [{"package": {"ecosystem": "Go", "name": "github.com/ollama/ollama"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.13.0"}]}]}]}]}))
    cmd = f"env PYTHONPATH={EG_SRC / 'src'} {sys.executable} -m exploitgraph"
    integ.save_settings(conn, "exploitgraph", {"osv_path": str(osv), "command": cmd, "out_dir": str(tmp_path / "eg")})
    out = integ.run(conn, "exploitgraph")
    assert out["status"] == "ok", out
    assert out["counts"]["reachable"] == 1
    assert kinds(conn, "integ-exploitgraph")[0][0] == "vuln.match"
    record = json.loads((tmp_path / "eg" / "assess.sef.json").read_text())
    assert record  # SEF 1.0 record written


# ------------------------------------------------------------------ page

def test_page_is_admin_only_and_files_are_whitelisted(admin_client, tmp_path):
    conn = dbmod.get_conn()
    integ.save_settings(conn, "repograph", {"store_dir": str(tmp_path / "none"), "export_path": str(tmp_path / "inv.json")})
    page = admin_client.get("/integrations")
    assert page.status_code == 200 and "PhrourRepograph" in page.text and "ExploitGraph" in page.text
    csrf = csrf_of(admin_client)
    assert admin_client.post("/integrations/repograph/sync", data={"csrf": "bad"}).status_code == 403
    r = admin_client.post("/integrations/repograph/sync", data={"csrf": csrf})
    assert r.status_code == 200 and "unavailable" in r.text
    assert admin_client.get("/integrations/repograph/files/..%2f..%2fetc%2fpasswd").status_code == 404
    assert admin_client.get("/integrations/repograph/files/observed-inventory.json").status_code == 404  # not written
    assert admin_client.post("/integrations/nope/sync", data={"csrf": csrf}).status_code == 404

    make_user(conn, "member", "member password 1")
    admin_client.cookies.clear()
    admin_client.post("/login", data={"username": "member", "password": "member password 1"})
    assert admin_client.get("/integrations").status_code == 404
    assert admin_client.post("/integrations/repograph/sync", data={"csrf": csrf}).status_code == 404
