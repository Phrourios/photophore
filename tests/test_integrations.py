"""Integrations: Repograph (read-only store, observed inventory) and ExploitGraph (inputs, run, matches)."""
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from app import db as dbmod
from app import integrations as integ
from app import sef
from app import platform_store as store
from app.integrations import exploitgraph as eg
from app.integrations import repograph as rg
from tests.conftest import csrf_of
from tests.helpers import make_user

EG_SRC = Path(os.environ.get(
    "PHOTOPHORE_TEST_EXPLOITGRAPH_SRC",
    str(Path.home() / "Work" / "phrourios" / "security" / "ExploitGraph"),
))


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
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())  # an old list is not compared
    o.execute("INSERT INTO runs VALUES (?, ?, ?, ?)", (run, now, now, len(targets)))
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

def test_repograph_status_and_sync(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(22, "ssh", "OpenSSH", "9.6p1")], "192.168.1.99": [(80, "http", "nginx", "1.24.0")]})
    d = repograph_store(tmp_path, {"192.168.1.20": ("workstation", "open"), "192.168.1.30": ("nas", "filtered")},
                        vulns=[("vulnerability:osv:GHSA-xxxx", "<b>bad</b> advisory")])
    graph_hash = hashlib.sha256((d / "graph.db").read_bytes()).hexdigest()
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(d))

    st = rg.status(conn, integ.settings_for(conn, "repograph"))
    assert st["available"] and st["graph"]["advisories"] == 1 and st["observations"] == {
        "run": st["observations"]["run"], "targets": 2, "up": 1, "source": "local", "note": ""}

    out = integ.run(conn, "repograph")
    assert out["status"] == "ok" and out["events"] == 3
    assert kinds(conn, "integ-repograph") == [
        ("asset.down", "low", "192.168.1.30"),
        ("asset.unlisted", "low", "192.168.1.99"),
        ("vuln.match", "medium", "vulnerability:osv:GHSA-xxxx")]
    assert hashlib.sha256((d / "graph.db").read_bytes()).hexdigest() == graph_hash  # read only
    # the run derives findings at once (soak 2026-12-15: they waited for the next sensor batch)
    assert conn.execute("SELECT COUNT(*) FROM findings WHERE kind='vuln.match' "
                        "AND target='vulnerability:osv:GHSA-xxxx'").fetchone()[0] == 1

    inv_path = rg.export_path({})
    inv = json.loads(inv_path.read_text())
    assert inv["schema"] == "photophore.observed-inventory" and inv["schema_version"] == "1.0"
    assert [h["address"] for h in inv["hosts"]] == ["192.168.1.20", "192.168.1.99"]
    first = inv_path.read_bytes()

    # second sync: nothing new, same bytes
    assert integ.run(conn, "repograph")["events"] == 0
    assert inv_path.read_bytes() == first

    # the NAS comes back
    repograph_store(tmp_path, {"192.168.1.20": ("workstation", "open"), "192.168.1.30": ("nas", "closed")},
                    vulns=[("vulnerability:osv:GHSA-xxxx", "x")])
    integ.run(conn, "repograph")
    assert kinds(conn, "integ-repograph")[-1] == ("asset.down", "info", "192.168.1.30")


def test_repograph_missing_store_is_reported_not_raised(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(tmp_path / "nope"))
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

# A map-products answer as ExploitGraph's product-map pack gives it (exploitgraph
# tests/test_products.py pins the pack). The hub holds no table of its own.
MAPPING = {
    "schema": "exploitgraph.product-mapping", "schema_version": "1.0",
    "pack": {"name": "product-map", "version": "2026.12.14", "sha256": "ab" * 32},
    "items": [
        {"product": "Golang net/http server", "version": "", "package": None, "reason": "no entry in the product map"},
        {"product": "OpenSSH", "version": "9.6p1", "package": {"name": "openssh", "version": "9.6p1"}},
        {"product": "ollama", "version": "0.12.6", "package": {
            "name": "github.com/ollama/ollama", "version": "0.12.6", "ecosystem": "Go",
            "purl": "pkg:golang/github.com/ollama/ollama@0.12.6"}},
    ],
    "unmapped": ["Golang net/http server"],
}


def with_map(runner=None, mapping=MAPPING):
    """A fake runner that answers map-products and hands every other call to RUNNER."""
    def run(args, **kw):
        if "map-products" in args:
            assert "shell" not in kw
            return subprocess.CompletedProcess(args, 0, json.dumps(mapping), "")
        return runner(args, **kw)
    return run


def test_hub_holds_no_product_table(client):
    for name in ("PRODUCT_TO_PACKAGE", "PACKAGE_ECOSYSTEM", "package_for", "clean_version"):
        assert not hasattr(eg, name), name
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6"), (22, "ssh", "OpenSSH", "9.6p1"),
                                 (8080, "http", "", "")]})
    assert eg.observed_products(conn) == {"products": [
        {"product": "OpenSSH", "version": "9.6p1"}, {"product": "ollama", "version": "0.12.6"}]}


def test_build_inputs(client):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6"), (22, "ssh", "OpenSSH", "9.6p1"),
                                 (8080, "http", "Golang net/http server", "")]})
    pkgs, svcs, unmapped = eg.build_inputs(conn, MAPPING)
    assert pkgs == {"packages": [
        {"name": "github.com/ollama/ollama", "version": "0.12.6", "ecosystem": "Go",
         "purl": "pkg:golang/github.com/ollama/ollama@0.12.6"},
        {"name": "openssh", "version": "9.6p1"},
    ]}
    entry = {s["entry_points"][0]: s["packages"] for s in svcs["services"]}
    assert entry["http://192.168.1.20:11434"] == ["pkg:golang/github.com/ollama/ollama@0.12.6"]
    assert entry["http://192.168.1.20:8080"] == [] and unmapped == ["Golang net/http server"]
    # without a mapping every service is still listed, with no packages
    pkgs, svcs, _ = eg.build_inputs(conn)
    assert pkgs == {"packages": []} and len(svcs["services"]) == 3


def test_old_exploitgraph_without_map_products_is_named(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')

    def old(args, **kw):
        return subprocess.CompletedProcess(args, 2, "", "exploit-graph: error: argument command: invalid choice: 'map-products'")

    out = eg.sync(conn, {"osv_path": str(osv), "command": "exploit-graph"}, runner=old)
    assert out["_status"] == "inputs-only" and "0.3.0" in out["reason"]
    assert (eg.out_dir({}) / "observed-products.json").is_file()


def test_sync_records_the_product_map_pack(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')

    def assess(args, **kw):
        return subprocess.CompletedProcess(args, 0, json.dumps({"counts": {}, "findings": []}), "")

    out = eg.sync(conn, {"osv_path": str(osv), "command": "exploit-graph"}, runner=with_map(assess))
    assert out["product_map"] == {"version": "2026.12.14", "sha256": "ab" * 32}


def test_inputs_only_without_tool_or_feed(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    monkeypatch.setattr(eg, "command", lambda cfg: None)
    out = integ.run(conn, "exploitgraph")
    assert out["status"] == "inputs-only" and (eg.out_dir({}) / "services.json").is_file()


def test_fake_runner_matches_become_events(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')
    cfg = {"osv_path": str(osv), "command": "exploit-graph"}
    seen = {}

    def runner(args, **kw):
        seen["args"], seen["kw"] = args, kw
        result = {"counts": {"reachable": 1}, "findings": [
            {"classification": "reachable", "severity": "high", "vuln_id": "GHSA-ollama-1",
             "package": "github.com/ollama/ollama", "installed_version": "0.12.6",
             "summary": "<script>x</script>", "entry_points": ["http://192.168.1.20:11434"], "confidence": 0.4},
            {"classification": "unknown", "vuln_id": "GHSA-2", "package": "p"}]}
        return subprocess.CompletedProcess(args, 0, json.dumps(result), "")

    out = eg.sync(conn, cfg, runner=with_map(runner))
    assert seen["args"][:2] == ["exploit-graph", "assess"] and "shell" not in seen["kw"]
    assert out["events"] == 1
    store.record_integration_run(conn, "exploitgraph", store.now_iso(), "ok", out)
    ev = kinds(conn, "integ-exploitgraph")
    assert ev == [("vuln.match", "high", "http://192.168.1.20:11434")]
    out2 = eg.sync(conn, cfg, runner=with_map(runner))
    assert out2["events"] == 0  # same match is not raised twice
    old = time.time() - 3 * 86400
    conn.execute("UPDATE sensors SET last_seen=? WHERE name='integ-exploitgraph'", (old,))
    conn.commit()
    store.record_integration_run(conn, "exploitgraph", store.now_iso(), "ok", out2)
    row = conn.execute("SELECT last_seen FROM sensors WHERE name='integ-exploitgraph'").fetchone()
    assert row["last_seen"] > old + 2 * 86400
    assert {s["name"]: s["up"] for s in store.sensor_status(conn)}["integ-exploitgraph"] is True


def test_a_match_from_an_older_hub_gets_its_cve_once(client, tmp_path):
    from app import findings

    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')
    cfg = {"osv_path": str(osv), "command": "exploit-graph"}

    def runner(args, **kw):
        return subprocess.CompletedProcess(args, 0, json.dumps({"counts": {}, "findings": [
            {"classification": "reachable", "severity": "medium", "vuln_id": "GO-1", "summary": "x",
             "package": "github.com/ollama/ollama", "installed_version": "0.12.6",
             "entry_points": ["http://192.168.1.20:11434"]}]}), "")

    def run():
        out = eg.sync(conn, cfg, runner=with_map(runner))
        store.record_integration_run(conn, "exploitgraph", store.now_iso(), "ok", out)
        findings.derive(conn)
        return out["events"]

    assert (run(), run()) == (1, 0)
    osv.write_text(json.dumps({"vulns": [{"id": "GO-1", "aliases": ["CVE-2024-0001"], "affected": []}]}))
    assert (run(), run()) == (1, 0)
    key = conn.execute("SELECT key FROM findings").fetchone()["key"]
    assert findings.members_of(conn, [key])[key][0]["aliases"] == ["CVE-2024-0001"]
    # Another host with the same advisory and no aliases of its own.
    conn.execute("INSERT INTO finding_members SELECT 'other', member, severity, '{}', event_id, first_seen, last_seen "
                 "FROM finding_members")
    assert findings.members_of(conn, ["other"])["other"][0]["aliases"] == ["CVE-2024-0001"]
    assert findings._member_rows(conn, "other")[0]["detail"]["aliases"] == ["CVE-2024-0001"]


def test_match_trace_is_copied_into_the_event_and_clipped(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')
    cfg = {"osv_path": str(osv), "command": "exploit-graph"}
    trace = {
        "observed": {"name": "github.com/ollama/ollama", "version": "0.12.6", "ecosystem": "Go",
                     "purl": "x" * 5000},
        "advisory": {"id": "GHSA-ollama-1"},
        "matching": {"method": "ecosystem", "fallback": False, "ecosystem_missing": False,
                     "missing_on": [], "entries": []},
        "comparisons": [{
            "package": "github.com/ollama/ollama", "ecosystem": "Go", "purl": None,
            "listed_versions": {"count": 0, "matched": False},
            "ranges": [{"type": "SEMVER", "result": "in-range", "steps": [
                {"event": "introduced", "bound": "0", "observed": "0.12.6", "comparison": "any version",
                 "evaluated": True, "result": True, "active": True},
                {"event": "fixed", "bound": "0.13.0", "observed": "0.12.6", "comparison": "observed >= bound",
                 "evaluated": True, "result": False, "active": True}]}],
            "verdict": "in-range", "reason": "r" * 5000,
        }],
        "verdict": "in-range", "reason": "r" * 5000, "comparator": "dotted-token",
        "pad": ["y" * 5000] * 200,
    }

    def runner(args, **kw):
        result = {"counts": {"reachable": 1}, "findings": [
            {"classification": "reachable", "severity": "high", "vuln_id": "GHSA-ollama-1",
             "package": "github.com/ollama/ollama", "installed_version": "0.12.6",
             "entry_points": ["http://192.168.1.20:11434"], "match_trace": trace}]}
        return subprocess.CompletedProcess(args, 0, json.dumps(result), "")

    out = eg.sync(conn, cfg, runner=with_map(runner))
    assert out["events"] == 1
    assert out["traces"] == {"present": 1, "missing": 0, "omitted": 0}
    assert "note" not in out
    row = conn.execute("SELECT data FROM events WHERE kind='vuln.match' ORDER BY id DESC LIMIT 1").fetchone()
    data = json.loads(row[0])
    copied = data["match_trace"]
    assert copied["observed"]["purl"] == "x" * eg.TRACE_TEXT
    assert copied["advisory"]["id"] == "GHSA-ollama-1"
    assert copied["verdict"] == "in-range"
    assert copied["comparisons"][0]["ranges"][0]["steps"][0]["event"] == "introduced"
    assert len(json.dumps(data, separators=(",", ":"), sort_keys=True).encode()) <= store.MAX_DATA_BYTES


def test_older_result_without_trace_still_raises_the_event(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')
    cfg = {"osv_path": str(osv), "command": "exploit-graph"}

    def runner(args, **kw):
        result = {"counts": {"reachable": 1}, "findings": [
            {"classification": "reachable", "severity": "high", "vuln_id": "GHSA-ollama-1",
             "package": "github.com/ollama/ollama", "installed_version": "0.12.6",
             "entry_points": ["http://192.168.1.20:11434"]}]}
        return subprocess.CompletedProcess(args, 0, json.dumps(result), "")

    out = eg.sync(conn, cfg, runner=with_map(runner))
    assert out["events"] == 1
    assert out["traces"] == {"present": 0, "missing": 1, "omitted": 0}
    assert "older ExploitGraph" in out["note"]
    row = conn.execute("SELECT data FROM events WHERE kind='vuln.match' ORDER BY id DESC LIMIT 1").fetchone()
    assert "match_trace" not in json.loads(row[0])


def test_reach_document_adds_code_evidence(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')
    reach = tmp_path / "reach.json"
    reach.write_text(json.dumps({
        "schema": "phrour-repograph.reach", "schema_version": "1.0",
        "coverage": {"ecosystems": ["Go"]}, "packages": [], "starts": [],
    }))
    cfg = {"osv_path": str(osv), "command": "exploit-graph", "reach_path": str(reach)}
    seen = {}

    def runner(args, **kw):
        seen["args"] = args
        result = {"counts": {"reachable": 1, "code_evidence": {"called-from-endpoint": 1}},
                  "findings": [{"classification": "reachable", "severity": "high",
                                "vuln_id": "GHSA-ollama-1", "package": "github.com/ollama/ollama",
                                "installed_version": "0.12.6",
                                "entry_points": ["http://192.168.1.20:11434"],
                                "code_evidence": {"level": "called-from-endpoint"}}]}
        return subprocess.CompletedProcess(args, 0, json.dumps(result), "")

    out = eg.sync(conn, cfg, runner=with_map(runner))
    assert "--repograph" in seen["args"] and str(reach) in seen["args"]
    assert out["reach"] is True
    assert out["counts"]["code_evidence"]["called-from-endpoint"] == 1
    row = conn.execute("SELECT data FROM events WHERE kind='vuln.match' ORDER BY id DESC LIMIT 1").fetchone()
    assert json.loads(row[0])["code_evidence"] == "called-from-endpoint"


def test_status_reports_the_reach_document(client, tmp_path):
    conn = dbmod.get_conn()
    reach = tmp_path / "reach.json"
    reach.write_text("{}")
    status = eg.status(conn, {"reach_path": str(reach)})
    assert status["reach_present"] is True and status["reach_path"] == str(reach)
    assert eg.status(conn, {})["reach_present"] is False


@pytest.mark.skipif(not (EG_SRC / "src" / "exploitgraph").is_dir(), reason="ExploitGraph source not present")
def test_real_exploitgraph_run(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text(json.dumps({"vulns": [{
        "id": "TEST-OLLAMA-0001", "summary": "test advisory",
        "affected": [{"package": {"ecosystem": "Go", "name": "github.com/ollama/ollama"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.13.0"}]}]}]}]}))
    cmd = f"env PYTHONPATH={EG_SRC / 'src'} {sys.executable} -m exploitgraph"
    monkeypatch.setenv("PHOTOPHORE_EXPLOITGRAPH_OSV_PATH", str(osv))
    monkeypatch.setenv("PHOTOPHORE_EXPLOITGRAPH_COMMAND", cmd)
    out = integ.run(conn, "exploitgraph")
    assert out["status"] == "ok", out
    assert out["counts"]["reachable"] == 1
    assert kinds(conn, "integ-exploitgraph")[0][0] == "vuln.match"
    record = json.loads((eg.out_dir({}) / "assess.sef.json").read_text())
    assert record  # SEF 1.0 record written


# ------------------------------------------------------------------ page

def test_page_is_admin_only_and_files_are_whitelisted(admin_client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(tmp_path / "none"))
    page = admin_client.get("/integrations")
    assert page.status_code == 200 and "PhrourRepograph" in page.text and "ExploitGraph" in page.text
    assert "integration.v1" in page.text and "in-process" in page.text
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


def test_update_osv_goes_through_the_ledger(client, tmp_path):
    import httpx

    conn = dbmod.get_conn()
    admin = make_user(conn, "boss", "boss password 12", is_admin=1)
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6"), (22, "ssh", "OpenSSH", "9.6p1")]})
    sent = []

    def handler(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"vulns": [{"id": "GO-2026-0001", "affected": []}]})

    def factory(**kw):
        return httpx.Client(transport=httpx.MockTransport(handler), **kw)

    cfg = {"osv_path": "", "command": "exploit-graph"}
    out = eg.update_osv(conn, cfg, admin["id"], client_factory=factory, runner=with_map())
    assert out["queried"] == 1 and out["vulns"] == 1 and out["skipped"] == ["openssh"]
    assert sent == [{"version": "0.12.6", "package": {"name": "github.com/ollama/ollama", "ecosystem": "Go"}}]
    assert "192.168.1" not in json.dumps(sent)  # no addresses leave
    row = conn.execute("SELECT host, method, status FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert tuple(row) == ("api.osv.dev", "POST", "ok")
    assert json.loads(Path(out["path"]).read_text())["vulns"][0]["id"] == "GO-2026-0001"
    assert out["path"] == str(eg.osv_default({}))



def test_web_settings_cannot_name_files_or_commands(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    csrf = csrf_of(admin_client)
    admin_client.post("/integrations/exploitgraph/settings", data={"csrf": csrf, "command": "touch /tmp/pwned"})
    admin_client.post("/integrations/repograph/settings",
                      data={"csrf": csrf, "store_dir": "/etc", "export_path": "/home/x/data/photophore.db"})
    assert integ.settings_for(conn, "exploitgraph")["command"] == ""
    assert integ.settings_for(conn, "repograph")["store_dir"].endswith("phrour-repograph/store")
    assert conn.execute("SELECT COUNT(*) FROM settings WHERE key LIKE 'integ.%.command' OR key LIKE 'integ.%.store_dir'").fetchone()[0] == 0
    r = admin_client.post("/integrations/repograph/settings", data={"csrf": csrf, "ui_url": "javascript:alert(1)"})
    assert r.status_code == 400
    assert admin_client.post("/integrations/repograph/settings", data={"csrf": csrf, "ui_url": "https://graph.example"}, follow_redirects=False).status_code == 303


def test_sqlite_uri_cannot_be_bent(tmp_path):
    odd = tmp_path / "st#x?mode=rw"
    odd.mkdir()
    sqlite3.connect(odd / "graph.db").execute("CREATE TABLE t (x)").connection.commit()
    with rg._ro(odd / "graph.db") as c:
        assert c.execute("SELECT name FROM sqlite_master").fetchone()[0] == "t"
        with pytest.raises(sqlite3.OperationalError):
            c.execute("CREATE TABLE y (x)")  # opened read only


# ------------------------------------------------------------------ pair features

def test_pairs_are_active_only_on_evidence():
    from app.integrations import pairs

    rg_st = {"available": True, "export_present": True}
    eg_st = {"available": True, "osv_present": True, "reach_present": True, "record_present": True,
             "evidence_chain": 3, "record_sha256": "ab" * 32}
    rg_run = {"status": "ok", "summary": {"export": {"hosts": 59}, "observations": {"targets": 34}}}
    eg_run = {"status": "ok", "summary": {
        "matches": ["a", "b"], "reach": True,
        "counts": {"code_evidence": {"called-from-endpoint": 2, "not-covered": 1}}}}
    out = pairs.evaluate(rg_st, eg_st, rg_run, eg_run)
    assert [e["id"] for e in out] == ["photophore+repograph", "photophore+exploitgraph",
                                      "repograph+exploitgraph", "all-three"]
    assert all(e["state"] == "active" for e in out)
    assert [e["number"] for e in out] == [34, 2, 2, 3]
    assert out[2]["next_step"] == ("2 of 2 have a code path from an endpoint. 1 advisory was not checked "
                                   "against code: the reach document does not cover their language.")
    assert out[0]["feature"] == "Observed inventory and asset drift"
    assert out[3]["feature"] == "Evidence chain"


def test_pairs_report_what_is_missing():
    from app.integrations import pairs

    out = pairs.evaluate({"available": False}, {"available": False}, None, None)
    assert all(e["state"] == "missing" for e in out)
    assert "PHOTOPHORE_REPOGRAPH_STORE_DIR" in out[0]["next_step"]
    assert "PHOTOPHORE_EXPLOITGRAPH_COMMAND" in out[1]["next_step"]

    eg_st = {"available": True, "osv_present": True, "reach_present": False, "record_present": False}
    out = pairs.evaluate({"available": True, "export_present": False}, eg_st,
                         None, {"status": "ok", "summary": {"matches": ["x"]}})
    assert out[0]["state"] == "ready"  # store is there, no export yet
    assert out[2]["state"] == "missing" and "PHOTOPHORE_EXPLOITGRAPH_REACH_PATH" in out[2]["next_step"]
    assert out[3]["state"] == "ready"


def test_not_covered_is_never_shown_as_a_clean_result():
    from app.integrations import pairs

    eg_st = {"available": True, "osv_present": True, "reach_present": True, "record_present": True,
             "evidence_chain": 0, "record_sha256": "cd" * 32}
    eg_run = {"status": "ok", "summary": {
        "matches": ["a"], "reach": True, "counts": {"code_evidence": {"not-covered": 13}},
        "reach_source": {"kind": "fleet", "repo": "site-1", "not_used": 36}}}
    out = pairs.evaluate({"available": True, "export_present": True}, eg_st, None, eg_run)
    assert out[1]["state"] == "active"
    # The hub said "found no code path" for 13 advisories nobody had checked.
    assert out[2]["state"] == "ready" and out[2]["number"] == 0
    assert "no code path" not in out[2]["next_step"]
    assert "13 advisories were not checked" in out[2]["next_step"]
    assert "from site-1; 36 other documents were not read" in out[2]["next_step"]
    assert out[3]["state"] == "ready"  # no event carries the chain yet

    # Checked, and no path from an endpoint: that is a result.
    eg_run["summary"]["counts"] = {"code_evidence": {"installed-not-imported": 2, "test-only": 1}}
    out = pairs.evaluate({"available": True, "export_present": True}, eg_st, None, eg_run)
    assert out[2]["state"] == "active" and out[2]["number"] == 3
    assert out[2]["next_step"] == "Repograph checked 3 and found no code path from an endpoint."

    # Reach file present but no levels returned: the pair did not produce evidence.
    eg_run["summary"]["counts"] = {}
    out = pairs.evaluate({"available": True, "export_present": True}, eg_st, None, eg_run)
    assert out[2]["state"] == "ready" and out[2]["number"] == 0


# ------------------------------------------------------------------ evidence chain

def test_evidence_chain_event_carries_code_evidence_and_record_hash(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')
    reach = tmp_path / "reach.json"
    reach.write_text("{}")
    cfg = {"osv_path": str(osv), "command": "exploit-graph", "reach_path": str(reach)}
    record_body = '{\n  "version": "1.0",\n  "schema": "sef"\n}\n'

    def runner(args, **kw):
        Path(args[args.index("--record") + 1]).write_text(record_body)
        result = {"counts": {"code_evidence": {"called-from-endpoint": 1}}, "findings": [
            {"classification": "reachable", "severity": "high", "vuln_id": "GHSA-1",
             "package": "github.com/ollama/ollama", "installed_version": "0.12.6",
             "entry_points": ["http://192.168.1.20:11434"],
             "code_evidence": {"level": "called-from-endpoint"}},
            {"classification": "reachable", "severity": "low", "vuln_id": "GHSA-2",
             "package": "github.com/ollama/ollama", "installed_version": "0.12.6",
             "entry_points": ["http://192.168.1.20:11434"],
             "code_evidence": {"level": "not-covered"}}]}
        return subprocess.CompletedProcess(args, 0, json.dumps(result), "")

    out = eg.sync(conn, cfg, runner=with_map(runner))
    assert out["evidence_chain"] == 1  # not-covered carries no code evidence
    assert out["record_sha256"] == sef.record_sha256(json.loads(record_body))
    rows = [json.loads(r[0]) for r in conn.execute(
        "SELECT data FROM events WHERE kind='vuln.match' ORDER BY id")]
    by_vuln = {r["raw_vuln_id"]: r for r in rows}
    assert by_vuln["GHSA-1"]["classification"] == "reachable"
    assert by_vuln["GHSA-1"]["code_evidence"] == "called-from-endpoint"
    assert by_vuln["GHSA-1"]["record_sha256"] == out["record_sha256"]
    st = eg.status(conn, cfg)
    assert by_vuln["GHSA-2"]["code_evidence"] == "not-covered"
    assert st["record_present"] is True and st["evidence_chain"] == 1


def test_asset_unlisted_for_a_host_missing_from_the_ping_map(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(22, "ssh", "OpenSSH", "9.6p1")],
                "192.168.1.99": [(80, "http", "nginx", "1.24.0")]})
    d = repograph_store(tmp_path, {"192.168.1.20": ("workstation", "open")})
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(d))
    out = integ.run(conn, "repograph")
    assert out["unlisted"] == ["192.168.1.99"]
    row = conn.execute("SELECT target, data FROM events WHERE kind='asset.unlisted'").fetchone()
    assert row["target"] == "192.168.1.99"
    assert json.loads(row["data"]) == {"source": "scanner"}


def test_page_shows_the_four_pair_features(admin_client, tmp_path, monkeypatch):
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(tmp_path / "none"))
    page = admin_client.get("/integrations")
    assert page.status_code == 200
    assert "Pair features" in page.text
    for feature in ("Observed inventory and asset drift", "Network advisory matching",
                    "Code evidence on advisories", "Evidence chain"):
        assert feature in page.text
    assert "PHOTOPHORE_REPOGRAPH_STORE_DIR" in page.text
