"""Repograph declared inventory: the hub reads one file, never graph.db, and reports port drift."""
import json
import sqlite3
from pathlib import Path

from app import db as dbmod
from app import integrations as integ
from app.integrations import manifest
from app.integrations import repograph as rg
from tests.test_integrations import kinds, repograph_store, scan


def declared_doc(bindings, *, version="1.0", repo="homelab"):
    return {
        "schema": "phrour-repograph.declared-inventory", "schema_version": version,
        "generator": {"name": "phrour-repograph", "version": "0.5.0", "ontology": "0.2"},
        "store": {"content_sha256": "ab" * 32, "method": "sha256 over Graph.export()"},
        "coverage": {"iac_read": ["docker-compose.yml and its variants"],
                     "iac_not_read": ["Ansible playbook or inventory"]},
        "limits": [],
        "counts": {"repositories": 1, "files": 9, "nodes": 40, "edges": 70, "dependencies": 3,
                   "endpoints": 2, "advisories": 1, "hosts": 0, "services": 2,
                   "declared_ports": 2, "declared_images": 1, "declared_bindings": len(bindings)},
        "repos": [{"repo": repo, "services": [], "ports": [], "images": [], "hosts": [],
                   "bindings": [{"address": a, "host_port": hp, "container_port": cp, "protocol": "tcp",
                                 "service": svc, "source": {"path": "compose.yaml", "line": line},
                                 "provenance": "parsed", "confidence": 1.0}
                                for a, hp, cp, svc, line in bindings]}],
    }


def write_declared(store_dir: Path, doc) -> Path:
    store_dir.mkdir(parents=True, exist_ok=True)
    path = store_dir / "declared-inventory.json"
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    return path


def test_declared_file_replaces_graph_db(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(22, "ssh", "OpenSSH", "9.6p1"), (8080, "http", "nginx", "1.27")],
                "192.168.1.99": [(3000, "http", "grafana", "11.0")]})
    d = tmp_path / "rg"
    write_declared(d, declared_doc([("0.0.0.0", 8080, 80, "web", 3),
                                    ("192.168.1.50", 9000, 9000, "minio", 9),
                                    ("127.0.0.1", 5432, 5432, "db", 14)]))
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(d))
    st = rg.status(conn, integ.settings_for(conn, "repograph"))
    assert st["available"] and st["source"] == "declared"
    assert st["graph"]["nodes"] == 40 and st["declared"]["bindings"] == 3

    out = integ.run(conn, "repograph")
    assert out["status"] == "ok" and out["source"] == "declared"
    assert out["undeclared_ports"] == ["192.168.1.20:22", "192.168.1.99:3000"]
    # the wildcard binding covers 8080; the 192.168.1.50 binding was never seen; loopback is not reported
    assert [(b["address"], b["port"]) for b in out["declared_not_seen"]] == [("192.168.1.50", 9000)]
    assert out["declared_not_seen"][0]["source"] == "compose.yaml:9"
    assert kinds(conn, "integ-repograph") == [("asset.unlisted", "low", "192.168.1.20:22"),
                                              ("asset.unlisted", "low", "192.168.1.99:3000")]
    row = conn.execute("SELECT data FROM events WHERE target='192.168.1.99:3000'").fetchone()
    assert json.loads(row["data"]) == {"source": "declared", "address": "192.168.1.99", "port": 3000,
                                       "service": "http", "product": "grafana"}

    # second sync: nothing new
    assert integ.run(conn, "repograph")["events"] == 0


def test_declared_wins_over_graph_db_and_drops_graph_advisories(client, tmp_path, monkeypatch):
    # ExploitGraph owns advisories; with the declared file the graph's copies are not re-raised.
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(8080, "http", "nginx", "1.27")]})
    d = repograph_store(tmp_path, {"192.168.1.20": ("workstation", "open")},
                        vulns=[("vulnerability:osv:GHSA-xxxx", "x")])
    write_declared(d, declared_doc([("0.0.0.0", 8080, 80, "web", 3)]))
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(d))
    opened = []
    real = sqlite3.connect
    monkeypatch.setattr(rg.sqlite3, "connect", lambda *a, **k: opened.append(str(a[0])) or real(*a, **k))
    out = integ.run(conn, "repograph")
    rg.status(conn, integ.settings_for(conn, "repograph"))
    assert not [p for p in opened if "graph.db" in p]  # the store is never opened
    assert [p for p in opened if "observations.db" in p]  # the frozen ping map still is
    assert out["source"] == "declared" and "advisories" not in out
    assert out["undeclared_total"] == 0 and out["declared_not_seen_total"] == 0
    assert all(k[0] != "vuln.match" for k in kinds(conn, "integ-repograph"))


def test_no_bindings_turns_port_drift_off(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(22, "ssh", "OpenSSH", "9.6p1")]})
    d = tmp_path / "rg"
    write_declared(d, declared_doc([]))
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(d))
    out = integ.run(conn, "repograph")
    assert out["port_drift"].startswith("off") and out["events"] == 0


def test_bad_declared_files_are_refused_with_a_reason(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    d = tmp_path / "rg"
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(d))
    for doc, words in ((declared_doc([], version="2.0"), "reads 1.x"),
                       ({"schema": "something.else", "schema_version": "1.0"}, "is not a"),
                       ("{not json", "not readable JSON"),
                       (declared_doc([], version=1), "reads 1.x")):
        write_declared(d, doc)
        out = integ.run(conn, "repograph")
        assert out["status"] == "unavailable" and words in out["reason"], (doc, out)


def test_declared_1x_minor_is_read(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    d = tmp_path / "rg"
    doc = declared_doc([("0.0.0.0", 443, 443, "proxy", 2)], version="1.3")
    doc["future_field"] = {"ignored": True}
    write_declared(d, doc)
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(d))
    assert rg.status(conn, integ.settings_for(conn, "repograph"))["source"] == "declared"


def test_hostile_binding_fields_are_typed_and_capped():
    doc = declared_doc([])
    doc["repos"][0]["bindings"] = [
        {"address": "0.0.0.0", "host_port": True, "protocol": "tcp"},  # bool is not a port
        {"address": "x" * 500, "host_port": 1, "service": "<b>" * 100, "source": "not a dict"},
        "not a dict",
    ]
    out = rg.declared_bindings(doc)
    assert len(out) == 1 and len(out[0]["address"]) == 64 and len(out[0]["service"]) == 120
    assert out[0]["source"] == ""


def test_manifest_reports_each_integrations_own_licence():
    assert manifest.describe("repograph")["license"] == "LicenseRef-Proprietary"
    assert manifest.describe("exploitgraph")["license"] == "Apache-2.0"
