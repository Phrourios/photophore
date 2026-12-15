"""Hub to ExploitGraph seam (2026-12-15): versioned package refs, exposure from
WAN port forwards, and the assess schema check."""
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from app import db as dbmod
from app import integrations as integ
from app import platform_store as store
from app.integrations import exploitgraph as eg
from tests.test_integrations import EG_SRC, MAPPING, kinds, scan, with_map

# Point this at an ExploitGraph 0.4.0 checkout to run the end-to-end test.
EG_040 = Path(os.environ.get("PHOTOPHORE_TEST_EXPLOITGRAPH_SRC", str(EG_SRC)))
HAS_VERSIONED_REFS = (EG_040 / "src" / "exploitgraph" / "graph.py").is_file() and \
    "def package_ref_version" in (EG_040 / "src" / "exploitgraph" / "graph.py").read_text()


def forwards(conn, rows, sensor="unifi-gw", ts="2026-12-15T12:00:00Z"):
    """Store net.portforward events from a UniFi sensor. Each row is a dim dict."""
    if store.active_sensor(conn, sensor) is None:
        store.register_sensor(conn, sensor, "unifi", "", ["192.168.1.1"], 3600)
    s = store.active_sensor(conn, sensor)
    batch = [{"v": 1, "sensor_id": sensor, "event_id": str(uuid.uuid4()), "ts": ts, "kind": "net.portforward",
              "severity": "info", "target": f"wan:{d.get('proto', 'tcp')}/{d.get('wan_port', d.get('lan_port'))}",
              "summary": "port forward", "data": {"schema": "photophore.net.portforward/1", "dim": d}}
             for d in rows]
    return store.ingest_batch(conn, s, batch)


# ------------------------------------------------------------ package refs

@pytest.mark.parametrize(("pkg", "ref"), [
    ({"name": "github.com/ollama/ollama", "version": "0.1.0", "ecosystem": "Go",
      "purl": "pkg:golang/github.com/ollama/ollama@0.1.0"}, "pkg:golang/github.com/ollama/ollama@0.1.0"),
    ({"name": "github.com/ollama/ollama", "version": "0.1.0", "purl": "pkg:golang/github.com/ollama/ollama"},
     "pkg:golang/github.com/ollama/ollama@0.1.0"),
    ({"name": "@babel/traverse", "version": "7.0.0", "purl": "pkg:npm/%40babel/traverse"},
     "pkg:npm/%40babel/traverse@7.0.0"),
    ({"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"}, "PyPI:requests@2.31.0"),
    ({"name": "openssh", "version": "9.6p1"}, "openssh@9.6p1"),
    ({"name": "openssh", "version": ""}, "openssh"),
])
def test_package_ref_carries_the_version(pkg, ref):
    assert eg.package_ref(pkg) == ref


def test_build_inputs_sends_versioned_refs(client):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6"), (22, "ssh", "OpenSSH", "9.6p1")]})
    _, svcs, _ = eg.build_inputs(conn, MAPPING)
    refs = {s["entry_points"][0]: s["packages"] for s in svcs["services"]}
    assert refs["http://192.168.1.20:11434"] == ["pkg:golang/github.com/ollama/ollama@0.12.6"]
    assert refs["ssh://192.168.1.20:22"] == ["openssh@9.6p1"]


# ------------------------------------------------------------ port forwards

def test_port_forwards_latest_event_wins(client):
    conn = dbmod.get_conn()
    assert forwards(conn, [{"lan_ip": "192.168.1.20", "lan_port": 11434, "wan_port": "11434", "proto": "tcp"},
                           {"lan_ip": "192.168.1.21", "lan_port": 8080, "wan_port": "80", "proto": "tcp_udp"}],
                    ts="2026-12-15T10:00:00Z")["rejected"] == []
    assert [(f["lan_ip"], f["lan_port"]) for f in store.port_forwards(conn)] == [
        ("192.168.1.20", 11434), ("192.168.1.21", 8080)]
    # The forward to .21 is turned off, the one to .20 is removed.
    forwards(conn, [{"lan_ip": "192.168.1.21", "lan_port": 8080, "wan_port": "80", "proto": "tcp_udp", "enabled": False},
                    {"lan_ip": "192.168.1.20", "lan_port": 11434, "wan_port": "11434", "proto": "tcp", "state": "gone"}],
             ts="2026-12-15T11:00:00Z")
    assert store.port_forwards(conn) == []


def test_bad_forward_rows_are_ignored(client):
    conn = dbmod.get_conn()
    forwards(conn, [{"lan_ip": "", "lan_port": 22}, {"lan_ip": "192.168.1.9", "lan_port": "x"},
                    {"lan_ip": "192.168.1.9", "lan_port": 70000}, {"lan_ip": "192.168.1.9", "lan_port": 22, "proto": "gre"}])
    assert store.port_forwards(conn) == []


def test_a_revoked_gateway_sensor_no_longer_counts(client):
    conn = dbmod.get_conn()
    forwards(conn, [{"lan_ip": "192.168.1.20", "lan_port": 11434, "proto": "tcp"}])
    store.revoke_sensor(conn, store.active_sensor(conn, "unifi-gw")["id"])
    assert store.port_forwards(conn) == []


def test_a_scanner_cannot_report_a_port_forward(client):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(22, "ssh", "OpenSSH", "9.6p1")]})
    s = store.active_sensor(conn, "scanner-1")
    out = store.ingest_batch(conn, s, [{
        "v": 1, "sensor_id": "scanner-1", "event_id": str(uuid.uuid4()), "ts": "2026-12-15T12:00:00Z",
        "kind": "net.portforward", "severity": "info", "target": "wan:tcp/22", "summary": "x",
        "data": {"dim": {"lan_ip": "192.168.1.20", "lan_port": 22}}}])
    assert out["accepted"] == 0 and out["rejected"]
    assert store.port_forwards(conn) == []


def test_only_a_forwarded_tcp_port_is_internet(client):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6"), (22, "ssh", "OpenSSH", "9.6p1")],
                "192.168.1.21": [(11434, "http", "ollama", "0.12.6")]})
    forwards(conn, [{"lan_ip": "192.168.1.20", "lan_port": 11434, "wan_port": "443", "proto": "tcp"},
                    {"lan_ip": "192.168.1.20", "lan_port": 22, "wan_port": "2222", "proto": "udp"}])
    _, svcs, _ = eg.build_inputs(conn, MAPPING)
    exposure = {s["entry_points"][0]: s["exposure"] for s in svcs["services"]}
    assert exposure == {"http://192.168.1.20:11434": "internet", "ssh://192.168.1.20:22": "internal",
                        "http://192.168.1.21:11434": "internal"}


# ------------------------------------------------------------ assess schema

@pytest.mark.parametrize(("doc", "ok"), [
    ({"counts": {}, "findings": []}, True),  # 0.3.0: no schema key, read as 1.0
    ({"schema": "exploitgraph.assess", "schema_version": "1.1", "counts": {}, "findings": []}, True),
    ({"schema": "exploitgraph.assess", "schema_version": "2.0", "counts": {}, "findings": []}, False),
    ({"schema": "something.else", "schema_version": "1.0", "counts": {}, "findings": []}, False),
])
def test_sync_refuses_an_unknown_assess_major(client, tmp_path, doc, ok):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')

    def assess(args, **kw):
        return subprocess.CompletedProcess(args, 0, json.dumps(doc), "")

    out = eg.sync(conn, {"osv_path": str(osv), "command": "exploit-graph"}, runner=with_map(assess))
    if ok:
        assert out.get("_status") != "error", out
    else:
        assert out["_status"] == "error" and "exploitgraph.assess" in out["error"] + "exploitgraph.assess"
        assert ("2.0" in out["error"] and "1.x" in out["error"]) or "something.else" in out["error"]
        assert not (eg.out_dir({}) / "assess.json").exists()


def test_assess_that_prints_no_json_is_a_named_error(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    osv = tmp_path / "osv.json"
    osv.write_text('{"vulns": []}')
    out = eg.sync(conn, {"osv_path": str(osv), "command": "exploit-graph"},
                  runner=with_map(lambda args, **kw: subprocess.CompletedProcess(args, 0, "Traceback", "")))
    assert out == {**out, "_status": "error", "error": "ExploitGraph assess printed no JSON"}


# ------------------------------------------------------------ end to end

@pytest.mark.skipif(not HAS_VERSIONED_REFS, reason="needs ExploitGraph 0.4.0 source (PHOTOPHORE_TEST_EXPLOITGRAPH_SRC)")
def test_two_hosts_each_get_their_own_answer_and_a_forward_ranks_high(client, tmp_path, monkeypatch):
    """The 2026-12-15 review case: Ollama 0.1.0 on .5 (forwarded), 0.12.6 on .9, advisory fixed in 0.5.0."""
    conn = dbmod.get_conn()
    scan(conn, {"10.0.0.5": [(11434, "http", "ollama", "0.1.0")], "10.0.0.9": [(11434, "http", "ollama", "0.12.6")]})
    forwards(conn, [{"lan_ip": "10.0.0.5", "lan_port": 11434, "wan_port": "11434", "proto": "tcp"}])
    osv = tmp_path / "osv.json"
    osv.write_text(json.dumps({"vulns": [{
        "id": "TEST-OLLAMA-0005", "summary": "fixed in 0.5.0",
        "affected": [{"package": {"ecosystem": "Go", "name": "github.com/ollama/ollama"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.5.0"}]}]}]}]}))
    monkeypatch.setenv("PHOTOPHORE_EXPLOITGRAPH_OSV_PATH", str(osv))
    monkeypatch.setenv("PHOTOPHORE_EXPLOITGRAPH_COMMAND", f"env PYTHONPATH={EG_040 / 'src'} {sys.executable} -m exploitgraph")
    out = integ.run(conn, "exploitgraph")
    assert out["status"] == "ok", out
    assert out["counts"]["reachable"] == 1 and out["counts"]["matched"] == 1
    result = json.loads((eg.out_dir({}) / "assess.json").read_text())
    assert result["schema"] == "exploitgraph.assess"
    (finding,) = result["findings"]
    assert finding["installed_version"] == "0.1.0"
    assert finding["entry_points"] == ["http://10.0.0.5:11434"]
    assert finding["severity"] == "high"
    events = kinds(conn, "integ-exploitgraph")
    assert [(k, sev) for k, sev, *_ in events if k == "vuln.match"] == [("vuln.match", "high")]


# ------------------------------------------------------------ UniFi sensor

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sensors" / "unifi"))
from photophore_unifi import parse as unifi_parse  # noqa: E402

UNIFI_FIXTURES = Path(__file__).resolve().parent.parent / "sensors" / "unifi" / "fixtures"


def test_sensor_reads_classic_and_plain_forward_rows():
    classic = json.loads((UNIFI_FIXTURES / "portforward.json").read_text())
    events, state = unifi_parse.portforward_events("unifi-gw", classic, {}, now=1_000_000)
    dims = [e["data"]["dim"] for e in events]
    # The port range row is skipped: one forward must map to one service.
    assert [(d["lan_ip"], d["lan_port"], d["proto"], d["enabled"]) for d in dims] == [
        ("10.0.0.5", 11434, "tcp", True), ("10.0.0.7", 27015, "tcp_udp", False)]
    assert all(e["kind"] == "net.portforward" and e["data"]["schema"] == "photophore.net.portforward/1"
               for e in events)
    plain = [{"wan_port": "443", "lan_ip": "10.0.0.5", "lan_port": 8443, "proto": "TCP"}]
    (event,), _ = unifi_parse.portforward_events("unifi-gw", plain, {}, now=1)
    assert event["data"]["dim"] == {"lan_ip": "10.0.0.5", "lan_port": 8443, "wan_port": "443",
                                    "proto": "tcp", "enabled": True, "name": ""}


def test_sensor_sends_on_change_once_a_day_and_when_gone():
    rows = [{"wan_port": "443", "lan_ip": "10.0.0.5", "lan_port": 8443, "proto": "tcp"}]
    first, state = unifi_parse.portforward_events("unifi-gw", rows, {}, now=0)
    again, state = unifi_parse.portforward_events("unifi-gw", rows, state, now=600)
    assert len(first) == 1 and again == []
    refresh, state = unifi_parse.portforward_events("unifi-gw", rows, state, now=unifi_parse.PORTFORWARD_REFRESH_S + 1)
    assert len(refresh) == 1
    gone, state = unifi_parse.portforward_events("unifi-gw", [], state, now=unifi_parse.PORTFORWARD_REFRESH_S + 2)
    assert [e["data"]["dim"]["state"] for e in gone] == ["gone"] and state == {}


def test_sensor_events_round_trip_through_the_hub(client):
    conn = dbmod.get_conn()
    store.register_sensor(conn, "unifi-gw", "unifi", "", ["192.168.1.1"], 3600)
    s = store.active_sensor(conn, "unifi-gw")
    classic = json.loads((UNIFI_FIXTURES / "portforward.json").read_text())
    events, state = unifi_parse.portforward_events("unifi-gw", classic, {}, now=0)
    assert store.ingest_batch(conn, s, events)["rejected"] == []
    assert [(f["lan_ip"], f["lan_port"]) for f in store.port_forwards(conn)] == [("10.0.0.5", 11434)]
    gone, _ = unifi_parse.portforward_events("unifi-gw", [], state, now=1)
    assert store.ingest_batch(conn, s, gone)["rejected"] == []
    assert store.port_forwards(conn) == []
