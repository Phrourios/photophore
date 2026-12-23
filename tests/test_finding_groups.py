"""Findings with many members and one fix, and findings that close when fixed."""
import json
import subprocess

from app import alerts, db as dbmod, finding_groups, findings, learning
from app import platform_store as store
from app.hypervisors import common, config as hvconfig
from app.integrations import exploitgraph as eg
from tests.test_integrations import MAPPING, scan, with_map

OLLAMA = "github.com/ollama/ollama"


def match(conn, *ids, target="http://192.168.1.20:11434", sev="medium", version="0.12.6", **data):
    out = store.record_integration_events(conn, "exploitgraph", [
        ("vuln.match", sev, target, "ExploitGraph: vulnerable version reachable",
         {"raw_vuln_id": i, "raw_package": OLLAMA, "raw_version": version, **data}) for i in ids])
    assert out["accepted"] == len(ids), out


def rows(conn, state="open"):
    return findings.list_findings(conn, state=state)


def test_one_outdated_service_is_one_finding(client):
    conn = dbmod.get_conn()
    match(conn, *[f"GO-{i}" for i in range(30)])
    match(conn, "GHSA-high", sev="high")
    findings.derive(conn)
    found = rows(conn)
    assert len(found) == 1
    assert found[0]["title"] == f"{OLLAMA} 0.12.6 matches 31 known advisories"
    assert found[0]["severity"] == "high" and len(found[0]["members"]) == 31
    assert found[0]["members"][0]["id"] == "GHSA-high"
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1


def test_two_hosts_and_two_packages_stay_separate(client):
    conn = dbmod.get_conn()
    match(conn, "GO-1")
    match(conn, "GO-1", target="http://192.168.1.21:11434")
    match(conn, "GO-1", raw_package="open-webui")
    findings.derive(conn)
    assert len(rows(conn)) == 3


def test_aliases_count_once():
    members = [{"member": m, "detail": {"aliases": a}} for m, a in (
        ("GHSA-1", ["CVE-1"]), ("GO-1", ["CVE-1", "GHSA-1"]), ("GO-2", []))]
    assert finding_groups.distinct_advisories(members) == 2


def test_the_fix_names_the_version_that_clears_every_advisory(client):
    conn = dbmod.get_conn()
    match(conn, "GO-1", fixed="0.13.0")
    match(conn, "GO-2", fixed="0.9.10")
    findings.derive(conn)
    assert rows(conn)[0]["fix"].startswith(f"Update {OLLAMA} to 0.13.0 or later")
    match(conn, "GO-3", last_affected="0.13.5")
    match(conn, "GO-4")
    findings.derive(conn)
    fix = rows(conn)[0]["fix"]
    assert "to a version later than 0.13.5" in fix and "1 matching advisory names no fixed version" in fix


def test_a_pre_release_is_never_the_update_target():
    assert finding_groups.version_tuple("v0.13.0") == (0, 13)
    assert finding_groups.version_tuple("0.13.0rc1") is None
    assert finding_groups.version_tuple("") is None


def test_clearing_members_closes_the_finding_and_retention_does_not(client):
    conn = dbmod.get_conn()
    match(conn, "GO-1", "GO-2")
    findings.derive(conn)
    conn.execute("DELETE FROM events")  # retention
    conn.commit()
    match(conn, "GO-3")
    findings.derive(conn)
    assert "3 known advisories" in rows(conn)[0]["title"]
    clear = [("vuln.clear", "info", "http://192.168.1.20:11434", "gone",
              {"raw_vuln_id": i, "raw_package": OLLAMA}) for i in ("GO-1", "GO-2", "GO-3")]
    store.record_integration_events(conn, "exploitgraph", clear[:2])
    findings.derive(conn)
    assert rows(conn)[0]["title"] == f"GO-3 affects {OLLAMA}"
    store.record_integration_events(conn, "exploitgraph", clear[2:])
    findings.derive(conn)
    assert rows(conn) == [] and len(rows(conn, "resolved")) == 1


def test_severity_follows_the_members_down(client):
    conn = dbmod.get_conn()
    match(conn, "GO-1")
    match(conn, "GO-2", sev="high")
    findings.derive(conn)
    store.record_integration_events(conn, "exploitgraph", [
        ("vuln.clear", "info", "http://192.168.1.20:11434", "x", {"raw_vuln_id": "GO-2", "raw_package": OLLAMA})])
    findings.derive(conn)
    assert rows(conn)[0]["severity"] == "medium"


def test_a_suppressed_group_opens_again_for_a_new_advisory_only(client):
    conn = dbmod.get_conn()
    match(conn, "GO-1", "GO-2")
    findings.derive(conn)
    findings.suppress(conn, rows(conn)[0]["id"])
    match(conn, "GO-1")
    findings.derive(conn)
    assert rows(conn) == []
    findings.rebuild(conn)
    assert rows(conn) == [] and len(rows(conn, "suppressed")) == 1
    match(conn, "GO-9")
    findings.derive(conn)
    assert len(rows(conn)) == 1


def test_a_new_high_advisory_on_an_open_high_finding_alerts_in_production(client):
    conn = dbmod.get_conn()
    match(conn, "GO-1", sev="high")
    findings.derive(conn)
    learning.end_early(conn, "admin")
    learning.start_production(conn, "admin")
    findings.derive(conn)
    before = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    match(conn, "GO-2", "GO-3", sev="high")
    match(conn, "GO-4")
    findings.derive(conn)
    new = conn.execute("SELECT title FROM alerts ORDER BY id DESC").fetchall()
    assert len(new) == before + 1 and new[0]["title"].startswith("2 new high: ")


def test_rebuild_carries_a_suppression_only_when_every_advisory_had_one(client):
    conn = dbmod.get_conn()

    def old_row(target, code, state):
        event = conn.execute("SELECT id FROM events WHERE target=? AND json_extract(data,'$.raw_vuln_id')=?",
                             (target, code)).fetchone()["id"]
        conn.execute(
            "INSERT INTO findings (key,kind,severity,target,title,fix,evidence_event_ids,state,first_seen,last_seen) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)", (findings.key_for("vuln.match", target, code), "vuln.match", "medium",
                                             target, code, "", json.dumps([event]), state, "x", "x"))
    a, b = "http://192.168.1.20:11434", "http://192.168.1.21:11434"
    match(conn, "GO-1", "GO-2", target=a)
    match(conn, "GO-1", "GO-2", target=b)
    old_row(a, "GO-1", "suppressed"), old_row(a, "GO-2", "suppressed")
    old_row(b, "GO-1", "suppressed"), old_row(b, "GO-2", "open")
    conn.commit()
    findings.rebuild(conn)
    state = {r["target"]: r["state"] for r in conn.execute(
        "SELECT target, state FROM findings WHERE title LIKE '%2 known advisories'")}
    assert state == {a: "suppressed", b: "open"}
    assert conn.execute("SELECT COUNT(*) FROM findings WHERE target=?", (a,)).fetchone()[0] == 1


def test_our_decoy_answering_is_information_and_a_range_is_not_a_decoy(client):
    conn = dbmod.get_conn()
    key = store.register_sensor(conn, "scan-1", "scanner", "", ["192.168.1.9"], 900)
    assert key
    sensor = conn.execute("SELECT * FROM sensors WHERE name='scan-1'").fetchone()
    store.register_sensor(conn, "pot-1", "honeypot", "", ["192.168.1.13"], 900)
    store.register_sensor(conn, "pot-2", "honeypot", "", ["192.168.2.0/24", "127.0.0.1"], 900)
    for i, target in enumerate(("192.168.1.13:11434", "192.168.2.7:11434", "127.0.0.1:11434")):
        out = store.ingest_batch(conn, sensor, [{
            "v": 1, "sensor_id": "scan-1", "event_id": f"00000000-0000-4000-8000-00000000000{i}",
            "ts": store.now_iso(), "kind": "ai.exposure", "severity": "medium", "target": target,
            "summary": "ollama answers without authentication", "data": {"finding": "no-auth", "service": "ollama"}}])
        assert out["accepted"] == 1, out
    findings.derive(conn)
    sev = {r["target"]: r["severity"] for r in rows(conn)}
    assert sev == {"192.168.1.13:11434": "info", "192.168.2.7:11434": "medium", "127.0.0.1:11434": "medium"}


# ---------------------------------------------------------------- ExploitGraph sync

def _assess(findings_by_run):
    runs = iter(findings_by_run)

    def runner(args, **kw):
        out = next(runs)
        if out is None:
            return subprocess.CompletedProcess(args, 1, "", "boom")
        return subprocess.CompletedProcess(args, 0, json.dumps({"counts": {}, "findings": out}), "")
    patched = {"product": "ollama", "version": "0.13.2", "package": {
        "name": OLLAMA, "version": "0.13.2", "ecosystem": "Go", "purl": f"pkg:golang/{OLLAMA}@0.13.2"}}
    return with_map(runner, {**MAPPING, "items": [*MAPPING["items"], patched]})


def _hit(*hosts, version="0.12.6", vid="GO-1"):
    return {"classification": "reachable", "severity": "medium", "vuln_id": vid, "package": OLLAMA,
            "installed_version": version, "entry_points": [f"http://{h}:11434" for h in hosts]}


def _sync(conn, cfg, runner):
    out = eg.sync(conn, cfg, runner=runner)
    store.record_integration_run(conn, "exploitgraph", store.now_iso(), out.pop("_status", "ok"), out)
    findings.derive(conn)
    return out


def _cfg(tmp_path):
    osv = tmp_path / "osv.json"
    osv.write_text(json.dumps({"vulns": [{"id": "GO-1", "aliases": ["CVE-1"], "affected": [{
        "package": {"name": OLLAMA, "ecosystem": "Go"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.13.0"}]}]}]}]}))
    return {"osv_path": str(osv), "command": "exploit-graph"}


def test_updating_the_service_closes_its_finding(client, tmp_path):
    conn = dbmod.get_conn()
    cfg = _cfg(tmp_path)
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    run = _assess([[_hit("192.168.1.20")], []])
    _sync(conn, cfg, run)
    assert "0.13.0 or later" in rows(conn)[0]["fix"]
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.13.2")]})
    assert _sync(conn, cfg, run)["cleared"] == 1
    assert rows(conn) == []


def test_the_old_version_that_comes_back_is_news_again(client, tmp_path):
    conn = dbmod.get_conn()
    cfg = _cfg(tmp_path)
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    run = _assess([[_hit("192.168.1.20")]] * 3)
    _sync(conn, cfg, run)
    for version, state in (("0.13.2", "resolved"), ("0.12.6", "resolved")):
        scan(conn, {"192.168.1.20": [(11434, "http", "ollama", version)]})
        findings.derive(conn)
        assert [r["state"] for r in conn.execute("SELECT state FROM findings")] == [state]
    assert _sync(conn, cfg, run)["events"] == 1  # the last run had this match too
    assert len(rows(conn)) == 1
    assert _sync(conn, cfg, run)["events"] == 0


def test_another_scheme_on_the_same_port_is_not_a_fix(client, tmp_path):
    conn = dbmod.get_conn()
    cfg = _cfg(tmp_path)
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    run = _assess([[_hit("192.168.1.20")], []])
    _sync(conn, cfg, run)
    scan(conn, {"192.168.1.20": [(11434, "https", "", "")]})
    assert _sync(conn, cfg, run)["cleared"] == 0
    assert len(rows(conn)) == 1


def test_a_host_that_did_not_answer_closes_nothing(client, tmp_path):
    conn = dbmod.get_conn()
    cfg = _cfg(tmp_path)
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    run = _assess([[_hit("192.168.1.20")], []])
    _sync(conn, cfg, run)
    scan(conn, {"192.168.1.99": [(22, "ssh", "OpenSSH", "9.2")]})
    assert _sync(conn, cfg, run)["cleared"] == 0
    assert len(rows(conn)) == 1


def test_an_advisory_missing_from_the_feed_closes_nothing(client, tmp_path):
    conn = dbmod.get_conn()
    cfg = _cfg(tmp_path)
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.12.6")]})
    run = _assess([[_hit("192.168.1.20")], []])
    _sync(conn, cfg, run)
    (tmp_path / "osv.json").write_text('{"vulns": []}')
    scan(conn, {"192.168.1.20": [(11434, "http", "ollama", "0.13.2")]})
    assert _sync(conn, cfg, run)["cleared"] == 0


def test_every_host_on_the_version_is_reported_and_a_failed_run_repeats_nothing(client, tmp_path):
    conn = dbmod.get_conn()
    cfg = _cfg(tmp_path)
    scan(conn, {h: [(11434, "http", "ollama", "0.12.6")] for h in ("192.168.1.20", "192.168.1.21")})
    both = [_hit("192.168.1.20", "192.168.1.21")]
    run = _assess([both, None, both])
    assert _sync(conn, cfg, run)["events"] == 2
    assert {r["target"] for r in rows(conn)} == {"http://192.168.1.20:11434", "http://192.168.1.21:11434"}
    _sync(conn, cfg, run)
    assert _sync(conn, cfg, run)["events"] == 0


def test_the_fixed_version_comes_from_the_range_that_holds_the_installed_one():
    record = {"affected": [{"package": {"name": "p"}, "ranges": [
        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc"}]},
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"},
                                         {"introduced": "2.0"}, {"fixed": "2.4.1"}]}]}]}
    assert eg.advisory_facts(record, "p", "2.1.0") == {"fixed": "2.4.1"}
    assert eg.advisory_facts(record, "p", "1.0") == {"fixed": "1.2.0"}
    assert eg.advisory_facts(record, "p", "1.5") == {}
    assert eg.advisory_facts(record, "other", "1.0") == {}


# ---------------------------------------------------------------- hypervisor posture

class _Endpoint:
    label = "proxmox-lab"
    sensor_name = "integ-proxmox-lab"
    kind = "proxmox"


def _guest(vmid, asset="", bridge="vmbr0"):
    return common.posture("guest-on-management-bridge", "medium", asset or f"pve/qemu/{vmid}",
                          f"Guest g{vmid} is on management bridge {bridge}",
                          {"node": "pve", "vmid": vmid, "guest": f"g{vmid}", "nic": "net0", "bridge": bridge})


def _token(name):
    return common.posture("token-no-expiry", "low", name, f"API token {name} has no expiry date", {"user": "u"})


def test_unchanged_posture_is_written_once_a_day(client):
    conn = dbmod.get_conn()
    events = [_guest(1), _guest(2), _token("u!a")]
    write = lambda now: common.record_events(conn, _Endpoint, events, [], now)["accepted"]  # noqa: E731
    assert [write(1000), write(4600), write(1000 + 86400), write(1000 + 90000)] == [3, 0, 3, 0]


def test_guests_on_one_bridge_are_one_finding_and_it_closes(client):
    conn = dbmod.get_conn()
    common.record_events(conn, _Endpoint, [_guest(1), _guest(2), _token("u!a")], [], 1000)
    findings.derive(conn)
    titles = {r["title"] for r in rows(conn)}
    assert titles == {"2 guest NICs on pve share management bridge vmbr0", "API token u!a has no expiry date"}
    common.record_events(conn, _Endpoint, [_guest(1)], [], 2000)
    findings.derive(conn)
    assert [r["title"] for r in rows(conn)] == ["Guest g1 is on management bridge vmbr0"]
    common.record_events(conn, _Endpoint, [], [], 3000)
    findings.derive(conn)
    assert rows(conn) == []


def test_a_new_address_does_not_count_a_guest_twice(client):
    conn = dbmod.get_conn()
    common.record_events(conn, _Endpoint, [_guest(1, "asset:5")], [], 1000)
    common.record_events(conn, _Endpoint, [_guest(1, "asset:9")], [], 2000)
    findings.derive(conn)
    assert len(rows(conn)) == 1 and len(rows(conn)[0]["members"]) == 1


def test_a_check_that_did_not_run_closes_nothing(client):
    conn = dbmod.get_conn()
    common.record_events(conn, _Endpoint, [_guest(1), _token("u!a")], [], 1000)
    common.record_events(conn, _Endpoint, [_guest(1)], ["users and tokens"], 2000)
    findings.derive(conn)
    assert len(rows(conn)) == 2
    common.record_events(conn, _Endpoint, [], ["a check nobody mapped"], 3000)
    findings.derive(conn)
    assert len(rows(conn)) == 2
    common.record_events(conn, _Endpoint, [], [], 4000)
    findings.derive(conn)
    assert rows(conn) == []


def test_the_first_sync_after_an_upgrade_closes_old_findings(client):
    conn = dbmod.get_conn()
    store.record_integration_events(conn, _Endpoint.label, [_guest(1), _guest(2)])  # an older hub's events
    common.record_events(conn, _Endpoint, [_guest(2)], [], 1000)
    findings.derive(conn)
    assert [r["title"] for r in rows(conn)] == ["Guest g2 is on management bridge vmbr0"]


def test_every_not_checked_label_is_mapped():
    import re
    from pathlib import Path
    used = set()
    for path in (Path(common.__file__).parent).glob("*.py"):
        used |= set(re.findall(r'not_checked\.append\("([^"]+)"\)', path.read_text()))
    assert used and used <= set(common.NOT_CHECKED_CODES), used - set(common.NOT_CHECKED_CODES)
    assert hvconfig and alerts


def test_the_page_and_the_tool_list_the_members_and_escape_them(admin_client):
    from app import tools
    conn = dbmod.get_conn()
    match(conn, *[f"GO-{i}" for i in range(60)], raw_summary="<script>alert(1)</script>", fixed="0.13.0")
    findings.derive(conn)
    page = admin_client.get("/findings").text
    assert "<script>alert(1)" not in page
    assert "60 items" in page
    detail = admin_client.get(f"/findings/{rows(conn)[0]['id']}").text
    assert "<script>alert(1)" not in detail and "60 advisories" in detail
    assert "GO-59" in detail and "0.13.0" in detail
    out = json.dumps(tools.TOOL_FUNCS["get_finding"](conn, {"id": rows(conn)[0]["id"]}))
    assert '"member_count": 60' in out and "GO-59" in out
