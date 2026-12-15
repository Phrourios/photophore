"""Strix integration: read-only run import, ranking, target export and status."""
import hashlib
import json
import shutil
import uuid
from pathlib import Path

import pytest

from app import db as dbmod
from app import findings
from app import integrations as integ
from app import platform_store as store
from app.integrations import manifest
from app.integrations import strix
from tests.conftest import csrf_of

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "strix"
SCOPE_INCLUDE = "192.168.1.0/24"
SCOPE_DENY = ["192.168.1.23"]


def scan(conn, hosts: dict, sensor="scanner-1"):
    """Register a scanner, store one discovery run and scan.host events."""
    if store.active_sensor(conn, sensor) is None:
        store.register_sensor(conn, sensor, "scanner", "", ["192.168.1.20"], 86400)
    s = store.active_sensor(conn, sensor)

    def ev(kind, target, summary, data):
        return {"v": 1, "sensor_id": sensor, "event_id": str(uuid.uuid4()),
                "ts": "2026-12-15T08:00:00Z", "kind": kind, "severity": "info",
                "target": target, "summary": summary, "data": data}

    batch = [ev("scan.run", SCOPE_INCLUDE, "discovery", {
        "target": SCOPE_INCLUDE, "ports": "top", "check": "discovery",
        "started_at": "2026-12-15T07:55:00Z", "ended_at": "2026-12-15T07:56:00Z",
        "result_count": len(hosts), "excluded": SCOPE_DENY})]
    for ip, ports in hosts.items():
        lines = "\n".join("\t".join(str(x) for x in p) for p in ports)
        ai = [p[0] for p in ports if p[2] in ("ollama", "llama-swap", "open-webui")]
        batch.append(ev("scan.host", ip, "host up", {
            "mac": "", "vendor": "", "ports": [p[0] for p in ports],
            "ai_ports": ai, "raw_services": lines}))
    out = store.ingest_batch(conn, s, batch)
    assert out["rejected"] == [], out


def copy_run(tmp_path: Path, name: str, target: str) -> Path:
    dest = tmp_path / "runs" / target
    shutil.copytree(FIXTURES / name, dest)
    return dest


def event_rows(conn, kind="vuln.validated"):
    return [dict(r) for r in conn.execute(
        "SELECT e.id, e.kind, e.severity, e.target, e.summary, e.data FROM events e "
        "JOIN sensors s ON s.id=e.sensor_pk WHERE s.name='integ-strix' AND e.kind=? ORDER BY e.id",
        (kind,))]


def data_of(row):
    return json.loads(row["data"])


# ------------------------------------------------------------------ status

def test_status_missing_or_unset_runs_dir_is_not_available(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    st = strix.status(conn, {"runs_dir": ""})
    assert st["available"] is False and "not set" in st["reason"]
    st = strix.status(conn, {"runs_dir": "relative/runs"})
    assert st["available"] is False and "absolute" in st["reason"]
    missing = tmp_path / "missing-runs"
    st = strix.status(conn, {"runs_dir": str(missing)})
    assert st["available"] is False and str(missing) in st["reason"]
    # never an error: sync reports unavailable
    monkeypatch.setenv("PHOTOPHORE_STRIX_RUNS_DIR", str(missing))
    out = integ.run(conn, "strix")
    assert out["status"] == "unavailable" and str(missing) in out["reason"]


def test_manifest_entry_states_upstream_license_and_no_shipping():
    value = manifest.describe("strix")
    assert value["id"] == "strix" and value["name"] == "Strix"
    assert value["license"] == "Apache-2.0"
    assert "does not ship" in value["description"].lower()
    assert "vuln.validated" in value["events"]
    assert strix.NOTE


# ------------------------------------------------------------------ import

def test_import_good_run_joins_owned_asset_and_counts_out_of_scope(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(8000, "http", "nginx", "1.24.0")]})
    runs = tmp_path / "runs"
    copy_run(tmp_path, "good", "good")
    monkeypatch.setenv("PHOTOPHORE_STRIX_RUNS_DIR", str(runs))
    st = strix.status(conn, integ.settings_for(conn, "strix"))
    assert st["available"] is True and st["run_folders"] == 1

    out = integ.run(conn, "strix")
    assert out["status"] == "ok"
    assert out["runs_imported"] == 1 and out["events"] == 1
    assert out["out_of_scope"] == 2  # a public name and a denied address
    rows = event_rows(conn)
    assert len(rows) == 1
    row = rows[0]
    assert row["severity"] == "high" and row["target"] == "http://192.168.1.20:8000"
    data = data_of(row)
    assert data["source"] == "strix" and data["run_id"] == "run-good-1"
    assert data["finding_id"] == "vuln-0001" and data["severity"] == "high"
    assert data["cvss"] == 8.1 and data["cve"] == "CVE-2026-0001" and data["cwe"] == "CWE-79"
    assert data["endpoint"] == "http://192.168.1.20:8000/search"
    asset_row = conn.execute("SELECT id FROM assets WHERE address='192.168.1.20'").fetchone()
    assert data["asset_id"] == f"asset:{asset_row['id']}"
    assert data["poc_present"] is False and data["poc_sha256"] == ""
    assert data["evidence_sha256"] and data["run_record_sha256"]

    # second sync skips the same run id plus file hash
    again = integ.run(conn, "strix")
    assert again["status"] == "ok" and again["runs_imported"] == 0 and again["events"] == 0
    assert any("already imported" in s["reason"] for s in again["runs_skipped"])
    assert len(event_rows(conn)) == 1


def test_import_malformed_and_oversized_are_skipped(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(8000, "http", "nginx", "1.24.0")]})
    runs = tmp_path / "runs"
    copy_run(tmp_path, "good", "good")
    shutil.copytree(FIXTURES / "malformed", runs / "malformed")
    oversized = runs / "oversized"
    shutil.copytree(FIXTURES / "good", oversized)
    bad_vulns = oversized / "vulnerabilities.json"
    with open(bad_vulns, "wb") as fh:
        fh.truncate(strix.MAX_RUN_FILE_BYTES + 1)
    monkeypatch.setenv("PHOTOPHORE_STRIX_RUNS_DIR", str(runs))

    out = integ.run(conn, "strix")
    assert out["status"] == "ok" and out["runs_imported"] == 1 and out["events"] == 1
    skipped = {s["run"]: s["reason"] for s in out["runs_skipped"]}
    assert "malformed" in skipped and "strict JSON" in skipped["malformed"]
    assert "oversized" in skipped and "larger than" in skipped["oversized"]
    assert out["runs_seen"] == 3


def test_import_stores_poc_hash_and_length_not_script_body(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(8000, "http", "nginx", "1.24.0")]})
    copy_run(tmp_path, "poc", "poc")
    monkeypatch.setenv("PHOTOPHORE_STRIX_RUNS_DIR", str(tmp_path / "runs"))
    out = integ.run(conn, "strix")
    assert out["status"] == "ok" and out["events"] == 1
    fixture = json.loads((FIXTURES / "poc" / "vulnerabilities.json").read_text())
    script = fixture[0]["poc_script_code"]
    expected_sha = hashlib.sha256(script.encode("utf-8")).hexdigest()
    row = event_rows(conn)[0]
    data = data_of(row)
    assert data["poc_present"] is True
    assert data["poc_sha256"] == expected_sha
    assert data["poc_length"] == len(script.encode("utf-8"))
    assert "POC_BODY_MUST_NOT_BE_STORED" not in row["data"]
    assert "poc_script_code" not in data
    assert len(data["poc_description"]) <= 500
    assert "\x00" not in data["poc_description"] and "\x07" not in data["poc_description"]
    assert row["severity"] == "high"  # Strix critical maps to hub high


# ------------------------------------------------------------------ ranking

def test_validated_finding_outranks_match_and_is_at_least_high(client):
    conn = dbmod.get_conn()
    store.record_integration_events(conn, "exploitgraph", [
        ("vuln.match", "high", "http://192.168.1.20:8000", "CVE-2026-0001 affects nginx",
         {"raw_vuln_id": "CVE-2026-0001", "raw_package": "nginx"}),
        ("vuln.match", "medium", "http://192.168.1.30:8000", "CVE-2026-0002 affects nginx",
         {"raw_vuln_id": "CVE-2026-0002", "raw_package": "nginx"}),
    ])
    # The event severity is medium on purpose: the rule must lift Strix critical.
    store.record_integration_events(conn, "strix", [
        ("vuln.validated", "medium", "http://192.168.1.20:8000",
         "Strix validated (critical): Reflected input", {
             "source": "strix", "run_id": "run-1", "finding_id": "vuln-0001",
             "title": "Reflected input", "severity": "critical", "cve": "CVE-2026-0001",
             "cwe": "CWE-79", "asset_id": "asset:1", "poc_present": True}),
        ("vuln.validated", "low", "http://192.168.1.30:8000",
         "Strix validated (low): Info leak", {
             "source": "strix", "run_id": "run-1", "finding_id": "vuln-0002",
             "title": "Info leak", "severity": "low", "cve": "CVE-2026-0002",
             "cwe": "CWE-200", "asset_id": "asset:2", "poc_present": False}),
    ])
    findings.derive(conn)
    rows = findings.list_findings(conn)
    by_id = {(r["kind"], r["target"]): r for r in rows}
    high_validated = by_id[("vuln.validated", "http://192.168.1.20:8000")]
    high_match = by_id[("vuln.match", "http://192.168.1.20:8000")]
    assert high_validated["severity"] == "high"
    assert rows.index(high_validated) < rows.index(high_match)
    # a low validated finding on an asset with a medium match is lifted to the match level
    low_validated = by_id[("vuln.validated", "http://192.168.1.30:8000")]
    medium_match = by_id[("vuln.match", "http://192.168.1.30:8000")]
    assert low_validated["severity"] == "medium"
    assert rows.index(low_validated) < rows.index(medium_match)
    assert "Review the Strix proof" in high_validated["fix"]


# ------------------------------------------------------------------ export

def test_export_target_list_applies_scope_and_deny_list(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {
        "192.168.1.20": [(22, "ssh", "OpenSSH", "9.6p1"), (443, "https", "nginx", "1.24.0"),
                         (8000, "http", "nginx", "1.24.0")],
        "192.168.1.23": [(8080, "http", "nginx", "1.24.0")],
        "10.0.0.5": [(80, "http", "nginx", "1.24.0")],
    })
    res = strix.export_targets(conn, {}, now="2026-12-15T08:30:00Z")
    assert res["targets"] == 2
    txt = Path(res["path"])
    side = Path(res["sidecar"])
    lines = txt.read_text().splitlines()
    assert lines[:3] == ["# local assets only", "# generated by Photophore",
                         "# date: 2026-12-15T08:30:00Z"]
    targets = lines[3:]
    assert targets == ["https://192.168.1.20:443", "http://192.168.1.20:8000"]
    assert not any("192.168.1.23" in t or "10.0.0.5" in t or ":22" in t for t in targets)

    mapping = json.loads(side.read_text())
    assert mapping["schema"] == strix.TARGETS_SCHEMA
    assert mapping["scope_id"] == res["scope_id"]
    assert mapping["scope_sha256"] == hashlib.sha256(
        json.dumps({"include": [SCOPE_INCLUDE], "deny": sorted(SCOPE_DENY)},
                   separators=(",", ":"), sort_keys=True).encode()).hexdigest()
    asset_row = conn.execute("SELECT id FROM assets WHERE address='192.168.1.20'").fetchone()
    assert [m["line"] for m in mapping["targets"]] == [1, 2]
    assert [m["target"] for m in mapping["targets"]] == targets
    assert all(m["asset_id"] == f"asset:{asset_row['id']}" for m in mapping["targets"])


def test_export_page_action_needs_csrf_and_admin(admin_client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.20": [(8000, "http", "nginx", "1.24.0")]})
    r = admin_client.post("/integrations/strix/export-targets", data={"csrf": "nope"})
    assert r.status_code == 403
    csrf = csrf_of(admin_client)
    r = admin_client.post("/integrations/strix/export-targets", data={"csrf": csrf})
    assert r.status_code == 200
    assert "Strix target list: 1 local target(s)" in r.text
    files = sorted(p.name for p in strix.out_dir({}).iterdir() if strix._TARGET_FILE_RE.match(p.name))
    assert len(files) == 2
    txt = [f for f in files if f.endswith(".txt")][0]
    download = admin_client.get(f"/integrations/strix/targets/{txt}")
    assert download.status_code == 200 and "http://192.168.1.20:8000" in download.text
    assert admin_client.get("/integrations/strix/targets/../photophore.db").status_code == 404


@pytest.mark.parametrize("filename", ["targets-abcdef.txt", "targets-0123456789ab.json", "nope.txt"])
def test_target_file_rejects_unknown_names(filename):
    path = strix.target_file({}, filename)
    if filename.startswith("targets-"):
        assert path is not None
    else:
        assert path is None


def test_no_scope_target_files_are_listed_and_accepted(client):
    conn = dbmod.get_conn()
    res = strix.export_targets(conn, {}, now="2026-12-15T08:30:00Z")
    assert res["scope_id"] == "none"
    assert "targets-none.txt" in strix._export_files({})
    assert strix.target_file({}, "targets-none.txt") is not None
    assert strix.target_file({}, "targets-none.json") is not None
    for bad in ("../targets-none.txt", "targets-NONE.txt", "targets-none.txt.tmp"):
        assert strix.target_file({}, bad) is None
