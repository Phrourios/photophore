"""SARIF 2.1.0 export: the module and the script."""
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from app import db as dbmod
from app import findings
from app import sarif

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "export_sarif.py"


def make_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.executescript(dbmod.SCHEMA)
        conn.commit()
    finally:
        conn.close()


def insert(path: Path, kind, code, severity, target, title, fix,
           state="open", evidence=(1, 2), first_seen="2026-12-01T00:00:00Z",
           last_seen="2026-12-02T00:00:00Z") -> str:
    key = findings.key_for(kind, target, code)
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "INSERT INTO findings (key, kind, severity, target, title, fix, "
            "evidence_event_ids, state, first_seen, last_seen) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (key, kind, severity, target, title, fix,
             json.dumps(list(evidence)), state, first_seen, last_seen),
        )
        conn.commit()
    finally:
        conn.close()
    return key


def read_findings(path: Path, severity: str = "", state: str = "open") -> list:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        return findings.list_findings(conn, severity=severity, state=state)
    finally:
        conn.close()


def run_script(*args) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=ROOT, capture_output=True, text=True,
    )


def test_sarif_top_level_keys(tmp_path):
    db = tmp_path / "photophore.db"
    make_db(db)
    insert(db, "ai.exposure", "no-auth", "high", "192.168.1.10:9090",
           "llama-swap found, auth none", "Set the API key.")
    doc = sarif.to_sarif(read_findings(db))

    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Photophore"
    assert driver["version"] == sarif.VERSION
    assert driver["informationUri"] == "https://photophore.dev"
    assert run["automationDetails"]["id"] == "photophore/findings"
    assert run["invocations"] == [{"executionSuccessful": True}]

    rule = driver["rules"][0]
    assert rule["id"] == "PH-EXPOSED-NOAUTH"
    assert "defaultLevel" not in rule
    assert rule["defaultConfiguration"] == {"level": "error"}
    assert rule["helpUri"] == "https://docs.photophore.dev/SARIF/"


def test_rule_mapping():
    cases = [
        ({"kind": "ai.exposure", "code": "no-auth"}, "PH-EXPOSED-NOAUTH"),
        ({"kind": "ai.exposure", "code": "mcp-no-auth"}, "PH-MCP-NOAUTH"),
        ({"kind": "ai.exposure", "code": "flag:hardcoded-key"}, "PH-AI-FLAG"),
        ({"kind": "scan.diff", "code": "auth-lost"}, "PH-AUTH-LOST"),
        ({"kind": "scan.diff", "code": "mcp-tools-changed"}, "PH-MCP-TOOLS-CHANGED"),
        ({"kind": "scan.diff", "code": "model-digest-changed"}, "PH-MODEL-DIGEST-CHANGED"),
        ({"kind": "scan.diff", "code": "port-open"}, "PH-PORT-OPEN"),
        ({"kind": "vuln.match", "code": "CVE-2026-0001"}, "PH-VULN-MATCH"),
        ({"kind": "pot.hit", "code": "pot-hit"}, "PH-DECOY-HIT"),
        ({"kind": "host.exposure", "code": "socket"}, "PH-HOST-EXPOSURE"),
        ({"kind": "ext", "code": "wazuh-1"}, "PH-EXT-FINDING"),
        ({"kind": "mystery", "code": "x"}, "PH-FINDING"),
    ]
    for finding, expected in cases:
        assert sarif.rule_for(finding) == expected, finding


def test_rule_mapping_from_key(tmp_path):
    db = tmp_path / "photophore.db"
    make_db(db)
    insert(db, "ai.exposure", "mcp-no-auth", "high", "10.0.0.5:8080",
           "MCP endpoint open", "Require a key.")
    insert(db, "scan.diff", "auth-lost", "high", "10.0.0.6:8000",
           "Auth went away", "Set the key again.")
    by_rule = {r["ruleId"] for r in sarif.to_sarif(read_findings(db))["runs"][0]["results"]}
    assert by_rule == {"PH-MCP-NOAUTH", "PH-AUTH-LOST"}


def test_level_mapping():
    assert sarif.level_for("critical") == "error"
    assert sarif.level_for("high") == "error"
    assert sarif.level_for("medium") == "warning"
    assert sarif.level_for("low") == "note"
    assert sarif.level_for("info") == "note"
    assert sarif.level_for("nonsense") == "note"


def test_result_fingerprint_and_properties(tmp_path):
    db = tmp_path / "photophore.db"
    make_db(db)
    key = insert(db, "vuln.match", "CVE-2026-0001", "high", "192.168.1.10:8000",
                 "CVE-2026-0001 affects vllm", "Update the package.",
                 evidence=(7, 9))
    result = sarif.to_sarif(read_findings(db))["runs"][0]["results"][0]

    assert result["ruleId"] == "PH-VULN-MATCH"
    assert result["ruleIndex"] == 0
    assert result["level"] == "error"
    assert result["message"]["text"] == (
        "CVE-2026-0001 affects vllm. Fix: Update the package.")
    assert result["partialFingerprints"] == {"photophoreFindingKey/v1": key}
    props = result["properties"]
    assert props["target"] == "192.168.1.10:8000"
    assert props["severity"] == "high"
    assert props["state"] == "open"
    assert props["fix"] == "Update the package."
    assert props["firstSeen"] == "2026-12-01T00:00:00Z"
    assert props["lastSeen"] == "2026-12-02T00:00:00Z"
    assert props["evidenceEventIds"] == [7, 9]


def test_rules_are_first_use_order(tmp_path):
    db = tmp_path / "photophore.db"
    make_db(db)
    insert(db, "pot.hit", "pot-hit", "high", "decoy:11434", "Decoy hit", "Move it.")
    insert(db, "ai.exposure", "no-auth", "high", "10.0.0.5:9090", "Open AI", "Key it.")
    insert(db, "pot.hit", "pot-hit", "low", "decoy:11435", "Decoy hit again", "Move it.")
    run = sarif.to_sarif(read_findings(db))["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == [
        "PH-DECOY-HIT", "PH-EXPOSED-NOAUTH"]
    assert [r["ruleIndex"] for r in run["results"]] == [0, 1, 0]


def test_deterministic_output(tmp_path):
    db = tmp_path / "photophore.db"
    make_db(db)
    insert(db, "scan.diff", "port-open", "medium", "10.0.0.7:8080",
           "Port 8080 opened", "Close it.")
    rows = read_findings(db)
    a = json.dumps(sarif.to_sarif(rows), indent=2, sort_keys=True)
    b = json.dumps(sarif.to_sarif(rows), indent=2, sort_keys=True)
    assert a == b


def test_empty_database(tmp_path):
    db = tmp_path / "photophore.db"
    make_db(db)
    doc = sarif.to_sarif(read_findings(db))
    run = doc["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []


def test_script_end_to_end(tmp_path):
    db = tmp_path / "photophore.db"
    out = tmp_path / "findings.sarif"
    make_db(db)
    insert(db, "ai.exposure", "no-auth", "high", "10.0.0.5:9090",
           "Open AI service", "Set the key.")
    result = run_script("--db", str(db), "--out", str(out))
    assert result.returncode == 0, result.stderr
    assert out.exists()
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == 1


def test_script_state_all_includes_open_and_resolved(tmp_path):
    db = tmp_path / "photophore.db"
    make_db(db)
    insert(db, "ai.exposure", "no-auth", "high", "10.0.0.5:9090",
           "Open AI service", "Set the key.", state="open")
    insert(db, "scan.diff", "port-open", "medium", "10.0.0.7:8080",
           "Port opened", "Close it.", state="resolved")

    open_only = run_script("--db", str(db))
    assert open_only.returncode == 0
    assert len(json.loads(open_only.stdout)["runs"][0]["results"]) == 1

    all_states = run_script("--db", str(db), "--state", "all")
    assert all_states.returncode == 0
    results = json.loads(all_states.stdout)["runs"][0]["results"]
    assert len(results) == 2
    assert {r["properties"]["state"] for r in results} == {"open", "resolved"}


def test_script_missing_database_is_usage_error(tmp_path):
    missing = tmp_path / "absent.db"
    result = run_script("--db", str(missing))
    assert result.returncode == 2
    assert "no database" in result.stderr
