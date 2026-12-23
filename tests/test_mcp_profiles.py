"""Server-side MCP need-to-know profiles, redaction and per-call audit."""
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from app import config, db as dbmod, mcp, mcp_profiles, tools

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def clean_profile(monkeypatch):
    monkeypatch.delenv(mcp_profiles.PROFILE_ENV, raising=False)
    monkeypatch.delenv(mcp_profiles.PSEUDONYM_ENV, raising=False)
    mcp.configure(None)
    yield
    mcp.configure(None)


@pytest.fixture()
def hub(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("PHOTOPHORE_DATA", str(data))
    monkeypatch.setattr(config, "DATA_DIR", data)
    monkeypatch.setattr(config, "DB_PATH", data / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", data / "drops")
    dbmod._local = threading.local()
    dbmod.init_schema()
    conn = dbmod.get_conn()
    # A real hub makes server_secret on its first run; the cloud profile keys on it.
    conn.execute("INSERT INTO settings (key, value) VALUES ('server_secret', 'test-wrapped-secret')")
    conn.execute(
        "INSERT INTO sensors (site_id, name, kind, label, interval_s, created_at) "
        "VALUES (1, 'scanner-1', 'scanner', 'lab scanner', 900, '2026-12-12T00:00:00Z')")
    conn.execute(
        "INSERT INTO events (site_id, sensor_pk, event_id, ts, received_at, kind, severity, target, "
        "summary, data) VALUES (1, 1, 'run-1', '2026-12-12T16:00:00Z', '2026-12-12T16:00:01Z', "
        "'scan.run', 'info', '192.168.1.0/24', 'discovery done', "
        "'{\"check\":\"discovery\",\"result_count\":1}')")
    conn.execute(
        "INSERT INTO events (site_id, sensor_pk, event_id, ts, received_at, kind, severity, target, "
        "summary, data) VALUES (1, 1, 'host-1', '2026-12-12T16:00:02Z', '2026-12-12T16:00:03Z', "
        "'scan.host', 'info', '192.168.1.20', 'host up', ?)",
        (json.dumps({"raw_services": "11434\thttp\tollama\t0.12.6",
                     "mac": "aa:bb:cc:dd:ee:ff", "vendor": "test", "ai_ports": []}),))
    conn.execute(
        "INSERT INTO findings (key, kind, severity, target, title, fix, evidence_event_ids, state, "
        "first_seen, last_seen) VALUES ('k1', 'ai.exposure', 'high', '192.168.1.20:11434', "
        "'Ollama answers without auth', 'Bind to loopback.', '[]', 'open', "
        "'2026-12-12T16:00:02Z', '2026-12-12T16:00:02Z')")
    conn.commit()
    yield conn, data
    conn.close()
    dbmod._local = threading.local()


def call(name, arguments=None):
    reply = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": name, "arguments": arguments or {}}})
    assert "result" in reply, reply
    return reply["result"]


def test_profile_resolution_precedence_and_validation(hub):
    conn, _data = hub
    assert mcp_profiles.resolve_profile(None, env={}) == "local-full"
    assert mcp_profiles.resolve_profile(None, env={mcp_profiles.PROFILE_ENV: "observer"}) == "observer"
    assert mcp_profiles.resolve_profile(
        None, explicit="local-full", env={mcp_profiles.PROFILE_ENV: "observer"}) == "local-full"
    conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)",
                 (mcp_profiles.PROFILE_SETTING, "cloud-need-to-know"))
    conn.commit()
    assert mcp_profiles.resolve_profile(conn, env={}) == "cloud-need-to-know"
    assert mcp_profiles.resolve_profile(
        conn, env={mcp_profiles.PROFILE_ENV: "observer"}) == "observer"
    with pytest.raises(mcp_profiles.ProfileError):
        mcp_profiles.resolve_profile(None, explicit="admin")


def test_a_client_cannot_select_a_profile(hub, monkeypatch):
    # Server says observer in the environment; a client asks for local-full.
    monkeypatch.setenv(mcp_profiles.PROFILE_ENV, "observer")
    reply = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "list_findings", "arguments": {"profile": "local-full", "limit": 1},
        "profile": "local-full",
        "_meta": {"profile": "local-full"}}})
    doc = reply["result"]["structuredContent"]
    assert doc["profile"] == "observer"
    assert doc["findings"] == []
    assert "192.168.1.20" not in reply["result"]["content"][0]["text"]

    monkeypatch.delenv(mcp_profiles.PROFILE_ENV)
    modern = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "list_findings", "arguments": {}, "profile": "observer",
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "profile": "observer"}}})
    doc = modern["result"]["structuredContent"]
    assert "profile" not in doc
    assert doc["findings"] and doc["findings"][0]["target"] == "192.168.1.20:11434"


def test_observer_returns_counts_and_statuses_only(hub):
    mcp.configure("observer")
    for name, arguments in (("list_findings", {}), ("decision_queue", {}), ("list_sensors", {}), ("list_events", {}),
                            ("inventory", {}), ("audit_status", {}), ("integration_status", {})):
        result = call(name, arguments)
        assert result["isError"] is False, (name, result)
        doc = result["structuredContent"]
        assert doc["profile"] == "observer"
        assert "data_age_seconds" in doc and isinstance(doc["not_checked"], list)
        assert doc["provenance"]["profile"] == "observer"
        text = result["content"][0]["text"]
        assert "192.168.1.20" not in text, name
        assert "Ollama answers" not in text, name
        assert any("observer profile" in note for note in doc["not_checked"]), name
    findings = call("list_findings")["structuredContent"]
    assert findings["findings"] == [] and findings["returned"] == 0
    assert findings["total"] == 1 and findings["counts"]["by_severity"]["high"] == 1
    queue = call("decision_queue")["structuredContent"]
    assert queue["findings"] == [] and queue["total"] == 1 and queue["counts"]["by_severity"]["high"] == 1
    events = call("list_events")["structuredContent"]
    assert events["events"] == [] and events["total"] == 2
    inv = call("inventory")["structuredContent"]
    assert inv["hosts"] == [] and inv["total"] == 1
    sensors = call("list_sensors")["structuredContent"]
    assert sensors["sensors"] == [] and sensors["total"] == 1
    refused = call("get_finding", {"id": 1})
    assert refused["isError"] is True
    assert "observer" in refused["structuredContent"]["error"]
    assert "192.168.1.20" not in refused["content"][0]["text"]


def test_cloud_need_to_know_returns_counts_and_says_cases_are_absent(hub):
    mcp.configure("cloud-need-to-know")
    for name in ("list_findings", "decision_queue", "list_sensors", "list_events", "inventory", "audit_status",
                 "integration_status"):
        result = call(name, {})
        assert result["isError"] is False, (name, result)
        doc = result["structuredContent"]
        assert doc["profile"] == "cloud-need-to-know"
        assert doc["shared_cases"] == {"total": 0, "returned": 0, "items": []}
        notes = " ".join(doc["not_checked"])
        assert "no shared cases are returned" in notes  # no cases table, or no shared marker
        assert "HMAC pseudonym" in notes and "not prefix-preserving" in notes
        text = result["content"][0]["text"]
        assert "192.168.1.20" not in text and "Ollama answers" not in text, name
        assert "data_age_seconds" in doc and doc["provenance"]["profile"] == "cloud-need-to-know"
    findings = call("list_findings")["structuredContent"]
    assert findings["findings"] == [] and findings["total"] == 1
    events = call("list_events")["structuredContent"]
    assert events["events"] == [] and events["total"] == 2
    refused = call("get_finding", {"id": 1})
    assert refused["isError"] is True
    assert "cloud-need-to-know" in refused["structuredContent"]["error"]
    assert "no shared cases are returned" in " ".join(refused["structuredContent"]["not_checked"])
    assert refused["structuredContent"]["shared_cases"]["total"] == 0


def test_keyed_hmac_pseudonyms_hide_ips_and_hostnames():
    key = b"test-key-a"
    text = "host 192.168.1.20 and nas.local and decoy:11434 and assess.sef.json"
    redacted = mcp_profiles.redact_text(text, key)
    assert "192.168.1.20" not in redacted
    assert "nas.local" not in redacted
    assert "decoy:" not in redacted
    assert "ip-" in redacted and "host-" in redacted
    assert "assess.sef.json" in redacted
    assert mcp_profiles.redact_text(text, key) == redacted
    assert mcp_profiles.redact_text(text, b"test-key-b") != redacted
    nested = mcp_profiles.redact_payload({"target": "192.168.1.20:11434",
                                          "list": ["nas.local", {"ip": "10.0.0.5"}]}, key)
    blob = json.dumps(nested)
    assert "192.168.1.20" not in blob and "10.0.0.5" not in blob and "nas.local" not in blob


def test_cloud_profile_redacts_output_server_side(hub):
    payload = {
        "pairs": [{"id": "p", "state": "active",
                   "note": "192.168.1.20 and nas.local and http://disk.local:8080/x"}],
        "integrations": {},
        "engine": tools.ENGINE,
        "data_age_seconds": 5,
        "not_checked": ["a gap"],
        "provenance": tools.provenance_for("integration_status"),
    }
    result = tools.wrap_payload(payload, tool="integration_status")
    out = mcp_profiles.apply_profile("cloud-need-to-know", "integration_status", result,
                                     conn=None, key=b"k")
    text = out["content"][0]["text"]
    assert "192.168.1.20" not in text
    assert "nas.local" not in text
    assert "disk.local" not in text
    assert "ip-" in text and "host-" in text
    assert out["isError"] is False


def test_pseudonym_key_comes_from_server_side_sources(hub, monkeypatch):
    conn, _data = hub
    conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)",
                 (mcp_profiles.PSEUDONYM_SETTING, "setting-key"))
    conn.commit()
    key_setting = mcp_profiles.pseudonym_key(conn)
    assert b"setting-key" in key_setting
    monkeypatch.setenv(mcp_profiles.PSEUDONYM_ENV, "env-key")
    assert mcp_profiles.pseudonym_key(conn) == b"env-key"

    monkeypatch.delenv(mcp_profiles.PSEUDONYM_ENV)
    mcp.configure(None)
    monkeypatch.setenv(mcp_profiles.PROFILE_ENV, "cloud-need-to-know")
    call("list_findings")
    first = (Path(os.environ["PHOTOPHORE_DATA"]) / tools.AUDIT_FILENAME).read_text().splitlines()[-1]
    row = json.loads(first)
    assert row["profile"] == "cloud-need-to-know"
    assert row["row_count"] == 0 and row["bytes_returned"] > 0


def test_cli_profile_flag_selects_observer_at_start(hub):
    _conn, data = hub
    env = dict(os.environ)
    env["PHOTOPHORE_DATA"] = str(data)
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env.pop(mcp_profiles.PROFILE_ENV, None)
    line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "list_findings", "arguments": {}}})
    proc = subprocess.run([sys.executable, "-m", "app.mcp", "--profile", "observer"],
                          input=line + "\n", capture_output=True, text=True, env=env, cwd=ROOT,
                          timeout=60)
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout.splitlines()[0])["result"]["structuredContent"]
    assert doc["profile"] == "observer" and doc["findings"] == []
    audit = json.loads((data / tools.AUDIT_FILENAME).read_text().splitlines()[-1])
    assert audit["profile"] == "observer" and audit["tool"] == "list_findings"


def test_cloud_profile_refuses_without_a_key(monkeypatch):
    monkeypatch.delenv(mcp_profiles.PSEUDONYM_ENV, raising=False)
    with pytest.raises(LookupError):
        mcp_profiles.pseudonym_key(None)
    result = {"structuredContent": {"items": [{"target": "192.168.1.20"}]}, "isError": False}
    out = mcp_profiles.apply_profile("cloud-need-to-know", "list_findings", result, conn=None)
    assert out["isError"] is True
    assert "192.168.1.20" not in json.dumps(out)


def test_redaction_covers_dict_keys():
    out = mcp_profiles.redact_payload({"192.168.1.20": {"host": "nas.lan"}}, b"k" * 32)
    text = json.dumps(out)
    assert "192.168.1.20" not in text and "nas.lan" not in text
