"""Typed read tool registry, caps, pagination, manifest and audit."""
import json
import os
import stat
import threading
from pathlib import Path

import pytest

from app import config, tools
from app import db as dbmod
from app import mcp


@pytest.fixture()
def tool_hub(tmp_path, monkeypatch):
    from app import keystore  # noqa: F401 - ensure the test KEK is ready

    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("PHOTOPHORE_DATA", str(data))
    monkeypatch.setattr(config, "DATA_DIR", data)
    monkeypatch.setattr(config, "DB_PATH", data / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", data / "drops")
    dbmod._local = threading.local()
    dbmod.init_schema()
    conn = dbmod.get_conn()
    conn.execute(
        "INSERT INTO sensors (site_id, name, kind, label, interval_s, created_at) "
        "VALUES (1, 'scanner-1', 'scanner', '', 900, '2026-12-12T00:00:00Z')")
    for i in range(300):
        conn.execute(
            "INSERT INTO events (site_id, sensor_pk, event_id, ts, received_at, kind, severity, "
            "target, summary, data) VALUES (1, 1, ?, '2026-12-12T17:00:00Z', "
            "'2026-12-12T17:00:01Z', 'scan.host', 'info', ?, ?, '{}')",
            (f"ev-{i}", f"192.168.1.{i % 250 + 1}", "s" * 800))
    conn.commit()
    mcp.configure(None)
    yield conn, data
    conn.close()
    dbmod._local = threading.local()
    mcp.configure(None)


def test_registry_has_one_typed_entry_per_tool():
    assert set(tools.TOOL_SPECS) == {
        "list_findings", "get_finding", "decision_queue", "list_sensors", "list_events", "inventory",
        "audit_status", "integration_status", "asset_drift", "network_advisories",
        "code_evidence", "evidence_chain",
    } == set(tools.TOOL_FUNCS)
    for name, spec in tools.TOOL_SPECS.items():
        assert spec.name == name
        assert spec.description.strip()
        assert spec.tag in tools.TAGS
        assert spec.tag == "read"
        assert isinstance(spec.row_cap, int) and spec.row_cap > 0
        assert isinstance(spec.byte_cap, int) and spec.byte_cap > 0
        assert spec.sources
        assert isinstance(spec.args, tuple)
        assert all(isinstance(arg, tools.ArgSpec) for arg in spec.args)
        for arg in spec.args:
            assert arg.type in ("integer", "string", "boolean")
            if arg.enum:
                assert arg.type == "string"
        definition = tools.tool_definition(spec)
        assert definition["name"] == name
        assert definition["description"] == spec.description
        assert definition["inputSchema"]["type"] == "object"
        assert definition["annotations"]["readOnlyHint"] is True
        if spec.pagination is not None:
            assert spec.pagination.max_limit <= tools.MAX_LIMIT
            limit_arg = next(a for a in spec.args if a.name == spec.pagination.limit_arg)
            assert limit_arg.maximum == spec.pagination.max_limit
            offset_arg = next(a for a in spec.args if a.name == spec.pagination.offset_arg)
            assert offset_arg.minimum == 0


def test_tool_descriptions_are_hashed_over_full_text():
    prefix = "x" * 200
    a = tools.description_hash(prefix + " alpha")
    b = tools.description_hash(prefix + " beta")
    assert a != b
    assert len(a) == 64
    spec = tools.ToolSpec(
        "demo", prefix + " alpha", (tools.ArgSpec("limit", "integer", minimum=1, maximum=5),),
        "read", 1, 1024, tools.Pagination(max_limit=5), ("demo",))
    doc = tools.manifest_document({"demo": spec})
    assert doc["tools"]["demo"]["description_sha256"] == a
    path = Path(os.environ["PHOTOPHORE_DATA"]) / "manifest.json"
    path.write_text(json.dumps(doc))
    assert tools.verify_manifest(path, {"demo": spec})["tools"]["demo"]["version"] == 1
    changed = tools.ToolSpec(
        "demo", prefix + " beta", spec.args, "read", 1, 1024, spec.pagination, spec.sources)
    with pytest.raises(tools.ManifestError) as exc:
        tools.verify_manifest(path, {"demo": changed})
    assert "demo" in str(exc.value) and "version" in str(exc.value)


def test_manifest_matches_registry_and_start_refuses_a_changed_description(tmp_path, monkeypatch, capsys):
    assert tools.verify_manifest()["schema"] == tools.MANIFEST_SCHEMA
    doc = json.loads(tools.MANIFEST_PATH.read_text())
    doc["tools"]["list_findings"]["description_sha256"] = "0" * 64
    bad = tmp_path / "manifest.json"
    bad.write_text(json.dumps(doc))
    monkeypatch.setattr(tools, "MANIFEST_PATH", bad)
    with pytest.raises(tools.ManifestError) as exc:
        tools.verify_manifest()
    assert "list_findings" in str(exc.value)
    assert mcp.main([]) == 2
    err = capsys.readouterr().err
    assert "refusing to start" in err and "list_findings" in err


def test_manifest_requires_a_version_and_known_tool(tmp_path):
    doc = tools.manifest_document()
    doc["tools"]["list_findings"]["version"] = 0
    path = tmp_path / "m.json"
    path.write_text(json.dumps(doc))
    with pytest.raises(tools.ManifestError):
        tools.verify_manifest(path)
    doc = tools.manifest_document()
    doc["tools"]["removed_tool"] = {"version": 1, "description_sha256": "a" * 64}
    path.write_text(json.dumps(doc))
    with pytest.raises(tools.ManifestError):
        tools.verify_manifest(path)


def test_every_result_carries_age_not_checked_and_provenance(tool_hub):
    conn, _data = tool_hub
    doc = tools.tool_list_events(conn, {"limit": 2})["structuredContent"]
    assert doc["data_age_seconds"] is not None
    assert isinstance(doc["not_checked"], list) and doc["not_checked"]
    assert doc["provenance"]["tool"] == "list_events"
    assert doc["provenance"]["tag"] == "read"
    assert "events" in doc["provenance"]["sources"]
    audit = tools.tool_audit_status(conn, {})["structuredContent"]
    assert "data_age_seconds" in audit and audit["provenance"]["tool"] == "audit_status"


def test_pagination_uses_limit_and_offset(tool_hub):
    _conn, _data = tool_hub
    first = mcp.call_tool("list_events", {"limit": 5, "offset": 0})
    second = mcp.call_tool("list_events", {"limit": 5, "offset": 5})
    assert first["isError"] is False and second["isError"] is False
    a = {e["id"] for e in first["structuredContent"]["events"]}
    b = {e["id"] for e in second["structuredContent"]["events"]}
    assert len(a) == len(b) == 5 and not (a & b)
    assert first["structuredContent"]["truncated"] is True
    assert first["structuredContent"]["offset"] == 0
    assert second["structuredContent"]["offset"] == 5
    assert mcp.call_tool("list_events", {"offset": -1})["isError"] is True
    assert mcp.call_tool("list_events", {"offset": tools.MAX_OFFSET + 1})["isError"] is True


def test_no_bulk_pulls_row_caps_and_byte_caps(tool_hub):
    _conn, _data = tool_hub
    for name in ("list_findings", "list_sensors", "list_events", "inventory"):
        assert mcp.call_tool(name, {"limit": tools.MAX_LIMIT + 1})["isError"] is True
        assert mcp.call_tool(name, {"limit": 0})["isError"] is True
    # 300 events with 800-char summaries exceed the 128 KiB byte cap.
    result = mcp.call_tool("list_events", {"limit": 500})
    assert result["isError"] is True
    assert "byte cap" in result["structuredContent"]["error"]
    small = mcp.call_tool("list_events", {"limit": 20})
    assert small["isError"] is False
    text = small["content"][0]["text"]
    assert len(text.encode("utf-8")) <= tools.TOOL_SPECS["list_events"].byte_cap
    assert tools.count_rows("list_events", small["structuredContent"]) <= tools.TOOL_SPECS["list_events"].row_cap


def test_audit_jsonl_has_required_fields_and_mode(tool_hub):
    _conn, data = tool_hub
    result = mcp.call_tool("list_events", {"limit": 3, "kind": "scan.host"})
    assert result["isError"] is False
    path = data / tools.AUDIT_FILENAME
    assert path.is_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    lines = path.read_text().splitlines()
    assert lines
    row = json.loads(lines[-1])
    assert row["profile"] == "local-full"
    assert row["tool"] == "list_events"
    assert row["args"] == {"limit": 3, "kind": "scan.host"}
    assert row["row_count"] == 3
    assert row["bytes_returned"] == len(result["content"][0]["text"].encode("utf-8"))
    assert row["is_error"] is False


@pytest.mark.parametrize("kind,data", [
    ("web.exposure", {"code": "admin-no-auth"}),
    ("vuln.validated", {"cve": "CVE-2026-0001", "severity": "low"}),
    ("hv.posture", {"code": "nic-firewall-off"}),
])
def test_pending_events_counts_every_kind_that_derive_folds(tool_hub, kind, data):
    from app import findings

    conn, _ = tool_hub
    assert tools._pending_events(conn) == 300  # scan.host closes findings, so it counts too
    findings.derive(conn)
    conn.execute(
        "INSERT INTO events (site_id, sensor_pk, event_id, ts, received_at, kind, severity, "
        "target, summary, data) VALUES (1, 1, ?, '2026-12-12T17:00:00Z', "
        "'2026-12-12T17:00:01Z', ?, 'high', '192.168.1.20:8080', 'new', ?)",
        (f"ev-{kind}", kind, json.dumps(data)))
    conn.commit()
    assert tools._pending_events(conn) == 1
    findings.derive(conn)
    assert tools._pending_events(conn) == 0
