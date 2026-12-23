"""Protocol conformance for the Photophore MCP stdio server.

The cases follow the PhrourRepograph server tests (tests/test_mcp.py and
tests/test_mcp2026.py in that repository), rewritten for Photophore. Nothing
is imported from Repograph. Two eras share one pipe:

- modern 2026-07-28: stateless, per-request `_meta` protocol version,
  `server/discover`, -32022 with the supported list, `resultType`, `ttlMs`
  and `cacheScope` on results, no `ping` and no `initialize`;
- legacy 2025-11-25: `initialize` negotiates, plain requests are served
  without a handshake.

Most cases call `app.mcp.handle` directly. The subprocess cases run
`python -m app.mcp` and prove that stdout carries JSON-RPC only.
"""
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from app.version import VERSION

ROOT = Path(__file__).resolve().parent.parent

MODERN = "2026-07-28"
LEGACY = "2025-11-25"
SUPPORTED = [MODERN, LEGACY]
ERR_UNSUPPORTED_VERSION = -32022
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
MODERN_META = {
    META_VERSION: MODERN,
    "io.modelcontextprotocol/clientInfo": {"name": "pytest", "version": "0"},
    "io.modelcontextprotocol/clientCapabilities": {},
}

BASE_TOOLS = {
    "list_findings",
    "get_finding",
    "decision_queue",
    "list_sensors",
    "list_events",
    "inventory",
    "audit_status",
    "integration_status",
}
# Valid arguments per pair tool, so a gating test fails on the pair state and
# not on argument checks.
PAIR_ARGS = {"evidence_chain": {"vuln_id": "GHSA-0000-0000-0000"}}
PAIR_TOOLS = {
    "asset_drift": "photophore+repograph",
    "network_advisories": "photophore+exploitgraph",
    "code_evidence": "repograph+exploitgraph",
    "evidence_chain": "all-three",
}


def _point_at(monkeypatch, data_dir: Path) -> None:
    """Point both the environment and the imported config at one data dir."""
    from app import config, db as dbmod

    monkeypatch.setenv("PHOTOPHORE_DATA", str(data_dir))
    monkeypatch.setattr(config, "DATA_DIR", data_dir)
    monkeypatch.setattr(config, "DB_PATH", data_dir / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", data_dir / "drops")
    dbmod._local = threading.local()


@pytest.fixture()
def empty_dir(tmp_path, monkeypatch):
    """A data dir with no database: a fresh install before first start."""
    data = tmp_path / "empty"
    data.mkdir()
    _point_at(monkeypatch, data)
    return data


@pytest.fixture()
def seeded_dir(tmp_path, monkeypatch):
    """A data dir with the hub schema and no integration runs."""
    from app import db as dbmod

    data = tmp_path / "seeded"
    data.mkdir()
    _point_at(monkeypatch, data)
    dbmod.init_schema()
    dbmod.get_conn().close()
    dbmod._local = threading.local()
    return data


def handle(message):
    from app.mcp import handle as server_handle

    return server_handle(message)


def request(method, params=None, msg_id=1):
    message = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        message["params"] = params
    return handle(message)


def modern(method, params=None, msg_id=1, meta=None):
    params = dict(params or {})
    params["_meta"] = dict(MODERN_META if meta is None else meta)
    return request(method, params, msg_id)


def call_tool(name, arguments=None, era="legacy"):
    params = {"name": name, "arguments": dict(arguments or {})}
    if era == "modern":
        return modern("tools/call", params)
    return request("tools/call", params)


def tool_text(result):
    content = result["content"]
    assert content and content[0]["type"] == "text"
    return content[0]["text"]


# Legacy era, 2025-11-25.


def test_initialize_handshake(empty_dir):
    result = request("initialize", {"protocolVersion": LEGACY, "capabilities": {},
                                    "clientInfo": {"name": "t"}})["result"]
    assert result["protocolVersion"] == LEGACY
    assert "photophore" in result["serverInfo"]["name"]
    assert result["serverInfo"]["version"] == VERSION
    assert "tools" in result["capabilities"]


@pytest.mark.parametrize("version", ["2024-11-05", "2025-03-26", "2025-06-18", "1999-01-01",
                                     "nonsense-version"])
def test_initialize_negotiates_unsupported_version_to_legacy(seeded_dir, version):
    reply = request("initialize", {"protocolVersion": version, "capabilities": {},
                                   "clientInfo": {"name": "t"}})
    assert "result" in reply, reply
    result = reply["result"]
    assert result["protocolVersion"] == LEGACY
    assert result["capabilities"]["tools"] == {"listChanged": False}
    assert result["serverInfo"]["name"] == "photophore"
    tools = request("tools/list", msg_id=2)["result"]["tools"]
    assert {tool["name"] for tool in tools} >= BASE_TOOLS


def test_initialize_with_modern_version_points_at_discover(empty_dir):
    error = request("initialize", {"protocolVersion": MODERN})["error"]
    assert error["code"] == -32602
    assert "server/discover" in error["message"]
    assert error["data"]["supported"] == SUPPORTED


@pytest.mark.parametrize("method", ["notifications/initialized", "notifications/cancelled",
                                    "tools/list"])
def test_notifications_get_no_response(empty_dir, method):
    # A message without an id is a notification, whatever its method.
    assert handle({"jsonrpc": "2.0", "method": method}) is None


def test_legacy_ping(empty_dir):
    assert request("ping")["result"] == {}


def test_unknown_method_is_minus_32601(empty_dir):
    assert request("does/not/exist")["error"]["code"] == -32601


def test_invalid_request_is_minus_32600(empty_dir):
    reply = handle({"id": 7, "method": "tools/list"})  # no jsonrpc member
    assert reply["error"]["code"] == -32600
    reply = handle({"jsonrpc": "2.0", "id": 8, "method": 42})
    assert reply["error"]["code"] == -32600


def test_tools_list_shape_and_annotations(seeded_dir):
    tools = request("tools/list")["result"]["tools"]
    names = [tool["name"] for tool in tools]
    assert len(names) == len(set(names)), "duplicate tool names"
    assert BASE_TOOLS <= set(names)
    for tool in tools:
        assert tool["description"].strip()
        assert tool["inputSchema"]["type"] == "object"
        annotations = tool["annotations"]
        assert annotations["readOnlyHint"] is True
        assert annotations.get("destructiveHint", False) is False


def test_legacy_plain_requests_are_served_without_handshake(seeded_dir):
    result = call_tool("list_findings")["result"]
    assert result["isError"] is False
    assert "resultType" not in result  # the era marker is modern only
    payload = json.loads(tool_text(result))
    engine = payload["engine"]
    engine_text = json.dumps(engine) if isinstance(engine, dict) else str(engine)
    assert "photophore" in engine_text
    assert VERSION in engine_text
    assert isinstance(payload["not_checked"], list)


# Modern era, 2026-07-28.


def test_discover_advertises_versions_and_identity(empty_dir):
    result = modern("server/discover", meta={})["result"]
    assert result["resultType"] == "complete"
    assert result["supportedVersions"] == SUPPORTED
    assert "tools" in result["capabilities"]
    info = result["_meta"][META_SERVER_INFO]
    assert "photophore" in info["name"]
    assert info["version"] == VERSION
    assert result["ttlMs"] > 0
    assert result["cacheScope"] == "private"
    assert result["instructions"].strip()


def test_discover_works_without_params(empty_dir):
    # server/discover is also the stdio probe that comes before any other request.
    result = request("server/discover")["result"]
    assert result["supportedVersions"] == SUPPORTED


@pytest.mark.parametrize("version", ["1999-01-01", "2025-06-18"])
def test_discover_rejects_unknown_version_with_supported_list(empty_dir, version):
    error = modern("server/discover", meta={META_VERSION: version})["error"]
    assert error["code"] == ERR_UNSUPPORTED_VERSION
    assert error["data"]["supported"] == SUPPORTED
    assert error["data"]["requested"] == version


def test_modern_request_with_unsupported_version_is_refused(seeded_dir):
    error = modern("tools/call", {"name": "list_findings", "arguments": {}},
                   meta={META_VERSION: "2025-06-18"})["error"]
    assert error["code"] == ERR_UNSUPPORTED_VERSION
    assert error["data"]["supported"] == SUPPORTED


def test_modern_tools_list_carries_cache_and_result_type(seeded_dir):
    result = modern("tools/list")["result"]
    assert result["resultType"] == "complete"
    assert result["ttlMs"] > 0
    assert result["cacheScope"] == "private"
    assert result["_meta"][META_SERVER_INFO]["version"] == VERSION
    assert BASE_TOOLS <= {tool["name"] for tool in result["tools"]}
    assert all(tool["annotations"]["readOnlyHint"] is True for tool in result["tools"])


def test_modern_tools_call_is_complete(seeded_dir):
    result = call_tool("list_findings", era="modern")["result"]
    assert result["resultType"] == "complete"
    assert result["isError"] is False
    assert result["_meta"][META_SERVER_INFO]["name"]


def test_modern_ping_is_gone(empty_dir):
    error = modern("ping")["error"]
    assert error["code"] == -32601
    assert MODERN in error["message"]


def test_modern_initialize_is_gone(empty_dir):
    error = modern("initialize", {"protocolVersion": MODERN})["error"]
    assert error["code"] == -32601


def test_modern_unknown_method_is_minus_32601(empty_dir):
    assert modern("does/not/exist")["error"]["code"] == -32601


# Tool errors are results, never a traceback.


@pytest.mark.parametrize("era", ["legacy", "modern"])
@pytest.mark.parametrize("name,arguments", [
    ("list_findings", {"limit": "lots"}),
    ("list_findings", {"limit": -1}),
    ("list_events", {"limit": "lots"}),
    ("get_finding", {}),
])
def test_bad_tool_argument_is_an_error_result(seeded_dir, era, name, arguments):
    reply = call_tool(name, arguments, era=era)
    assert "error" not in reply, reply
    result = reply["result"]
    assert result["isError"] is True
    text = tool_text(result)
    assert text.strip()
    assert "Traceback" not in text


def test_unknown_tool_is_refused(seeded_dir):
    reply = call_tool("drop_tables")
    if "error" in reply:
        assert reply["error"]["code"] == -32602
    else:
        assert reply["result"]["isError"] is True


def test_tools_call_without_a_name_is_invalid_params(seeded_dir):
    assert request("tools/call", {"arguments": {}})["error"]["code"] == -32602


# Pair gating.


@pytest.mark.parametrize("era", ["legacy", "modern"])
def test_pair_tools_absent_on_empty_data_dir(empty_dir, era):
    reply = request("tools/list") if era == "legacy" else modern("tools/list")
    names = {tool["name"] for tool in reply["result"]["tools"]}
    assert not names & set(PAIR_TOOLS), names & set(PAIR_TOOLS)


def test_pair_tools_absent_with_schema_but_no_runs(seeded_dir):
    names = {tool["name"] for tool in request("tools/list")["result"]["tools"]}
    assert not names & set(PAIR_TOOLS)


@pytest.mark.parametrize("name,pair_id", sorted(PAIR_TOOLS.items()))
def test_inactive_pair_tool_call_names_state_and_next_step(seeded_dir, name, pair_id):
    from app.integrations import pairs

    result = call_tool(name, PAIR_ARGS.get(name))["result"]
    assert result["isError"] is True
    text = tool_text(result)
    assert "Traceback" not in text
    assert pair_id in text
    # The answer says why: the pair state and the next step, never a clean empty list.
    assert any(state in text for state in (pairs.READY, pairs.MISSING))
    assert "next_step" in text or "next step" in text.lower()


def test_integration_status_lists_the_four_pairs(seeded_dir):
    result = call_tool("integration_status")["result"]
    assert result["isError"] is False
    text = tool_text(result)
    for pair_id in PAIR_TOOLS.values():
        assert pair_id in text


# The real process: stdout carries JSON-RPC only.


def _run_server(data_dir: Path, lines: list[str], tmp_path: Path):
    env = dict(os.environ)
    env["PHOTOPHORE_DATA"] = str(data_dir)
    env["PHOTOPHORE_KEK_FILE"] = str(tmp_path / "kek" / "hub.kek")
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return subprocess.run(
        [sys.executable, "-m", "app.mcp"],
        input="".join(line + "\n" for line in lines),
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
        timeout=60,
    )


SESSION = [
    {"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
    {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": LEGACY}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
     "params": {"name": "list_findings", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
     "params": {"name": "list_findings", "arguments": {"limit": "lots"}}},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
     "params": {"name": "asset_drift", "arguments": {}, "_meta": MODERN_META}},
    {"jsonrpc": "2.0", "id": 7, "method": "bogus"},
]


def _check_stdout_is_jsonrpc_only(proc):
    assert proc.returncode == 0, proc.stderr
    replies = []
    for line in proc.stdout.splitlines():
        assert line.strip(), "blank line on stdout"
        reply = json.loads(line)  # anything else on stdout breaks the client
        assert reply["jsonrpc"] == "2.0"
        assert ("result" in reply) != ("error" in reply)
        replies.append(reply)
    assert "Traceback" not in proc.stdout
    return replies


def test_subprocess_session_on_empty_dir_is_jsonrpc_only(tmp_path, empty_dir):
    _subprocess_session(tmp_path, empty_dir)


def test_subprocess_session_on_seeded_dir_is_jsonrpc_only(tmp_path, seeded_dir):
    _subprocess_session(tmp_path, seeded_dir)


def _subprocess_session(tmp_path, data):
    lines = [json.dumps(message) for message in SESSION]
    lines.insert(3, "{this is not json")
    proc = _run_server(data, lines, tmp_path)
    replies = _check_stdout_is_jsonrpc_only(proc)

    # Seven requests with an id plus the malformed line; the notification gets nothing.
    assert len(replies) == 8, replies
    by_id = {reply["id"]: reply for reply in replies if reply["id"] is not None}
    parse_errors = [reply for reply in replies if reply["id"] is None]
    assert len(parse_errors) == 1 and parse_errors[0]["error"]["code"] == -32700

    assert by_id[1]["result"]["supportedVersions"] == SUPPORTED
    assert by_id[2]["result"]["protocolVersion"] == LEGACY
    names = {tool["name"] for tool in by_id[3]["result"]["tools"]}
    assert BASE_TOOLS <= names
    assert not names & set(PAIR_TOOLS)
    assert "isError" in by_id[4]["result"]  # a missing database is an error result, not a crash
    assert by_id[5]["result"]["isError"] is True
    assert by_id[6]["result"]["isError"] is True
    assert by_id[6]["result"]["resultType"] == "complete"
    assert by_id[7]["error"]["code"] == -32601


def test_subprocess_never_creates_the_database(tmp_path, empty_dir):
    # Read-only: a missing database stays missing.
    lines = [json.dumps(message) for message in SESSION]
    _check_stdout_is_jsonrpc_only(_run_server(empty_dir, lines, tmp_path))
    assert not (empty_dir / "photophore.db").exists()
    assert list(empty_dir.iterdir()) == []


def test_subprocess_exits_cleanly_on_empty_input(tmp_path, empty_dir):
    proc = _run_server(empty_dir, [], tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""
