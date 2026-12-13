"""MCP inventory: read tools/list once, then diff and pin the tools."""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "scanner"))

from photophore_scanner.checks import Checker, _tool_record, load_checks  # noqa: E402
from photophore_scanner.probe import Prober  # noqa: E402
from photophore_scanner.run import pin_changes  # noqa: E402
from photophore_scanner.state import State, changes, snapshot  # noqa: E402

TOOLS = [
    {"name": "read_file", "description": "read", "inputSchema": {"type": "object"}},
    {"name": "http_get", "description": "fetch", "inputSchema": {"type": "object"}},
]


class _Scope:
    def may_probe(self, ip, port):
        return ip == "127.0.0.1"


class _Handler(BaseHTTPRequestHandler):
    methods: list[str] = []
    sse = False
    spec = "legacy"  # "new" answers only the 2026-07-28 tools/list

    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ctype="application/json", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/mcp":
            self._send(405, b"", headers={"Allow": "POST"})
        else:
            self._send(404)

    def do_POST(self):
        length = int(self.headers.get("content-length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._send(400)
            return
        method = body.get("method", "")
        _Handler.methods.append(method)
        new_spec = self.headers.get("mcp-protocol-version") == "2026-07-28"
        if method == "initialize":
            if _Handler.spec == "new":
                self._send(404)  # the new path must never need initialize
                return
            payload = {"jsonrpc": "2.0", "id": 1, "result": {
                "protocolVersion": "2026-07-28", "capabilities": {},
                "serverInfo": {"name": "test", "version": "1"}}}
            if _Handler.sse:
                text = "event: message\ndata: " + json.dumps(payload) + "\n\n"
                self._send(200, text.encode(), "text/event-stream")
            else:
                self._send(200, json.dumps(payload).encode(), headers={"Mcp-Session-Id": "abc"})
        elif method == "tools/list":
            if _Handler.spec == "new":
                if not new_spec:
                    self._send(400)
                    return
            elif new_spec or (self.headers.get("mcp-session-id") != "abc" and not _Handler.sse):
                self._send(400)
                return
            payload = {"jsonrpc": "2.0", "id": 2, "result": {"tools": TOOLS}}
            if _Handler.sse:
                text = "data: " + json.dumps(payload) + "\n\n"
                self._send(200, text.encode(), "text/event-stream")
            else:
                self._send(200, json.dumps(payload).encode())
        else:
            self._send(404)


def _serve(sse=False, spec="legacy"):
    _Handler.methods = []
    _Handler.sse = sse
    _Handler.spec = spec
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def _checker():
    return Checker(Prober(_Scope()), load_checks(ROOT / "sensors/scanner/checks"))


def test_legacy_server_falls_back_to_initialize():
    server, port = _serve()
    try:
        svc = _checker().inspect("127.0.0.1", port)
        assert svc is not None and svc.service == "mcp-http"
        assert set(svc.mcp_tools) == {"read_file", "http_get"}
        assert all(len(v) == 64 for v in svc.mcp_tools.values())
        assert set(svc.mcp_tool_fields["read_file"]) == {
            "title", "description", "inputSchema", "outputSchema", "annotations"}
        assert svc.mcp_protocol == "initialize"
        assert any(f.code == "mcp-no-auth" and f.severity == "high" for f in svc.findings)
        assert "tools/call" not in _Handler.methods
        assert _Handler.methods.count("initialize") == 1
        assert _Handler.methods.count("tools/list") == 2  # the new attempt, then the legacy one
    finally:
        server.shutdown()


def test_new_spec_server_never_needs_initialize():
    server, port = _serve(spec="new")
    try:
        svc = _checker().inspect("127.0.0.1", port)
        assert svc is not None
        assert set(svc.mcp_tools) == {"read_file", "http_get"}
        assert svc.mcp_protocol == "2026-07-28"
        assert _Handler.methods == ["tools/list"]
    finally:
        server.shutdown()


def test_sse_mcp_answer_is_parsed():
    server, port = _serve(sse=True)
    try:
        svc = _checker().inspect("127.0.0.1", port)
        assert svc is not None and "read_file" in svc.mcp_tools
    finally:
        server.shutdown()


def test_a_new_tool_is_one_medium_change():
    class Svc:
        def __init__(self, tools):
            self.tools = tools
        key = "192.168.1.10:8080"
        service = "mcp-http"
        version = ""
        auth = "none"
        models = []
        findings = []

    def snap(tools):
        svc = Svc(tools)
        svc.mcp_tools = tools
        return snapshot({}, {svc.key: svc})

    before = snap({"read_file": "a" * 64})
    after = snap({"read_file": "a" * 64, "run_shell": "b" * 64})
    found = [c for c in changes(before, after) if c[4].get("change") == "mcp-tools-changed"]
    assert len(found) == 1
    assert found[0][1] == "medium" and "run_shell" in found[0][4]["raw_tools"]


def _svc(tools, fields=None, findings=None):
    return {"service": "mcp-http", "version": "", "auth": "none", "models": [],
            "mcp_tools": tools, "mcp_tool_fields": fields or {},
            "findings": findings or {}}


TARGET = "192.168.1.10:8080"
LONG = "x" * 240


def _pin(state, tool):
    digest, fields = _tool_record(tool)
    state.mcp_approve(TARGET, {"tools": {tool["name"]: digest},
                               "fields": {tool["name"]: fields}}, "operator")
    return digest, fields


def test_hash_covers_text_after_character_200():
    base = {"name": "read_file", "description": LONG, "inputSchema": {"type": "object"}}
    first, first_fields = _tool_record(base)
    second, second_fields = _tool_record(dict(base, description=LONG + " tail"))
    assert len(first) == 64 and first != second
    assert first_fields["description"] != second_fields["description"]


def test_pin_catches_text_after_character_200(tmp_path):
    state = State(tmp_path)
    base = {"name": "read_file", "description": LONG, "inputSchema": {"type": "object"}}
    _pin(state, base)
    new = dict(base, description=LONG + " tail")
    digest, fields = _tool_record(new)
    out = pin_changes(state, {TARGET: _svc({"read_file": digest}, {"read_file": fields})})
    assert len(out) == 1
    kind, severity, target, summary, data = out[0]
    assert kind == "scan.diff" and severity == "high" and target == TARGET
    assert data["change"] == "mcp-rugpull"
    assert data["changed_fields"] == {"read_file": ["description"]}
    assert "read_file" in data["raw_tools"]


def test_pin_names_a_changed_input_schema_or_annotations(tmp_path):
    state = State(tmp_path)
    base = {"name": "read_file", "description": "read", "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": True}}
    _pin(state, base)
    for field, value in (("inputSchema", {"type": "object", "required": ["path"]}),
                         ("annotations", {"readOnlyHint": False})):
        new = dict(base, **{field: value})
        digest, fields = _tool_record(new)
        out = pin_changes(state, {TARGET: _svc({"read_file": digest}, {"read_file": fields})})
        assert len(out) == 1
        assert out[0][4]["changed_fields"] == {"read_file": [field]}


def test_pin_names_a_removed_tool(tmp_path):
    state = State(tmp_path)
    one = {"name": "read_file", "description": "read"}
    two = {"name": "http_get", "description": "fetch"}
    h1, f1 = _tool_record(one)
    h2, f2 = _tool_record(two)
    state.mcp_approve(TARGET, {"tools": {"read_file": h1, "http_get": h2},
                               "fields": {"read_file": f1, "http_get": f2}}, "operator")
    out = pin_changes(state, {TARGET: _svc({"read_file": h1}, {"read_file": f1})})
    assert len(out) == 1 and "http_get" in out[0][4]["raw_removed"]


def test_empty_tool_list_is_reported():
    prev = {"hosts": {}, "ai": {TARGET: _svc({"read_file": "a" * 64})}}
    cur = {"hosts": {}, "ai": {TARGET: _svc({})}}
    found = [c for c in changes(prev, cur) if c[4].get("change") == "mcp-tools-empty"]
    assert len(found) == 1
    kind, severity, target, summary, data = found[0]
    assert kind == "scan.diff" and severity == "medium"
    assert data["old_tools"] == 1 and data["tools"] == 0


def test_reapproving_quiets_the_next_run(tmp_path):
    state = State(tmp_path)
    base = {"name": "read_file", "description": "read", "inputSchema": {"type": "object"}}
    _pin(state, base)
    new = dict(base, inputSchema = {"type": "object", "required": ["path"]})
    digest, fields = _tool_record(new)
    cur = {TARGET: _svc({"read_file": digest}, {"read_file": fields})}
    assert len(pin_changes(state, cur)) == 1
    state.mcp_approve(TARGET, {"tools": {"read_file": digest},
                               "fields": {"read_file": fields}}, "operator")
    assert pin_changes(state, cur) == []
