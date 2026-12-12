"""MCP inventory: read initialize and tools/list once, then diff the tools."""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "scanner"))

from photophore_scanner.checks import Checker, load_checks  # noqa: E402
from photophore_scanner.probe import Prober  # noqa: E402
from photophore_scanner.state import changes, snapshot  # noqa: E402


class _Scope:
    def may_probe(self, ip, port):
        return ip == "127.0.0.1"


class _Handler(BaseHTTPRequestHandler):
    methods: list[str] = []
    sse = False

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
        if method == "initialize":
            payload = {"jsonrpc": "2.0", "id": 1, "result": {
                "protocolVersion": "2026-07-28", "capabilities": {},
                "serverInfo": {"name": "test", "version": "1"}}}
            if _Handler.sse:
                text = "event: message\ndata: " + json.dumps(payload) + "\n\n"
                self._send(200, text.encode(), "text/event-stream")
            else:
                self._send(200, json.dumps(payload).encode(), headers={"Mcp-Session-Id": "abc"})
        elif method == "tools/list":
            if self.headers.get("mcp-session-id") != "abc" and not _Handler.sse:
                self._send(400)
                return
            payload = {"jsonrpc": "2.0", "id": 2, "result": {"tools": [
                {"name": "read_file", "description": "read", "inputSchema": {"type": "object"}},
                {"name": "http_get", "description": "fetch", "inputSchema": {"type": "object"}},
            ]}}
            if _Handler.sse:
                text = "data: " + json.dumps(payload) + "\n\n"
                self._send(200, text.encode(), "text/event-stream")
            else:
                self._send(200, json.dumps(payload).encode())
        else:
            self._send(404)


def _serve(sse=False):
    _Handler.methods = []
    _Handler.sse = sse
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def test_mcp_tools_are_read_once_and_hashed():
    server, port = _serve()
    try:
        checker = Checker(Prober(_Scope()), load_checks(ROOT / "sensors/scanner/checks"))
        svc = checker.inspect("127.0.0.1", port)
        assert svc is not None and svc.service == "mcp-http"
        assert set(svc.mcp_tools) == {"read_file", "http_get"}
        assert all(len(v) == 16 for v in svc.mcp_tools.values())
        assert any(f.code == "mcp-no-auth" and f.severity == "high" for f in svc.findings)
        assert "tools/call" not in _Handler.methods
        assert _Handler.methods.count("initialize") == 1
        assert _Handler.methods.count("tools/list") == 1
    finally:
        server.shutdown()


def test_sse_mcp_answer_is_parsed():
    server, port = _serve(sse=True)
    try:
        checker = Checker(Prober(_Scope()), load_checks(ROOT / "sensors/scanner/checks"))
        svc = checker.inspect("127.0.0.1", port)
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

    before = snap({"read_file": "a" * 16})
    after = snap({"read_file": "a" * 16, "run_shell": "b" * 16})
    found = [c for c in changes(before, after) if c[4].get("change") == "mcp-tools-changed"]
    assert len(found) == 1
    assert found[0][1] == "medium" and "run_shell" in found[0][4]["raw_tools"]
