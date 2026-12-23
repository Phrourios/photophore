"""scripts/check.py, the one-file quick check."""
import ast
import importlib.util
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "sensors" / "scanner" / "fixtures"
spec = importlib.util.spec_from_file_location("photophore_check", ROOT / "scripts" / "check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class FakePort:
    """Answers from fixture routes, as tests of the full scanner do."""

    def __init__(self, routes):
        self.routes = routes

    def open(self):
        return True

    def get(self, path):
        for r in self.routes:
            if r["path"] == path and r.get("method", "GET") == "GET":
                body = json.dumps(r["json"]) if "json" in r else r.get("body", "")
                kind = r.get("content_type", "application/json" if "json" in r else "text/plain")
                headers = {k.lower(): v for k, v in r.get("headers", {}).items()}
                return check.Reply(r.get("status", 200), {"content-type": kind, **headers}, body.encode())
        return check.Reply(404, {}, b"not found")


def result(**kw):
    return {"address": "192.168.1.5", "port": 11434, "service": "ollama", "version": "",
            "login": "none", "models": 2, "problems": [], **kw}


def test_rules_and_the_website_copy_are_current():
    done = subprocess.run([sys.executable, ROOT / "scripts" / "sync_check_rules.py", "--verify"],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stdout


def test_version_matches_the_hub():
    from app.version import VERSION
    assert check.VERSION == VERSION


def test_it_parses_as_python_39():
    ast.parse((ROOT / "scripts" / "check.py").read_text(), feature_version=(3, 9))


@pytest.mark.parametrize("path", sorted(FIXTURES.glob("*.json")), ids=lambda p: p.stem)
def test_it_agrees_with_the_scanner_fixtures(path):
    case = json.loads(path.read_text())["positive"]
    got = check.inspect("192.168.1.5", 1, FakePort(case["routes"]))
    want = case["expect"]
    assert got["service"] == want["service"]
    assert got["version"] == want["version"]
    if got["service"] != "open-webui":  # the check reads its sign-in flag, the scanner raises a finding
        assert got["login"] == want["auth"]
    if want["models"]:
        assert got["models"] == len(want["models"])


@pytest.mark.parametrize("features, login, is_open", [
    ({"auth": True, "enable_signup": False}, "required", False),
    ({"auth": True, "enable_signup": True}, "required", True),
    ({"auth": False}, "none", True),
    ({}, "unknown", False),
])
def test_open_webui_sign_in(features, login, is_open):
    routes = [{"path": "/api/config", "json": {"name": "Open WebUI", "version": "1", "features": features}}]
    got = check.inspect("192.168.1.5", 8080, FakePort(routes))
    assert got["login"] == login
    assert check.mark_reach([got], None)[0]["open"] is is_open


@pytest.mark.parametrize("target", ["8.8.8.8", "0.0.0.0/0", "10.0.0.0/8", "192.0.0.0/8", "100.64.0.1",
                                    "169.254.1.1", "::1", "example.com"])
def test_it_refuses_what_is_not_a_small_private_network(target, capsys):
    with pytest.raises(ValueError):
        check.parse_target(target)
    assert check.main([target, "--yes"]) == 2
    assert "check.py:" in capsys.readouterr().err


def test_it_does_not_start_without_consent(monkeypatch, capsys):
    monkeypatch.setattr(check, "scan", lambda *a, **k: pytest.fail("it scanned"))
    monkeypatch.setattr(check.sys, "stdin", open("/dev/null"))
    assert check.main(["192.168.1.0/24"]) == 2
    assert "--yes" in capsys.readouterr().err


def test_skip_removes_addresses(monkeypatch):
    seen = []
    monkeypatch.setattr(check, "scan", lambda targets, *a: seen.extend(targets) or ([], 0, set()))
    assert check.main(["192.168.1.0/29", "--yes", "--skip", "192.168.1.2", "--skip", "192.168.1.4/31"]) == 0
    assert seen == ["192.168.1.1", "192.168.1.3", "192.168.1.6"]


def test_loopback_only_is_not_open_and_a_service_is_listed_once():
    rows = check.mark_reach([result(address="127.0.0.1"), result(address="127.0.0.1", port=1234),
                             result(address="192.168.1.9", port=1234)], "192.168.1.9")
    assert [(r["port"], r["reach"], r["open"]) for r in rows] == [
        (11434, "this device only", False), (1234, "network", True)]


def test_one_service_on_many_ports_is_one_entry():
    rows = check.mark_reach([result(port=p) for p in (1234, 8000, 11434)], None)
    text = check.report(rows, 0, {"192.168.1.5"}, None, 1, False)
    assert text.count("OPEN") == 1 and "Also on port 8000, 11434." in text
    assert "1 AI service on this network is open" in text


def test_text_from_a_device_cannot_control_the_terminal():
    routes = [{"path": "/api/version", "json": {"version": "\x1b[2J\x1b]0;x\x07\u202e9"}},
              {"path": "/api/tags", "json": {"models": []}}]
    got = check.inspect("192.168.1.5", 11434, FakePort(routes))
    assert got["version"].isprintable()


class Handler(BaseHTTPRequestHandler):
    methods: list = []

    def do_GET(self):
        self.methods.append((self.command, self.path))
        if self.path == "/api/version":
            code, body = 200, b'{"version": "0.12.6"}'
        elif self.path == "/api/tags":
            code, body = 200, b'{"models": [{"name": "a"}]}'
        elif self.path == "/running":  # a redirect must not be followed
            self.send_response(302)
            self.send_header("Location", "/api/config")
            self.end_headers()
            return
        else:
            code, body = 404, b""
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_PUT = do_DELETE = do_GET

    def log_message(self, *args):
        pass


def test_a_real_server_end_to_end(monkeypatch, capsys):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Handler.methods = []
    monkeypatch.setattr(check, "PORTS", [server.server_port])
    monkeypatch.setattr(check, "own_address", lambda: None)
    try:
        assert check.main(["--local", "--json"]) == 0
    finally:
        server.shutdown()
        server.server_close()
    out = json.loads(capsys.readouterr().out)
    assert [(s["service"], s["login"], s["models"], s["reach"]) for s in out["services"]] == [
        ("ollama", "none", 1, "this device only")]
    assert {m for m, _ in Handler.methods} == {"GET"}
    assert len(Handler.methods) == len(set(Handler.methods))
