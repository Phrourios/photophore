"""scripts/check.py, the one-file quick check."""
import ast
import importlib.util
import json
import socket
import subprocess
import sys
import threading
import time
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
            "login": "none", "models": 2, "note": "", **kw}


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
    ({"auth": True, "enable_signup": True}, "required", False),
    ({"auth": False}, "none", True),
    ({}, "unknown", False),
])
def test_open_webui_sign_in(features, login, is_open):
    routes = [{"path": "/api/config", "json": {"name": "Open WebUI", "version": "1", "features": features}}]
    got = check.inspect("192.168.1.5", 8080, FakePort(routes))
    assert got["login"] == login
    row = check.mark_reach([got], None, False)[0]
    assert row["open"] is is_open
    text = check.report([row], 0, set(), None, 1, False)
    assert ("sign up" in text) is bool(features.get("enable_signup"))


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
    monkeypatch.setattr(check, "scan", lambda targets, *a: seen.extend(targets) or ([], 0, set(), set()))
    assert check.main(["192.168.1.0/29", "--yes", "--skip", "192.168.1.2", "--skip", "192.168.1.4/31"]) == 0
    assert seen == ["192.168.1.1", "192.168.1.3", "192.168.1.6"]


def test_loopback_only_is_not_open_and_a_service_is_listed_once():
    rows = check.mark_reach([result(address="127.0.0.1"), result(address="127.0.0.1", port=1234),
                             result(address="192.168.1.9", port=1234)], "192.168.1.9", True)
    assert [(r["port"], r["reach"], r["open"]) for r in rows] == [
        (11434, "this device only", False), (1234, "network", True)]


def test_a_port_that_answers_on_the_network_is_never_ok():
    # It is open there, but it refused the check: it may still serve other devices.
    row = check.mark_reach([result(address="127.0.0.1")], "192.168.1.9", True, {("192.168.1.9", 11434)})[0]
    assert (row["reach"], row["open"]) == ("not checked", False)


def test_one_service_on_many_ports_is_one_entry():
    rows = check.mark_reach([result(port=p) for p in (1234, 8000, 11434)], None, False)
    text = check.report(rows, 0, {"192.168.1.5"}, None, 1, False)
    assert text.count("OPEN") == 1 and "Also on port 8000, 11434." in text
    assert "1 AI service on this network is open" in text


def test_text_from_a_device_cannot_control_the_terminal():
    routes = [{"path": "/api/version", "json": {"version": "\x1b[2J\x1b]0;x\x07\u202e9"}},
              {"path": "/api/tags", "json": {"models": []}}]
    got = check.inspect("192.168.1.5", 11434, FakePort(routes))
    assert got["version"].isprintable() and got["version"].isascii()


def test_loopback_is_not_ok_when_the_network_address_was_not_tested():
    rows = check.mark_reach([result(address="127.0.0.1")], "100.64.0.9", False)
    text = check.report(rows, 0, set(), "100.64.0.9", 1, False, True)
    assert "check  Ollama" in text and "could not test" in text and "ok " not in text


@pytest.mark.parametrize("protected, login", [(True, "required"), (False, "none"), (None, "unknown")])
def test_koboldcpp_is_not_taken_for_an_open_ollama(protected, login):
    caps = {"result": "KoboldCpp", "version": "1.100"}
    if protected is not None:
        caps["protected"] = protected
    routes = [{"path": "/api/extra/version", "json": caps}, {"path": "/api/v1/info/version", "json": {"result": "1.2.5"}},
              {"path": "/api/version", "json": {"version": "0.7.0"}}, {"path": "/api/tags", "json": {"models": [{}]}}]
    got = check.inspect("192.168.1.5", 5001, FakePort(routes))
    assert (got["service"], got["login"]) == ("koboldcpp", login)


def test_a_public_model_list_with_an_api_key_is_not_open():
    routes = [{"path": "/props", "status": 401}, {"path": "/v1/models", "json": {"object": "list", "data": []}}]
    assert check.inspect("192.168.1.5", 8080, FakePort(routes))["login"] == "required"


def test_an_mcp_path_does_not_hide_open_models():
    routes = [{"path": "/mcp", "status": 405, "headers": {"Allow": "POST"}},
              {"path": "/v1/models", "json": {"object": "list", "data": [{"id": "a"}]}}]
    got = check.inspect("192.168.1.5", 8000, FakePort(routes))
    assert (got["service"], got["login"], got["models"]) == ("openai-compatible", "none", 1)


def test_end_of_input_is_a_no(monkeypatch):
    class Terminal:
        isatty = staticmethod(lambda: True)
        readline = staticmethod(lambda: "")
    monkeypatch.setattr(check.sys, "stdin", Terminal)
    monkeypatch.setattr(check, "scan", lambda *a, **k: pytest.fail("it scanned"))
    assert check.main(["192.168.1.0/24"]) == 2


@pytest.mark.parametrize("first, drip", [
    (b"HTTP/1.1 200 OK\r\n", b"X-A: b\r\n"),
    (b"", b"HTTP/1.1 100 Continue\r\n\r\n"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n", b"X-A: b\r\n"),
    (b"HTTP/1.1 200 OK\r\n\r\n", b"x"),
])
def test_a_slow_server_cannot_hold_the_check(monkeypatch, first, drip):
    monkeypatch.setattr(check, "HTTP_TIMEOUT", 0.4)
    monkeypatch.setattr(check, "PORT_BUDGET", 1.0)
    listener = socket.create_server(("127.0.0.1", 0))

    def serve(conn):
        try:
            conn.sendall(first)
            while True:
                conn.sendall(drip)
                time.sleep(0.05)
        except OSError:
            conn.close()

    def accept():
        while True:
            try:
                conn = listener.accept()[0]
            except OSError:
                return
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    started = time.monotonic()
    check.inspect("127.0.0.1", listener.getsockname()[1])
    listener.close()
    assert time.monotonic() - started < 3


def test_plain_http_that_answers_400_is_still_checked(monkeypatch):
    class Refuses(Handler):
        def do_GET(self):
            if self.path == "/":
                self.send_error(400)
            else:
                super().do_GET()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Refuses)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert check.inspect("127.0.0.1", server.server_port)["service"] == "ollama"
    finally:
        server.shutdown()
        server.server_close()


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
        ("ollama", "none", 1, "not checked")]
    assert {m for m, _ in Handler.methods} == {"GET"}
    assert len(Handler.methods) == len(set(Handler.methods))
