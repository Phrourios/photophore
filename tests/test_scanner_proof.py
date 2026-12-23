"""The scanner says what it checked, and never reports a timeout as a change."""
import json
import socket
import threading

import pytest

from tests.test_scanner import FakeNet, cfg_for, checker_for, xml  # puts the scanner on the path
from tests.test_scanner_native import cfg_for as native_cfg
from tests.test_mcp_snapshot import TOOLS

from photophore_scanner import native, nmapscan
from photophore_scanner.checks import _tool_record
from photophore_scanner.probe import Prober, Response
from photophore_scanner.run import run
from photophore_scanner.scope import Scope
from photophore_scanner.state import State

IP = "192.168.1.20"
OLLAMA = {
    "/": (200, b"Ollama is running"), "/api/version": (200, {"version": "0.17.1"}),
    "/api/tags": (200, {"models": [{"name": "helper:latest", "digest": "sha256:aaa"}]}),
}
KEY = f"{IP}:11434"


class Flaky(FakeNet):
    """A path in `silent` gives no answer; "*" is every path."""
    silent: set = set()

    def __call__(self, url, timeout):
        path = "/" + url.split("://", 1)[1].partition("/")[2]
        if "*" in self.silent or path in self.silent:
            return None
        return super().__call__(url, timeout)


class Lab:
    def __init__(self, tmp_path, services):
        self.cfg = cfg_for(tmp_path, web_checks=False)
        self.net = Flaky(services)
        self.ports = {22: "ssh", 11434: "http"}
        self.discovery = None

    def nmap(self, cmd):
        body = xml([(IP, "", [(p, n, "") for p, n in self.ports.items()])])
        return self.discovery or body if "-sV" not in cmd else body

    def run(self, silent=()):
        self.net.silent = set(silent)
        sent = []
        run(self.cfg, run_nmap=self.nmap, prober=Prober(self.cfg.scope, opener=self.net), log=lambda *_: None,
            sender=lambda url, body, headers: (sent.extend(json.loads(body)["events"]), (200, {}))[1])
        return sent


def changes_of(events):
    return {e["data"].get("change") or e["data"].get("finding") or "found": e["data"] for e in events
            if e["kind"] in ("scan.diff", "ai.exposure")}


def state_of(events):
    return [e["data"] for e in events if e["data"].get("check") == "ai-state"]


@pytest.fixture()
def lab(tmp_path):
    lab = Lab(tmp_path, {(IP, 11434): dict(OLLAMA)})
    first = lab.run()
    assert state_of(first)[0]["ai_state"][KEY] == ["auth-lost", "no-auth"]
    return lab


@pytest.mark.parametrize("silent", [["*"], ["/api/version"], ["/api/tags"]])
def test_a_timeout_reports_no_change_and_no_state(lab, silent):
    events = lab.run(silent)
    assert not {"ai-gone", "finding-resolved", "models-removed"} & set(changes_of(events))
    assert all(KEY not in s["ai_state"] for s in state_of(events))
    assert changes_of(lab.run()) == {}  # the last known state was kept, so nothing is new


def test_a_busy_or_stalled_answer_is_not_an_answer(lab):
    good = dict(OLLAMA)
    for answer in ((503, b"loading"), (429, b"")):
        lab.net.services[(IP, 11434)] = {**good, "/api/tags": answer}
        assert state_of(lab.run()) == []
    ck, net = checker_for({(IP, 11434): good})
    ck._seen.prober._opener = lambda url, timeout: Response(200, b'{"vers', "application/json", {}, True)
    assert ck.inspect(IP, 11434) is None and ck.complete == {}


def test_a_service_that_is_really_gone_says_why(lab):
    lab.net.services[(IP, 11434)] = {"/": (200, b"<html>")}  # another web server took the port
    events = lab.run()
    assert changes_of(events)["ai-gone"]["proof"] == "checked"
    assert state_of(events)[0]["ai_state"] == {KEY: []}
    lab.net.services[(IP, 11434)] = dict(OLLAMA)
    lab.run()
    del lab.ports[11434]
    changed = changes_of(lab.run())
    assert changed["ai-gone"]["proof"] == "port-closed" and "port-closed" in changed


def test_login_turned_on_leaves_nothing_open(lab):
    lab.net.services[(IP, 11434)]["/api/tags"] = (401, b"")
    events = lab.run()
    assert "finding-resolved" in changes_of(events) and state_of(events)[0]["ai_state"] == {KEY: []}
    lab.net.services[(IP, 11434)]["/api/tags"] = (404, b"")  # not a login, so nothing is proven
    ck, _ = checker_for({(IP, 11434): lab.net.services[(IP, 11434)]})
    ck.inspect(IP, 11434)
    assert ck.complete[KEY] == []  # no service is recognised at all


@pytest.mark.parametrize("discovery", [
    f'<nmaprun><host timedout="true"><status state="up"/><address addr="{IP}" addrtype="ipv4"/></host></nmaprun>',
    f'<nmaprun><host><status state="up"/><address addr="{IP}" addrtype="ipv4"/><ports>'
    '<extraports state="filtered" count="5"/></ports></host></nmaprun>',
    "<nmaprun></nmaprun>",
])
def test_a_host_that_gave_no_answer_closes_nothing(lab, discovery):
    lab.discovery = discovery
    events = lab.run()
    assert not {"port-closed", "ai-gone"} & set(changes_of(events))
    hosts = [e["data"] for e in events if e["kind"] == "scan.host"]
    assert all(h["complete"] is False for h in hosts)


def test_a_host_with_only_refused_ports_did_answer():
    text = (f'<nmaprun><host><status state="up"/><address addr="{IP}" addrtype="ipv4"/><ports>'
            '<extraports state="closed" count="5"/></ports></host></nmaprun>')
    assert nmapscan.parse(text)[IP].complete is True


def test_a_port_that_left_the_scan_is_not_closed(lab):
    lab.cfg.extra_ports = [9090]
    del lab.ports[11434]
    events = lab.run()
    assert not {"port-closed", "ai-gone"} & set(changes_of(events))
    run_ = [e["data"] for e in events if e["data"].get("check") == "discovery"][0]
    assert run_["checked_ports"] == "80,443,9090"


def test_port_ranges_are_short():
    assert nmapscan.port_ranges([81, 22, 80, 80, 82, 443]) == "22,80-82,443"


def test_the_pin_state_needs_the_tools_and_an_equal_pin(tmp_path):
    lab = Lab(tmp_path, {(IP, 11434): {"/": (404, b"")}})
    listing = {"tools": TOOLS}

    class Mcp(Flaky):
        def __call__(self, url, timeout):
            if url.startswith("http://") and url.endswith("/mcp"):
                if "/mcp" in self.silent:
                    return None
                # GET and POST share the opener: a 405 names the server, so answer by turn.
                self.turn = not getattr(self, "turn", False)
                return Response(405, b"", "", {"allow": "POST"}) if self.turn else Response(
                    200, json.dumps({"result": listing}).encode(), "application/json")
            return super().__call__(url, timeout)
    lab.net = Mcp(lab.net.services)
    first = state_of(lab.run())[0]
    assert first["mcp_pin_ok"] == [] and "mcp-no-auth" in first["ai_state"][KEY]
    records = {t["name"]: _tool_record(t) for t in TOOLS}
    State(lab.cfg.state_dir).mcp_approve(KEY, {
        "tools": {n: r[0] for n, r in records.items()}, "fields": {n: r[1] for n, r in records.items()}}, "op")
    lab.net.turn = False
    assert state_of(lab.run())[0]["mcp_pin_ok"] == [KEY]
    listing["tools"] = TOOLS[:1]
    lab.net.turn = False
    events = lab.run()
    assert state_of(events)[0]["mcp_pin_ok"] == [] and "mcp-rugpull" in changes_of(events)
    assert not state_of(lab.run(["/mcp"]))


def test_the_native_engine_tries_a_silent_port_twice(tmp_path):
    cfg = native_cfg(tmp_path, native=True)
    cfg.scope = Scope.from_dict({"include": ["127.0.0.1/32"], "no_probe": [{"target": "127.0.0.1", "ports": [99]}]})
    tried = []

    def connect(ip, port, timeout):
        tried.append(port)
        if port == 9998 and tried.count(port) == 1:
            raise TimeoutError
        return port in (9998, 9999)

    hosts, _ = native.discover(cfg, [99, 9997, 9998, 9999], log=lambda *_: None, connect=connect,
                               prober=Prober(cfg.scope, opener=lambda *a: None), greeting=lambda *a: "")
    assert sorted(hosts["127.0.0.1"].ports) == [9998, 9999]
    assert (tried.count(9999), tried.count(9998), tried.count(9997), tried.count(99)) == (1, 2, 2, 0)


def test_a_body_that_stops_early_is_marked(tmp_path):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)

    def serve():
        for body in (b'{"a": 1}', b'{"a'):
            conn, _ = srv.accept()
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n" + body)
            conn.close()
    threading.Thread(target=serve, daemon=True).start()

    class Anywhere:
        def may_probe(self, ip, port):
            return True

    prober, port = Prober(Anywhere(), timeout=1), srv.getsockname()[1]
    assert prober.get("http", "127.0.0.1", port, "/").cut is False
    assert prober.get("http", "127.0.0.1", port, "/").cut is True
    srv.close()
