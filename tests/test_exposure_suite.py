"""v0.1 exit test: six AI services with authentication off must all be found.

Each service is a real local HTTP server that answers with the shape the
fingerprint expects. The checker must name each one and raise an exposure
finding; a secured variant (401) must be named and must not.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKS = ROOT / "sensors" / "scanner" / "checks"
import sys
sys.path.insert(0, str(ROOT / "sensors" / "scanner"))

from photophore_scanner.checks import Checker, load_checks  # noqa: E402
from photophore_scanner.probe import Prober  # noqa: E402


class Scope:
    def may_probe(self, ip, port):
        return True


def serve(routes: dict):
    """Serve fixed JSON per path. A value may be (status, body)."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            entry = routes.get(self.path)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"404 page not found")
                return
            status, body = entry if isinstance(entry, tuple) else (200, entry)
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


SECURED = {
    "ollama": {"/api/version": {"version": "0.12.6"}, "/api/tags": (401, {"error": "unauthorized"})},
}

SEEDED = {
    "ollama": {"/api/version": {"version": "0.12.6"},
               "/api/tags": {"models": [{"name": "llama3.1:8b"}]}},
    "llama-swap": {"/running": {"running": [{"model": "m", "state": "ready"}]},
                   "/api/version": {"version": "v257"},
                   "/v1/models": {"data": [{"id": "m"}]}},
    "open-webui": {"/api/config": {"name": "Open WebUI", "version": "0.13.3",
                                   "features": {"auth": False, "enable_signup": True}}},
    "lm-studio": {"/api/v0/models": {"data": [{"id": "m"}], "object": "list"}},
    "comfyui": {"/system_stats": {"system": {"comfyui_version": "0.3.60"}, "devices": [{}]}},
    "llama.cpp-server": {"/props": {"default_generation_settings": {}},
                         "/v1/models": {"data": [{"id": "m"}]}},
}


@pytest.mark.parametrize("name", sorted(SEEDED))
def test_each_seeded_service_is_found_unauthenticated(name):
    srv = serve(SEEDED[name])
    port = srv.server_address[1]
    checker = Checker(Prober(Scope(), timeout=2), load_checks(CHECKS))
    found = checker.inspect("127.0.0.1", port)
    srv.shutdown()
    assert found is not None, f"{name} not identified"
    assert found.service == name
    if name == "open-webui":
        # Its exposure is the config flag, not an auth probe.
        assert any(f.code == "flag:features.auth" for f in found.findings)
    else:
        assert found.auth == "none"
    assert any(f.code == "no-auth" or f.code.startswith("flag:") for f in found.findings)


def test_secured_service_is_found_but_not_reported_exposed():
    srv = serve(SECURED["ollama"])
    port = srv.server_address[1]
    checker = Checker(Prober(Scope(), timeout=2), load_checks(CHECKS))
    found = checker.inspect("127.0.0.1", port)
    srv.shutdown()
    assert found is not None and found.service == "ollama"
    assert found.auth in ("required", "unknown")  # a 401 is not an exposed server
    assert not any(f.code == "no-auth" for f in found.findings)


def test_six_of_six():
    """One run over all six servers: the exit criterion is 6 of 6, no misses."""
    servers = {name: serve(routes) for name, routes in SEEDED.items()}
    checker = Checker(Prober(Scope(), timeout=2), load_checks(CHECKS))
    try:
        found = {checker.inspect("127.0.0.1", srv.server_address[1]).service: srv
                 for srv in servers.values()}
    finally:
        for srv in servers.values():
            srv.shutdown()
    assert set(found) == set(SEEDED)
