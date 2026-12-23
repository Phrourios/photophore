"""More AI fingerprints, each against a real local HTTP server on 127.0.0.1."""
import json

import pytest
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "scanner"))

from photophore_scanner.checks import Checker, load_checks  # noqa: E402
from photophore_scanner.probe import Prober  # noqa: E402

CHECKS = ROOT / "sensors" / "scanner" / "checks"
JSON = "application/json"


def jbody(data):
    return (JSON, json.dumps(data).encode())


class AnyScope:
    def may_probe(self, ip, port):
        return True


class LocalServer:
    """A real HTTP server that answers the given {path: (status, headers, body)}."""

    def __init__(self, routes):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                path = self.path.split("?")[0]
                status, headers, body = routes.get(path, (404, {"Content-Type": "text/plain"}, b"not found"))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def inspect(self):
        return Checker(Prober(AnyScope(), timeout=2.0), load_checks(CHECKS)).inspect("127.0.0.1", self.port)

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def service(routes):
    srv = LocalServer(routes)
    try:
        return srv.inspect()
    finally:
        srv.close()


# ------------------------------------------------------------------ koboldcpp

def test_koboldcpp_needs_both_version_shapes():
    svc = service({
        "/api/extra/version": (200, {"Content-Type": JSON},
                               json.dumps({"result": "KoboldCpp", "version": "1.84.2", "protected": False}).encode()),
        "/api/v1/info/version": (200, {"Content-Type": JSON}, json.dumps({"result": "1.2.5"}).encode()),
    })
    assert svc.service == "koboldcpp" and svc.version == "1.84.2" and svc.auth == "none"
    assert [f.code for f in svc.findings] == ["no-auth"]


@pytest.mark.parametrize("protected, auth", [(True, "required"), (None, "unknown")])
def test_koboldcpp_with_a_password_is_not_an_open_ollama(protected, auth):
    caps = {"result": "KoboldCpp", "version": "1.100", "protected": protected}
    svc = service({path: (200, {"Content-Type": JSON}, json.dumps(body).encode()) for path, body in {
        "/api/extra/version": caps, "/api/v1/info/version": {"result": "1.2.5"},
        "/api/version": {"version": "0.7.0"}, "/api/tags": {"models": []}}.items()})
    assert (svc.service, svc.auth, svc.findings) == ("koboldcpp", auth, [])


def test_koboldcpp_version_alone_is_not_enough():
    # /api/extra/version without the /api/v1/info/version confirm must not name it.
    svc = service({"/api/extra/version": (200, {"Content-Type": JSON},
                                          json.dumps({"result": "KoboldCpp", "version": "1.84.2"}).encode())})
    assert svc is None


# ------------------------------------------------------------------ localai

def test_localai_readyz_plus_openai_models():
    svc = service({
        "/readyz": (200, {"Content-Type": "text/plain; charset=utf-8"}, b"ready"),
        "/v1/models": (200, {"Content-Type": JSON},
                       json.dumps({"object": "list", "data": [{"id": "gpt-3.5-turbo", "object": "model"}]}).encode()),
    })
    assert svc.service == "localai" and svc.models == ["gpt-3.5-turbo"] and svc.auth == "none"


def test_localai_needs_the_models_confirm():
    # A plain health endpoint is not LocalAI.
    svc = service({"/readyz": (200, {"Content-Type": "text/plain"}, b"ok")})
    assert svc is None


# ------------------------------------------------------- text-generation-webui

def test_text_generation_webui_model_endpoint():
    svc = service({
        "/api/v1/model": (200, {"Content-Type": JSON}, json.dumps({"model_name": "example-7b"}).encode()),
        "/v1/models": (200, {"Content-Type": JSON},
                       json.dumps({"object": "list", "data": [{"id": "example-7b", "object": "model"}]}).encode()),
    })
    assert svc.service == "text-generation-webui" and svc.models == ["example-7b"]


# ------------------------------------------------------------------ mcp-http

def test_mcp_streamable_get_refused_with_allow_post():
    svc = service({"/mcp": (405, {"Content-Type": "text/plain", "Allow": "POST"}, b"method not allowed")})
    assert svc.service == "mcp-http"
    assert svc.auth == "unknown" and svc.findings == []


def test_mcp_plain_405_without_allow_header_is_not_mcp():
    svc = service({"/mcp": (405, {"Content-Type": "text/plain"}, b"method not allowed")})
    assert svc is None


def test_mcp_sse_content_type_without_auth_is_flagged():
    svc = service({"/sse": (200, {"Content-Type": "text/event-stream"}, b"data: {}\n\n")})
    assert svc.service == "mcp-http" and svc.auth == "none"
    assert [f.code for f in svc.findings] == ["no-auth"]


def test_mcp_sse_html_page_is_not_mcp():
    svc = service({"/sse": (200, {"Content-Type": "text/html"}, b"<html></html>")})
    assert svc is None


def test_mcp_401_is_named_but_not_flagged():
    svc = service({"/sse": (401, {"Content-Type": JSON}, b'{"error":"unauthorized"}')})
    assert svc.service == "mcp-http" and svc.auth == "required" and svc.findings == []
