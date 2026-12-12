"""Read-only HTTP probes for AI service checks.

GET only, no redirects, a short timeout, a capped body, no credentials.
Every request is counted so the scan ledger can show it.
"""
import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass

MAX_BODY = 512 * 1024
USER_AGENT = "photophore-scanner/0.1 (+self-audit)"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_INSECURE = ssl.create_default_context()
_INSECURE.check_hostname = False
_INSECURE.verify_mode = ssl.CERT_NONE
_OPENER_HTTP = urllib.request.build_opener(_NoRedirect)
_OPENER_HTTPS = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_INSECURE))


@dataclass
class Response:
    status: int
    body: bytes
    content_type: str = ""

    def json(self):
        try:
            return json.loads(self.body)
        except (ValueError, UnicodeDecodeError):
            return None


class Prober:
    def __init__(self, scope, timeout: float = 4.0, opener=None):
        self.scope = scope
        self.timeout = timeout
        self.requests = 0
        self._opener = opener  # tests pass a fake: callable(url, timeout) -> Response|None

    def get(self, scheme: str, ip: str, port: int, path: str):
        """Return a Response, or None when nothing answered over HTTP."""
        if not self.scope.may_probe(ip, port):
            return None
        url = f"{scheme}://{ip}:{port}{path}"
        self.requests += 1
        if self._opener is not None:
            return self._opener(url, self.timeout)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        opener = _OPENER_HTTPS if scheme == "https" else _OPENER_HTTP
        try:
            with opener.open(req, timeout=self.timeout) as r:
                return Response(r.status, r.read(MAX_BODY), r.headers.get("content-type", ""))
        except urllib.error.HTTPError as e:
            try:
                body = e.read(MAX_BODY)
            except Exception:
                body = b""
            return Response(e.code, body, e.headers.get("content-type", "") if e.headers else "")
        except Exception:
            return None

    def scheme_for(self, ip: str, port: int, hint_tunnel: str = "") -> str | None:
        """Find out whether the port speaks http or https. None when neither."""
        order = ("https", "http") if hint_tunnel == "ssl" else ("http", "https")
        for scheme in order:
            if self.get(scheme, ip, port, "/") is not None:
                return scheme
        return None
