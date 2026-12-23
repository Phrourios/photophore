"""Read-only HTTP probes for AI service checks.

GET only, no redirects, a short timeout, a capped body, no credentials.
Every request is counted so the scan ledger can show it.
"""
import json
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

MAX_BODY = 512 * 1024
USER_AGENT = "photophore-scanner/0.1 (+self-audit)"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_INSECURE = ssl.create_default_context()
_INSECURE.check_hostname = False
_INSECURE.verify_mode = ssl.CERT_NONE
# ProxyHandler({}): ignore http_proxy and friends, so probes never leave via a proxy.
_OPENER_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
_OPENER_HTTPS = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                            urllib.request.HTTPSHandler(context=_INSECURE))


def _read_capped(resp, deadline: float, max_body: int = MAX_BODY) -> bytes:
    """Read up to max_body, but stop at the deadline: a host that sends one
    byte every few seconds cannot stall the scan."""
    chunks, total = [], 0
    while total < max_body and time.monotonic() < deadline:
        chunk = resp.read1(min(8192, max_body - total)) if hasattr(resp, "read1") else resp.read(max_body - total)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _is_cut(body: bytes, headers, deadline: float, max_body: int) -> bool:
    """The host stalled or closed early. A body at the cap was cut by us."""
    if len(body) >= max_body:
        return False
    length = str((headers.get("content-length") if headers else "") or "")
    return time.monotonic() >= deadline or (length.isdigit() and len(body) < min(int(length), max_body))


@dataclass
class Response:
    status: int
    body: bytes
    content_type: str = ""
    headers: dict = field(default_factory=dict)  # lower-case names, for header rules
    cut: bool = False  # the body stopped early, so a missing marker proves nothing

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

    def get(self, scheme: str, ip: str, port: int, path: str,
            headers: dict | None = None, method: str = "GET",
            max_bytes: int | None = None):
        """Return a Response, or None when nothing answered over HTTP.

        `headers` adds request headers such as Origin or Range. `max_bytes`
        caps the body read. GET is the default and the only method the
        scanner's checks need.
        """
        if not self.scope.may_probe(ip, port):
            return None
        url = f"{scheme}://{ip}:{port}{path}"
        self.requests += 1
        if self._opener is not None:
            return self._opener(url, self.timeout)
        request_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        request_headers.update(headers or {})
        req = urllib.request.Request(url, headers=request_headers, method=method)
        opener = _OPENER_HTTPS if scheme == "https" else _OPENER_HTTP
        deadline = time.monotonic() + self.timeout * 2
        cap = MAX_BODY if max_bytes is None else max(1, min(int(max_bytes), MAX_BODY))
        try:
            with opener.open(req, timeout=self.timeout) as r:
                cut = False
                if method == "HEAD":
                    body = b""
                else:
                    try:
                        body = _read_capped(r, deadline, cap)
                        cut = _is_cut(body, r.headers, deadline, cap)
                    except Exception:
                        body, cut = b"", True  # a stream that never closes still answers with status and headers
                return Response(r.status, body, r.headers.get("content-type", ""),
                                {k.lower(): v for k, v in r.headers.items()}, cut)
        except urllib.error.HTTPError as e:
            try:
                body = b"" if method == "HEAD" else _read_capped(e, deadline, cap)
            except Exception:
                body = b""
            return Response(e.code, body, e.headers.get("content-type", "") if e.headers else "",
                            {k.lower(): v for k, v in e.headers.items()} if e.headers else {})
        except Exception:
            return None

    def post_json(self, scheme: str, ip: str, port: int, path: str, payload: dict,
                  headers: dict | None = None):
        """One POST of a JSON-RPC body. Used only for MCP inventory reads."""
        if not self.scope.may_probe(ip, port):
            return None
        url = f"{scheme}://{ip}:{port}{path}"
        self.requests += 1
        if self._opener is not None:
            return self._opener(url, self.timeout)
        body = json.dumps(payload).encode("utf-8")
        request_headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        request_headers.update(headers or {})
        req = urllib.request.Request(url, data=body, headers=request_headers, method="POST")
        opener = _OPENER_HTTPS if scheme == "https" else _OPENER_HTTP
        deadline = time.monotonic() + self.timeout * 2
        try:
            with opener.open(req, timeout=self.timeout) as r:
                try:
                    data = _read_capped(r, deadline)
                    cut = _is_cut(data, r.headers, deadline, MAX_BODY)
                except Exception:
                    data, cut = b"", True
                return Response(r.status, data, r.headers.get("content-type", ""),
                                {k.lower(): v for k, v in r.headers.items()}, cut)
        except urllib.error.HTTPError as e:
            try:
                data = _read_capped(e, deadline)
            except Exception:
                data = b""
            return Response(e.code, data, e.headers.get("content-type", "") if e.headers else "",
                            {k.lower(): v for k, v in e.headers.items()} if e.headers else {})
        except Exception:
            return None

    def scheme_for(self, ip: str, port: int, hint_tunnel: str = "") -> str | None:
        """Find out whether the port speaks http or https. None when neither."""
        order = ("https", "http") if hint_tunnel == "ssl" else ("http", "https")
        for scheme in order:
            if self.get(scheme, ip, port, "/") is not None:
                return scheme
        return None
