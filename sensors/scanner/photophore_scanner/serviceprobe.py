"""Read-only service probes and a small port fingerprint.

HTTP and HTTPS: status, Server header, security-header presence, redirect.
TLS: delegated to tlsprobe (protocol, cipher, certificate summary).
Every label carries a confidence and the evidence behind it. A label says
what a port answered; it is not a vulnerability verdict.

Confidence levels, fixed so two runs and two services compare:

  0.9  a protocol banner or an identify rule named the service
  0.7  a complete HTTP response answered on the port
  0.6  a TLS handshake completed on a TLS port
  0.3  only the well-known port number suggests the service
"""
import socket

from . import tlsprobe

SECURITY_HEADERS = (
    "strict-transport-security", "content-security-policy", "x-content-type-options",
    "x-frame-options", "referrer-policy", "permissions-policy",
)
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
TLS_PORTS = frozenset({443, 465, 636, 993, 995, 5061, 5986, 8443, 8883, 9443})
# Generic protocol names only. A product name comes from a probe, never a guess.
WELL_KNOWN = {
    22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    143: "imap", 443: "https", 445: "smb", 587: "smtp", 993: "imaps", 995: "pop3s",
    1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 8080: "http", 8443: "https", 11434: "http", 27017: "mongodb",
}


def _clean(value) -> str:
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return text[:200]


def http_summary(prober, scheme: str, ip: str, port: int) -> dict | None:
    """One GET / and a summary of the headers. None when nothing answered."""
    resp = prober.get(scheme, ip, port, "/")
    if resp is None:
        return None
    headers = resp.headers or {}
    return {
        "status": int(resp.status),
        "server": _clean(headers.get("server", "")),
        "content_type": _clean(resp.content_type),
        "redirect": _clean(headers.get("location", "")) if resp.status in REDIRECT_STATUSES else "",
        "security_headers": {h: _clean(headers.get(h, "")) for h in SECURITY_HEADERS},
    }


def _greeting(ip: str, port: int, timeout: float) -> str:
    """The first bytes a service sends on connect, or ''. Used for SSH."""
    try:
        with socket.create_connection((ip, port), timeout) as conn:
            conn.settimeout(timeout)
            return conn.recv(255).decode("latin-1", "replace")
    except OSError:
        return ""


def _ssh_label(banner: str) -> dict:
    rest = banner.strip().split("\r\n", 1)[0]
    rest = rest[len("SSH-2.0-"):] if rest.startswith("SSH-2.0-") else rest[len("SSH-"):]
    product, _, version = rest.partition("_")
    return {"service": "ssh", "product": _clean(product), "version": _clean(version)}


def fingerprint(prober, ip: str, port: int, tunnel: str = "", timeout: float = 0.5,
                greeting=None) -> dict | None:
    """Label one open port from read-only probes, with confidence and evidence."""
    order = ("https", "http") if tunnel == "ssl" else ("http", "https")
    for scheme in order:
        summary = http_summary(prober, scheme, ip, port)
        if summary is None:
            continue
        result = {
            "service": "https" if scheme == "https" else "http",
            "confidence": 0.7,
            "basis": f"{scheme}-response",
            "evidence": {"probe": scheme, "status": summary["status"], "server": summary["server"]},
            "http": summary,
        }
        if scheme == "https" or port in TLS_PORTS:
            result["tls"] = tlsprobe.summarize(ip, port, max(timeout * 3, 1.5))
        return result

    if port in TLS_PORTS:
        summary = tlsprobe.summarize(ip, port, max(timeout * 3, 1.5))
        if summary.get("ok"):
            return {
                "service": "tls", "confidence": 0.6, "basis": "tls-handshake",
                "evidence": {"probe": "tls", "protocol": summary.get("protocol", "")},
                "tls": summary,
            }

    banner = (greeting or _greeting)(ip, port, timeout)
    if banner.startswith("SSH-"):
        result = _ssh_label(banner)
        result.update({"confidence": 0.9, "basis": "ssh-banner",
                       "evidence": {"probe": "greeting", "banner": _clean(banner.strip()[:120])}})
        return result

    if port in WELL_KNOWN:
        service = WELL_KNOWN[port]
        result = {"service": service, "confidence": 0.3, "basis": "port-only",
                  "evidence": {"probe": "port", "well_known": service}}
        if service in ("https", "imaps", "pop3s"):
            result["tunnel"] = "ssl"
        return result
    return None
