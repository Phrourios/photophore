"""The only door out of the instance.

Every server-side outbound call goes through fetch() here. Each call writes a
ledger row before it leaves and updates it after. Hosts not on the allowlist
are refused, and the refusal is ledgered too. Requests use https unless the
caller names an http scheme for a loopback or private address (the local
signal-cli bridge); that exception is enforced here, not in the caller.

Non-HTTP calls (the alert email channel over SMTP) write their ledger row
through ledger() here, so the same table records every outbound call.

No other module may import httpx; tests enforce this.
"""
import ipaddress

import httpx

from . import config
from .auth import now_iso


class EgressRefused(RuntimeError):
    """The host is not on the allowlist, or the scheme is not allowed."""


class EgressError(RuntimeError):
    """The call was allowed but failed."""


# Explicit private ranges. ipaddress.is_private also marks documentation
# ranges such as 192.0.2.0/24, which are not local.
_LOCAL_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def is_local_host(host: str) -> bool:
    """True for localhost or a loopback, private or link-local IP address.

    `host` may carry a port and IPv6 brackets, as it does in the allowlist.
    Names other than localhost are not resolved, so nothing can turn a name
    into a private address between this check and the socket.
    """
    name = (host or "").strip().lower()
    if name.startswith("["):
        end = name.find("]")
        if end == -1:
            return False
        name = name[1:end]
    elif name.count(":") == 1:
        name = name.split(":", 1)[0]
    if name == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(name)
    except ValueError:
        return False
    return any(addr in net for net in _LOCAL_NETWORKS if net.version == addr.version)


def ledger(conn, user_id, host, purpose, *, method, url, status, note="",
           bytes_out=0, bytes_in=0) -> int:
    """Write one finished ledger row and return its id.

    For outbound calls that do not use fetch(), such as SMTP email. The caller
    must pass a url without secrets and a note without secrets.
    """
    cur = conn.execute(
        "INSERT INTO ledger (user_id, ts, host, purpose, method, url, bytes_out, bytes_in, status, note) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (user_id, now_iso(), host, purpose, method.upper(), url, bytes_out,
         bytes_in, status, note[:300]),
    )
    conn.commit()
    return int(cur.lastrowid)


def _refused(conn, user_id, host, purpose, method, stored_url, reason):
    ledger(conn, user_id, host, purpose, method=method, url=stored_url,
           status="refused", note=reason)
    raise EgressRefused(reason)


def fetch(conn, user_id, host, purpose, *, method="GET", path="/", params=None,
          headers=None, content=None, timeout=20.0, client_factory=None,
          ledger_url=None, redact_error_note=False, scheme="https"):
    if scheme not in ("https", "http"):
        raise ValueError("scheme must be https or http")
    url = f"{scheme}://{host}{path}"
    stored_url = ledger_url or url
    bytes_out = len(content) if content else 0
    if params:
        bytes_out += sum(len(str(k)) + len(str(v)) for k, v in params.items())

    cur = conn.execute(
        "INSERT INTO ledger (user_id, ts, host, purpose, method, url, bytes_out, bytes_in, status) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (user_id, now_iso(), host, purpose, method.upper(), stored_url, bytes_out, 0, "pending"),
    )
    conn.commit()
    ledger_id = cur.lastrowid

    def finish(status, note="", bytes_in=0):
        conn.execute(
            "UPDATE ledger SET status=?, note=?, bytes_in=? WHERE id=?",
            (status, note[:300], bytes_in, ledger_id),
        )
        conn.commit()

    if scheme == "http" and not is_local_host(host):
        finish("refused", "http allowed only to loopback or a private address")
        raise EgressRefused("http allowed only to loopback or a private address")
    if host not in config.EGRESS_ALLOWLIST:
        finish("refused", f"host not on allowlist: {host}")
        raise EgressRefused(f"host not on allowlist: {host}")

    factory = client_factory or httpx.Client
    try:
        with factory(timeout=timeout, follow_redirects=False) as client:
            resp = client.request(
                method.upper(), url, params=params,
                headers=headers or {"User-Agent": "Photophore/1.0 (self-hosted)"},
                content=content,
            )
        finish("ok", f"http {resp.status_code}", len(resp.content))
        return resp
    except Exception as exc:
        note = type(exc).__name__ if redact_error_note else f"{type(exc).__name__}: {exc}"
        finish("error", note)
        raise EgressError(str(exc)) from exc
