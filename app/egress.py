"""The only door out of the instance.

Every server-side outbound call goes through fetch() here. Each call writes a
ledger row before it leaves and updates it after. Hosts not on the allowlist
are refused, and the refusal is ledgered too.

No other module may import httpx; tests enforce this.
"""
import httpx

from . import config
from .auth import now_iso


class EgressRefused(RuntimeError):
    """The host is not on the allowlist."""


class EgressError(RuntimeError):
    """The call was allowed but failed."""


def fetch(conn, user_id, host, purpose, *, method="GET", path="/", params=None,
          headers=None, content=None, timeout=20.0, client_factory=None,
          ledger_url=None, redact_error_note=False):
    url = f"https://{host}{path}"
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