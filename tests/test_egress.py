import httpx
import pytest

from app import config, db as dbmod, egress
from tests.helpers import make_user


def test_refused_host_is_ledgered(client):
    conn = dbmod.get_conn()
    user = make_user(conn, "probe")
    with pytest.raises(egress.EgressRefused):
        egress.fetch(conn, user["id"], "evil.example", "test refusal")
    row = conn.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert row["status"] == "refused"
    assert row["host"] == "evil.example"
    assert "not on allowlist" in (row["note"] or "")


def test_allowed_host_ok_path_is_ledgered(client):
    conn = dbmod.get_conn()
    user = make_user(conn, "prober")
    body = "SUFFIX1:5\nSUFFIX2:3\n"

    def handler(request):
        return httpx.Response(200, text=body)

    def factory(**kw):
        return httpx.Client(transport=httpx.MockTransport(handler), **kw)

    resp = egress.fetch(
        conn, user["id"], "haveibeenpwned.com", "test ok path",
        path="/api/v3/breachedaccount/x", client_factory=factory,
    )
    assert resp.status_code == 200
    row = conn.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert row["status"] == "ok"
    assert row["bytes_in"] == len(body)
    assert row["purpose"] == "test ok path"


def test_failed_call_is_ledgered(client):
    conn = dbmod.get_conn()
    user = make_user(conn, "failer")

    def handler(request):
        raise httpx.ConnectError("no route")

    def factory(**kw):
        return httpx.Client(transport=httpx.MockTransport(handler), **kw)

    with pytest.raises(egress.EgressError):
        egress.fetch(conn, user["id"], "dns.google", "test failure", client_factory=factory)
    row = conn.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert row["status"] == "error"
    assert "ConnectError" in (row["note"] or "")


def test_only_egress_imports_httpx():
    from pathlib import Path

    import app as app_pkg

    root = Path(app_pkg.__file__).parent
    offenders = []
    for f in root.rglob("*.py"):
        if f.name == "egress.py":
            continue
        text = f.read_text()
        if "import httpx" in text or "from httpx" in text:
            offenders.append(str(f))
    assert not offenders, f"httpx imported outside egress.py: {offenders}"


def test_allowlist_covers_expected_hosts():
    assert "haveibeenpwned.com" in config.EGRESS_ALLOWLIST
    assert "dns.google" in config.EGRESS_ALLOWLIST

@pytest.mark.parametrize("encoding", ["gzip", "deflate"])
def test_capped_fetch_returns_a_compressed_body_decoded_once(client, encoding):
    # Dogfood 2026-12-15: pveproxy gzips large responses. The capped path
    # rebuilt the response with Content-Encoding still set, so httpx decoded
    # the already decoded body again and every Proxmox sync failed.
    import gzip
    import zlib

    conn = dbmod.get_conn()
    user = make_user(conn, "compressed")
    body = b'{"data": [' + b",".join(b'{"vmid": %d}' % i for i in range(200)) + b"]}"
    packed = gzip.compress(body) if encoding == "gzip" else zlib.compress(body)

    def handler(request):
        return httpx.Response(200, content=packed,
                              headers={"Content-Encoding": encoding, "Content-Type": "application/json"})

    def factory(**kw):
        return httpx.Client(transport=httpx.MockTransport(handler), **kw)

    resp = egress.fetch(conn, user["id"], "haveibeenpwned.com", "compressed body",
                        path="/x", client_factory=factory, max_bytes=1 << 20)
    assert resp.content == body
    assert resp.json()["data"][199] == {"vmid": 199}
