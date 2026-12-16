#!/usr/bin/env python3
"""Run the Photophore ingest app.

PHOTOPHORE_INGEST_BIND: 127.0.0.1 (default) or one LAN address. A wildcard
(0.0.0.0, ::) or a public address is refused: the ingest app is never
published to the internet. PHOTOPHORE_INGEST_PORT: default 8421.

TLS: set PHOTOPHORE_TLS_CERT and PHOTOPHORE_TLS_KEY to serve TLS 1.3 only.
Both must be set together. Plain HTTP is for a loopback bind only; a
non-loopback bind without TLS is refused unless
PHOTOPHORE_INGEST_ALLOW_PLAINTEXT=1 is set as an explicit opt-out.
"""
import ipaddress
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


ALLOW_PLAINTEXT_ENV = "PHOTOPHORE_INGEST_ALLOW_PLAINTEXT"


def check_bind(value: str) -> str:
    """Return the address when it is allowed, else raise ValueError."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"{value!r} is not an IP address; give one loopback or LAN address")
    if ip.is_unspecified:
        raise ValueError(f"{value} binds every interface; give one address")
    if not (ip.is_loopback or ip.is_private):
        raise ValueError(f"{value} is not a loopback or private LAN address")
    return str(ip)


def check_tls_for_bind(bind: str, tls_files, allow_plaintext: bool = False) -> None:
    """Refuse plain HTTP to a non-loopback bind unless explicitly allowed."""
    if tls_files is not None:
        return
    if ipaddress.ip_address(bind).is_loopback:
        return
    if allow_plaintext:
        return
    raise ValueError(
        f"plain HTTP on non-loopback {bind} is refused; set PHOTOPHORE_TLS_CERT and "
        f"PHOTOPHORE_TLS_KEY, or set {ALLOW_PLAINTEXT_ENV}=1 to accept cleartext on the LAN"
    )


def main() -> int:
    bind = os.environ.get("PHOTOPHORE_INGEST_BIND", "127.0.0.1")
    port = int(os.environ.get("PHOTOPHORE_INGEST_PORT", "8421"))
    try:
        bind = check_bind(bind)
    except ValueError as exc:
        print(f"run_ingest: refused: {exc}", file=sys.stderr)
        return 2

    import uvicorn

    from app import tls
    from app.ingest import create_ingest_app

    allow_plaintext = (
        os.environ.get(ALLOW_PLAINTEXT_ENV, "").strip().lower()
        in ("1", "true", "yes", "on")
    )
    try:
        files = tls.tls_files_from_env()
        check_tls_for_bind(bind, files, allow_plaintext)
    except ValueError as exc:
        print(f"run_ingest: refused: {exc}", file=sys.stderr)
        return 2
    if files is None and not ipaddress.ip_address(bind).is_loopback:
        print(f"run_ingest: warning: plain HTTP on {bind} enabled by {ALLOW_PLAINTEXT_ENV}",
              file=sys.stderr)

    # proxy_headers off: the client address must be the real peer, because
    # the per-sensor source allow list depends on it.
    kwargs = dict(host=bind, port=port, proxy_headers=False, server_header=False)
    if files:
        cert, key = files
        kwargs.update(ssl_certfile=cert, ssl_keyfile=key,
                      ssl_context_factory=tls.uvicorn_context_factory)
        print(f"run_ingest: TLS 1.3 on, certificate {cert}", file=sys.stderr)
    uvicorn.Server(uvicorn.Config(create_ingest_app(), **kwargs)).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
