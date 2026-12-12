#!/usr/bin/env python3
"""Run the Photophore ingest app.

PHOTOPHORE_INGEST_BIND: 127.0.0.1 (default) or one LAN address. A wildcard
(0.0.0.0, ::) or a public address is refused: the ingest app is never
published to the internet. PHOTOPHORE_INGEST_PORT: default 8421.
"""
import ipaddress
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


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


def main() -> int:
    bind = os.environ.get("PHOTOPHORE_INGEST_BIND", "127.0.0.1")
    port = int(os.environ.get("PHOTOPHORE_INGEST_PORT", "8421"))
    try:
        bind = check_bind(bind)
    except ValueError as exc:
        print(f"run_ingest: refused: {exc}", file=sys.stderr)
        return 2
    import uvicorn

    from app.ingest import create_ingest_app

    # proxy_headers off: the client address must be the real peer, because
    # the per-sensor source allow list depends on it.
    uvicorn.run(create_ingest_app(), host=bind, port=port, proxy_headers=False, server_header=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
