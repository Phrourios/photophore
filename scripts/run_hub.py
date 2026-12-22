"""Run the hub on loopback. Port comes from PHOTOPHORE_PORT.

Set PHOTOPHORE_TLS_CERT and PHOTOPHORE_TLS_KEY to serve TLS 1.3 only. Both
must be set together. Without them the hub keeps serving plain HTTP. Set
PHOTOPHORE_HTTPS=1 as well so session cookies get the Secure flag.
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import uvicorn

from app import tls


def main() -> int:
    try:
        files = tls.tls_files_from_env()
    except tls.TlsConfigError as exc:
        print(f"run_hub: refused: {exc}", file=sys.stderr)
        return 2
    kwargs = dict(host="127.0.0.1",
                  port=int(os.environ.get("PHOTOPHORE_PORT", "8420")),
                  proxy_headers=False,
                  server_header=False,
                  # An open live stream never ends by itself; do not wait for it.
                  timeout_graceful_shutdown=5)
    if files:
        cert, key = files
        kwargs.update(ssl_certfile=cert, ssl_keyfile=key,
                      ssl_context_factory=tls.uvicorn_context_factory)
        print(f"run_hub: TLS 1.3 on, certificate {cert}", file=sys.stderr)
    uvicorn.Server(uvicorn.Config("app.main:app", **kwargs)).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
