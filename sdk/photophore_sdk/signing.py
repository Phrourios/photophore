"""Event signing for external plugins (HMAC-SHA256, standard library only).

This is the same scheme the built-in sensors use; see docs/PLATFORM.md,
"Event contract". The signed message is:

    str(ts) + "\\n" + nonce + "\\n" + raw request body

ts is integer Unix seconds. nonce is 16 to 64 characters from [A-Za-z0-9_-].
"""
import hashlib
import hmac
import secrets
import time

HEADER_SENSOR = "X-Photophore-Sensor"
HEADER_TS = "X-Photophore-Ts"
HEADER_NONCE = "X-Photophore-Nonce"
HEADER_SIG = "X-Photophore-Sig"


def _message(ts: int, nonce: str, body: bytes) -> bytes:
    return f"{ts}\n{nonce}\n".encode() + body


def sign(key: str, ts: int, nonce: str, body: bytes) -> str:
    return hmac.new(key.encode(), _message(ts, nonce, body), hashlib.sha256).hexdigest()


def signed_headers(sensor: str, key: str, body: bytes, ts: int | None = None,
                   nonce: str | None = None) -> dict:
    """Headers a plugin sends with one batch."""
    ts = int(time.time()) if ts is None else ts
    nonce = nonce or secrets.token_urlsafe(18)
    return {
        HEADER_SENSOR: sensor,
        HEADER_TS: str(ts),
        HEADER_NONCE: nonce,
        HEADER_SIG: sign(key, ts, nonce, body),
    }
