"""Sensor event signing (HMAC-SHA256). Standard library only.

Sensors and the ingest app share this exact algorithm; see docs/PLATFORM.md,
"Event contract". The signed message is:

    str(ts) + "\\n" + nonce + "\\n" + raw request body

ts is integer Unix seconds. nonce is 16 to 64 characters from [A-Za-z0-9_-].
"""
import hashlib
import hmac
import re
import secrets
import time

HEADER_SENSOR = "X-Photophore-Sensor"
HEADER_TS = "X-Photophore-Ts"
HEADER_NONCE = "X-Photophore-Nonce"
HEADER_SIG = "X-Photophore-Sig"

MAX_SKEW_SECONDS = 300
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def _message(ts: int, nonce: str, body: bytes) -> bytes:
    return f"{ts}\n{nonce}\n".encode() + body


def sign(key: str, ts: int, nonce: str, body: bytes) -> str:
    return hmac.new(key.encode(), _message(ts, nonce, body), hashlib.sha256).hexdigest()


def signed_headers(sensor_id: str, key: str, body: bytes, ts: int | None = None, nonce: str | None = None) -> dict:
    """Headers a sensor sends with one batch."""
    ts = int(time.time()) if ts is None else ts
    nonce = nonce or secrets.token_urlsafe(18)
    return {
        HEADER_SENSOR: sensor_id,
        HEADER_TS: str(ts),
        HEADER_NONCE: nonce,
        HEADER_SIG: sign(key, ts, nonce, body),
    }


def check(key: str, ts_header: str, nonce: str, sig: str, body: bytes, now: float | None = None) -> str | None:
    """Return None when the signature is good, or a short reason when it is not.

    The caller still has to check that the nonce was not used before.
    """
    try:
        ts = int(ts_header)
    except (TypeError, ValueError):
        return "bad timestamp"
    now = time.time() if now is None else now
    if abs(now - ts) > MAX_SKEW_SECONDS:
        return "timestamp outside window"
    if not NONCE_RE.match(nonce or ""):
        return "bad nonce"
    if not hmac.compare_digest(sign(key, ts, nonce, body), (sig or "").lower()):
        return "bad signature"
    return None
