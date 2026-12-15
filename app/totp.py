"""TOTP (RFC 6238) with a small standard-library implementation.

SHA-1, 6 digits, a 30-second step and a one-step window on either side.
The caller stores the last accepted counter so a code works once per
window. No dependency is needed: hmac, hashlib, base64 and struct are in
the standard library.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6
WINDOW = 1
ISSUER = "Photophore"


def generate_secret() -> str:
    """A new 160-bit secret as unpadded base32 (RFC 4226 key length)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _decode(secret: str) -> bytes:
    pad = "=" * (-len(secret) % 8)
    return base64.b32decode(secret.upper() + pad, casefold=True)


def hotp(secret: str, counter: int) -> str:
    mac = hmac.new(_decode(secret), struct.pack(">Q", int(counter)), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % (10 ** DIGITS):0{DIGITS}d}"


def verify(secret: str, code: str, last_step: int | None = None,
           now: float | None = None) -> int | None:
    """The matching counter, or None.

    A counter at or below last_step is a replay and is refused. Return the
    accepted counter so the caller can save it.
    """
    code = "".join(ch for ch in str(code or "").strip() if ch.isdigit())
    if len(code) != DIGITS:
        return None
    current = int((time.time() if now is None else now) // STEP_SECONDS)
    for delta in range(-WINDOW, WINDOW + 1):
        counter = current + delta
        if counter < 0:
            continue
        if hmac.compare_digest(hotp(secret, counter), code):
            if last_step is not None and counter <= int(last_step):
                return None
            return counter
    return None


def provisioning_uri(username: str, secret: str, issuer: str = ISSUER) -> str:
    label = f"{quote(issuer)}:{quote(username)}"
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"
    )
