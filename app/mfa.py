"""Admin second factor: TOTP enrolment, recovery codes and login challenges.

The TOTP secret is wrapped under the KEK with its own purpose, like the
other secrets. Recovery codes are shown once and stored as SHA-256 hashes.
A login challenge is a short-lived row that carries the password step to
the second-factor form.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from . import keystore, totp

CHALLENGE_MINUTES = 5
RECOVERY_CODE_COUNT = 10
REQUIRE_2FA_SETTING = "auth.require_2fa"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _purpose(user_id: int) -> str:
    return f"totp_secret:{int(user_id)}"


def _hash_code(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def confirmed_row(conn, user_id: int):
    row = conn.execute(
        "SELECT * FROM user_totp WHERE user_id=? AND confirmed_at IS NOT NULL", (user_id,)
    ).fetchone()
    return row


def has_confirmed_totp(conn, user_id: int) -> bool:
    return confirmed_row(conn, user_id) is not None


def recover_codes_left(conn, user_id: int) -> int:
    row = conn.execute(
        "SELECT COUNT(*) c FROM user_recovery_codes WHERE user_id=? AND used_at IS NULL",
        (user_id,),
    ).fetchone()
    return int(row["c"]) if row else 0


def pending_secret(conn, user_id: int) -> str | None:
    row = conn.execute("SELECT secret FROM user_totp WHERE user_id=?", (user_id,)).fetchone()
    if row is None:
        return None
    return keystore.get_store().unwrap(row["secret"], _purpose(user_id))


def start_enrollment(conn, user_id: int, username: str) -> tuple[str, str]:
    """Make a new pending secret and return (secret, otpauth URI)."""
    if has_confirmed_totp(conn, user_id):
        raise ValueError("two-step login is already on")
    secret = totp.generate_secret()
    wrapped = keystore.get_store().wrap(secret, _purpose(user_id))
    conn.execute(
        "INSERT INTO user_totp (user_id, secret, confirmed_at, last_step, created_at) "
        "VALUES (?,?,NULL,NULL,?) "
        "ON CONFLICT(user_id) DO UPDATE SET secret=excluded.secret, confirmed_at=NULL, "
        "last_step=NULL, created_at=excluded.created_at",
        (user_id, wrapped, now_iso()),
    )
    conn.commit()
    return secret, totp.provisioning_uri(username, secret)


def confirm_enrollment(conn, user_id: int, code: str, now: float | None = None):
    """Check one code against the pending secret. Returns recovery codes or None."""
    row = conn.execute("SELECT secret FROM user_totp WHERE user_id=?", (user_id,)).fetchone()
    if row is None:
        return None
    secret = keystore.get_store().unwrap(row["secret"], _purpose(user_id))
    step = totp.verify(secret, code, last_step=None, now=now)
    if step is None:
        return None
    ts = now_iso()
    conn.execute(
        "UPDATE user_totp SET confirmed_at=?, last_step=? WHERE user_id=?",
        (ts, step, user_id),
    )
    conn.execute("DELETE FROM user_recovery_codes WHERE user_id=?", (user_id,))
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = secrets.token_hex(5)
        code_text = f"{raw[:5]}-{raw[5:]}"
        codes.append(code_text)
        conn.execute(
            "INSERT INTO user_recovery_codes (user_id, code_hash, used_at, created_at) "
            "VALUES (?,?,NULL,?)",
            (user_id, _hash_code(code_text), ts),
        )
    conn.commit()
    return codes


def verify_login(conn, user_id: int, code: str, now: float | None = None) -> bool:
    """Check a TOTP code and save the accepted counter for replay protection."""
    row = confirmed_row(conn, user_id)
    if row is None:
        return False
    secret = keystore.get_store().unwrap(row["secret"], _purpose(user_id))
    step = totp.verify(secret, code, last_step=row["last_step"], now=now)
    if step is None:
        return False
    conn.execute("UPDATE user_totp SET last_step=? WHERE user_id=?", (step, user_id))
    conn.commit()
    return True


def use_recovery_code(conn, user_id: int, code: str, now: float | None = None) -> bool:
    """Use one recovery code. Each code works once."""
    cleaned = str(code or "").strip().lower()
    if not cleaned:
        return False
    digest = _hash_code(cleaned)
    row = conn.execute(
        "SELECT id, used_at FROM user_recovery_codes WHERE user_id=? AND code_hash=?",
        (user_id, digest),
    ).fetchone()
    if row is None or row["used_at"]:
        return False
    conn.execute("UPDATE user_recovery_codes SET used_at=? WHERE id=?", (now_iso(), row["id"]))
    conn.commit()
    return True


def create_challenge(conn, user_id: int, ip: str) -> str:
    token = secrets.token_urlsafe(32)
    ts = datetime.now(timezone.utc)
    expires = (ts + timedelta(minutes=CHALLENGE_MINUTES)).isoformat(timespec="seconds")
    # Drop stale rows so the table stays small.
    cutoff = (ts - timedelta(hours=1)).isoformat(timespec="seconds")
    conn.execute("DELETE FROM login_challenges WHERE expires_at<?", (cutoff,))
    conn.execute(
        "INSERT INTO login_challenges (user_id, token_hash, created_at, expires_at, ip) "
        "VALUES (?,?,?,?,?)",
        (user_id, _hash_code(token), ts.isoformat(timespec="seconds"), expires, ip or ""),
    )
    conn.commit()
    return token


def read_challenge(conn, token: str):
    """The challenge with its user row, or None when missing or expired."""
    if not token:
        return None
    row = conn.execute(
        "SELECT c.id AS challenge_id, c.user_id, c.expires_at, u.username, u.is_admin "
        "FROM login_challenges c JOIN users u ON u.id=c.user_id WHERE c.token_hash=?",
        (_hash_code(token),),
    ).fetchone()
    if row is None:
        return None
    try:
        expires = datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00"))
    except ValueError:
        delete_challenge(conn, token)
        return None
    if datetime.now(timezone.utc) >= expires:
        delete_challenge(conn, token)
        return None
    return row


def delete_challenge(conn, token: str) -> None:
    conn.execute("DELETE FROM login_challenges WHERE token_hash=?", (_hash_code(token),))
    conn.commit()
