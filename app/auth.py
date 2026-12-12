"""Users, sessions, CSRF. No framework imports beyond what routes need."""
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
from fastapi import Request

from . import config, db as dbmod


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _expiry() -> str:
    dt = datetime.now(timezone.utc) + timedelta(days=config.SESSION_DAYS)
    return dt.isoformat(timespec="seconds")


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(config.BCRYPT_ROUNDS)).decode()


def verify_password(password: str, pw_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), pw_hash.encode())
    except ValueError:
        return False


def valid_username(username: str) -> bool:
    return bool(re.match(config.USERNAME_RE, username or ""))


def create_user(conn, username: str, password: str, is_admin: int = 0):
    row = conn.execute(
        "INSERT INTO users (username, pw_hash, is_admin, created_at) VALUES (?,?,?,?)",
        (username, hash_password(password), is_admin, now_iso()),
    )
    conn.commit()
    return conn.execute("SELECT * FROM users WHERE id=?", (row.lastrowid,)).fetchone()


def authenticate(conn, username: str, password: str):
    row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if row is None:
        # burn similar time so missing users and wrong passwords look alike
        hash_password(password)
        return None
    if verify_password(password, row["pw_hash"]):
        return row
    return None


def create_session(conn, user_id: int, ua: str = "") -> str:
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions (user_id, token_hash, created_at, expires_at, ua) VALUES (?,?,?,?,?)",
        (user_id, hashlib.sha256(token.encode()).hexdigest(), now_iso(), _expiry(), (ua or "")[:200]),
    )
    conn.commit()
    return token


def session_user(conn, token: str):
    """Return the session row joined with its user, or None."""
    if not token:
        return None
    row = conn.execute(
        "SELECT s.id AS session_id, s.expires_at, u.id AS user_id, u.username, u.is_admin "
        "FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash=?",
        (hashlib.sha256(token.encode()).hexdigest(),),
    ).fetchone()
    if row is None or row["expires_at"] < now_iso():
        return None
    conn.execute("UPDATE sessions SET expires_at=? WHERE id=?", (_expiry(), row["session_id"]))
    conn.commit()
    return row


def delete_session(conn, token: str) -> None:
    conn.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
    conn.commit()


def change_password(conn, user_id: int, current: str, new: str) -> tuple[bool, str]:
    """Verify the current password, then set a new one. Returns (ok, error)."""
    row = conn.execute("SELECT pw_hash FROM users WHERE id=?", (user_id,)).fetchone()
    if row is None or not verify_password(current, row["pw_hash"]):
        return False, "current password is wrong"
    if len(new) < config.MIN_PASSWORD_LEN:
        return False, f"new password must be at least {config.MIN_PASSWORD_LEN} characters"
    conn.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(new), user_id))
    conn.commit()
    return True, ""


def server_secret(conn) -> str:
    value = dbmod.setting(conn, "server_secret")
    if not value:
        value = secrets.token_hex(32)
        dbmod.set_setting(conn, "server_secret", value)
    return value


def csrf_token(conn, session_id: int) -> str:
    mac = hmac.new(server_secret(conn).encode(), f"csrf:{session_id}".encode(), hashlib.sha256)
    return mac.hexdigest()


def check_csrf(conn, session_id: int, token: str) -> bool:
    return hmac.compare_digest(csrf_token(conn, session_id), token or "")


def csrf_ok(auth, request) -> bool:
    """CSRF for JSON endpoints: token arrives in the X-CSRF-Token header."""
    if auth.session is None:
        return False
    return check_csrf(auth.conn, auth.session["session_id"], request.headers.get("x-csrf-token", ""))


class Auth:
    """What every route needs: the connection, the session row (or None)."""

    def __init__(self, request: Request):
        self.conn = dbmod.get_conn()
        self.session = session_user(self.conn, request.cookies.get(config.SESSION_COOKIE, ""))

    @property
    def user_id(self):
        return self.session["user_id"] if self.session else None

    @property
    def is_admin(self):
        return bool(self.session and self.session["is_admin"])

    @property
    def username(self):
        return self.session["username"] if self.session else None

    def csrf(self) -> str:
        return csrf_token(self.conn, self.session["session_id"]) if self.session else ""


def get_user_secret(conn, user_id: int, name: str):
    row = conn.execute(
        "SELECT value FROM user_secrets WHERE user_id=? AND name=?", (user_id, name)
    ).fetchone()
    return row["value"] if row else None


def set_user_secret(conn, user_id: int, name: str, value: str) -> None:
    conn.execute(
        "INSERT INTO user_secrets (user_id, name, value) VALUES (?,?,?) "
        "ON CONFLICT(user_id, name) DO UPDATE SET value=excluded.value",
        (user_id, name, value),
    )
    conn.commit()