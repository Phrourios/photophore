"""Users, sessions, CSRF. No framework imports beyond what routes need."""
import hashlib
import hmac
import ipaddress
import re
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
from fastapi import Request

from . import config, db as dbmod, keystore

# Settings key holding the SHA-256 hash of the one-time first-run token.
SETUP_TOKEN_KEY = "setup_token_hash"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _idle_delta(is_admin) -> timedelta:
    minutes = config.SESSION_IDLE_ADMIN_MINUTES if is_admin else config.SESSION_IDLE_USER_MINUTES
    return timedelta(minutes=minutes)


def _expiry(is_admin) -> str:
    return (datetime.now(timezone.utc) + _idle_delta(is_admin)).isoformat(timespec="seconds")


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
    row = conn.execute("SELECT is_admin FROM users WHERE id=?", (user_id,)).fetchone()
    is_admin = bool(row["is_admin"]) if row else False
    conn.execute(
        "INSERT INTO sessions (user_id, token_hash, created_at, expires_at, ua) VALUES (?,?,?,?,?)",
        (user_id, hashlib.sha256(token.encode()).hexdigest(), now_iso(), _expiry(is_admin), (ua or "")[:200]),
    )
    conn.commit()
    return token


def session_user(conn, token: str):
    """Return the session row joined with its user, or None.

    A session ends at the absolute lifetime from its creation, or after the
    idle timeout since the last request (10 minutes for admins, 15 for
    users). Every request pushes the idle deadline forward.
    """
    if not token:
        return None
    row = conn.execute(
        "SELECT s.id AS session_id, s.created_at, s.expires_at, "
        "u.id AS user_id, u.username, u.is_admin "
        "FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash=?",
        (hashlib.sha256(token.encode()).hexdigest(),),
    ).fetchone()
    if row is None:
        return None
    now = datetime.now(timezone.utc)
    try:
        created = _parse_iso(row["created_at"])
        idle_deadline = _parse_iso(row["expires_at"])
    except ValueError:
        delete_session(conn, token)
        return None
    if now - created > timedelta(hours=config.SESSION_ABSOLUTE_HOURS) or now >= idle_deadline:
        conn.execute("DELETE FROM sessions WHERE id=?", (row["session_id"],))
        conn.commit()
        return None
    conn.execute("UPDATE sessions SET expires_at=? WHERE id=?", (_expiry(row["is_admin"]), row["session_id"]))
    conn.commit()
    return row


def delete_session(conn, token: str) -> None:
    conn.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
    conn.commit()


def delete_other_sessions(conn, user_id: int, keep_session_id=None) -> None:
    """Drop every session for a user except the one that made the change."""
    if keep_session_id is None:
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    else:
        conn.execute("DELETE FROM sessions WHERE user_id=? AND id<>?", (user_id, keep_session_id))
    conn.commit()


def change_password(conn, user_id: int, current: str, new: str, keep_session_id=None) -> tuple[bool, str]:
    """Verify the current password, then set a new one. Returns (ok, error)."""
    row = conn.execute("SELECT pw_hash FROM users WHERE id=?", (user_id,)).fetchone()
    if row is None or not verify_password(current, row["pw_hash"]):
        return False, "current password is wrong"
    if len(new) < config.MIN_PASSWORD_LEN:
        return False, f"new password must be at least {config.MIN_PASSWORD_LEN} characters"
    conn.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(new), user_id))
    conn.commit()
    # A password change ends every other signed-in session for this user.
    delete_other_sessions(conn, user_id, keep_session_id)
    return True, ""


# --- cookie helpers -------------------------------------------------------

def request_is_tls(request: Request) -> bool:
    if config.HTTPS_ONLY:
        return True
    if request.url.scheme == "https":
        return True
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return proto == "https"


def session_cookie_name(request: Request) -> str:
    return config.SECURE_SESSION_COOKIE if request_is_tls(request) else config.SESSION_COOKIE


def session_cookie_secure(request: Request) -> bool:
    return request_is_tls(request)


def _cookie_candidates(request: Request) -> list[str]:
    names = [session_cookie_name(request), config.SESSION_COOKIE, config.SECURE_SESSION_COOKIE]
    seen = []
    for name in names:
        if name not in seen:
            seen.append(name)
    return seen


def request_session_token(request: Request) -> str:
    for name in _cookie_candidates(request):
        value = request.cookies.get(name)
        if value:
            return value
    return ""


def set_session_cookie(response, request: Request, token: str) -> None:
    response.set_cookie(
        session_cookie_name(request),
        token,
        httponly=True,
        samesite="lax",
        secure=session_cookie_secure(request),
        max_age=config.SESSION_ABSOLUTE_HOURS * 3600,
        path="/",
    )


def clear_session_cookie(response, request: Request) -> None:
    for name in _cookie_candidates(request):
        if name in request.cookies:
            response.delete_cookie(name, path="/", secure=name.startswith("__Host-"))


# --- login throttle -------------------------------------------------------

def client_ip(request: Request) -> str:
    peer = (request.client.host if request.client else "") or ""
    if not (config.TRUST_PROXY and _is_loopback(peer)):
        return peer
    # A local proxy appends the address it saw. The rightmost valid entry is
    # the one the proxy added, so a client-supplied earlier entry is ignored.
    forwarded = request.headers.get("x-forwarded-for", "")
    for item in reversed(forwarded.split(",")):
        candidate = item.strip()
        if not candidate:
            continue
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        return candidate
    return peer


def record_login_failure(conn, username: str, ip: str) -> None:
    conn.execute(
        "INSERT INTO login_failures (username, ip, ts) VALUES (?,?,?)",
        ((username or "").strip().lower(), ip or "", now_iso()),
    )
    # Keep the table bounded: rows older than one day no longer count.
    cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
    conn.execute("DELETE FROM login_failures WHERE ts<?", (cutoff,))
    conn.commit()


def _window_start() -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=config.LOGIN_WINDOW_MINUTES)).isoformat(timespec="seconds")


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def login_locked(conn, username: str, ip: str) -> bool:
    """True when this username or this client IP has too many recent failures."""
    start = _window_start()
    name = (username or "").strip().lower()
    by_name = conn.execute(
        "SELECT COUNT(*) c FROM login_failures WHERE username=? AND ts>=?", (name, start)
    ).fetchone()["c"]
    if by_name >= config.LOGIN_MAX_FAILURES:
        return True
    # Behind a local reverse proxy (tailscale serve) every client arrives from
    # loopback. A per-IP lock there would lock out every user, the admin too,
    # so only the per-username limit applies to loopback addresses.
    if _is_loopback(ip):
        return False
    by_ip = conn.execute(
        "SELECT COUNT(*) c FROM login_failures WHERE ip=? AND ts>=?", (ip or "", start)
    ).fetchone()["c"]
    return by_ip >= config.LOGIN_MAX_FAILURES


def clear_login_failures(conn, username: str, ip: str) -> None:
    conn.execute(
        "DELETE FROM login_failures WHERE username=? OR ip=?",
        ((username or "").strip().lower(), ip or ""),
    )
    conn.commit()


def unlock_username(conn, username: str) -> None:
    """Clear one account's failures and the failures from its client IPs.

    Without the IP rows the account would stay locked when its own IP also
    crossed the limit.
    """
    name = (username or "").strip().lower()
    ips = [r["ip"] for r in conn.execute(
        "SELECT DISTINCT ip FROM login_failures WHERE username=?", (name,)
    ).fetchall()]
    conn.execute("DELETE FROM login_failures WHERE username=?", (name,))
    if ips:
        marks = ",".join("?" for _ in ips)
        conn.execute(f"DELETE FROM login_failures WHERE ip IN ({marks})", ips)
    conn.commit()


def locked_usernames(conn):
    """Usernames currently over the failure limit, for the admin page."""
    start = _window_start()
    rows = conn.execute(
        "SELECT username, COUNT(*) c, MAX(ts) last FROM login_failures "
        "WHERE ts>=? GROUP BY username HAVING c>=? ORDER BY last DESC",
        (start, config.LOGIN_MAX_FAILURES),
    ).fetchall()
    return [dict(r) for r in rows]


# --- first-run setup token ------------------------------------------------

def admin_exists(conn) -> bool:
    return conn.execute("SELECT 1 FROM users WHERE is_admin=1 LIMIT 1").fetchone() is not None


def issue_setup_token(conn) -> str | None:
    """Make a fresh one-time token, store only its hash, and return it.

    Returns None when an admin already exists.
    """
    if admin_exists(conn):
        # A crash between "admin created" and "token cleared" can leave a hash.
        clear_setup_token(conn)
        return None
    token = secrets.token_urlsafe(24)
    dbmod.set_setting(conn, SETUP_TOKEN_KEY, hashlib.sha256(token.encode()).hexdigest())
    return token


def verify_setup_token(conn, token: str) -> bool:
    stored = dbmod.setting(conn, SETUP_TOKEN_KEY)
    if not stored or not token:
        return False
    return hmac.compare_digest(stored, hashlib.sha256(token.encode()).hexdigest())


def clear_setup_token(conn) -> None:
    conn.execute("DELETE FROM settings WHERE key=?", (SETUP_TOKEN_KEY,))
    conn.commit()


def server_secret(conn) -> str:
    """The CSRF signing secret, wrapped under the KEK. Generated wrapped on
    first use. Raises keystore.KeystoreError when the stored value is not
    wrapped: plaintext secrets are not accepted after migration."""
    value = dbmod.setting(conn, "server_secret")
    ks = keystore.get_store()
    if not value:
        plain = secrets.token_hex(32)
        dbmod.set_setting(conn, "server_secret", ks.wrap(plain, "server_secret"))
        return plain
    return ks.unwrap(value, "server_secret")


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
        self.session = session_user(self.conn, request_session_token(request))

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
    if row is None:
        return None
    return keystore.get_store().unwrap(row["value"], f"user_secret:{user_id}:{name}")


def set_user_secret(conn, user_id: int, name: str, value: str) -> None:
    wrapped = keystore.get_store().wrap(value, f"user_secret:{user_id}:{name}")
    conn.execute(
        "INSERT INTO user_secrets (user_id, name, value) VALUES (?,?,?) "
        "ON CONFLICT(user_id, name) DO UPDATE SET value=excluded.value",
        (user_id, name, wrapped),
    )
    conn.commit()
