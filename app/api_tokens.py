"""Scoped, expiring API tokens for the /api/v1 read API.

A token is `pph_` followed by 32 random bytes in URL-safe base64. The
database keeps only a SHA-256 hash and a short display prefix. Scopes are
explicit and there is no wildcard. Every token has an expiry of 1 to 365
days and an optional source list that accepts LAN addresses only.

Every create, revoke, first use and failed use is written to the audit log.
The token value never enters the log. Failed uses are rate limited per
client address.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from . import audit as audit_mod

PREFIX = "pph_"
SCOPES = (
    "read:findings",
    "read:events",
    "read:cases",
    "read:fleet",
    "read:audit",
    "write:cases",
    "write:alerts-ack",
)
MIN_DAYS = 1
MAX_DAYS = 365
DEFAULT_DAYS = 90
FAIL_WINDOW_MINUTES = 5
FAIL_MAX = 20
NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class TokenError(Exception):
    """A rejected token attempt. Carries the HTTP status and audit reason."""

    def __init__(self, status: int, message: str, reason: str, prefix: str = ""):
        super().__init__(message)
        self.status = status
        self.message = message
        self.reason = reason
        self.prefix = prefix


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def parse_sources(text: str | None) -> list[str]:
    """Optional comma or space separated LAN addresses or CIDRs."""
    raw = (text or "").strip()
    if not raw:
        return []
    out = []
    for part in re.split(r"[,\s]+", raw):
        if not part:
            continue
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError as exc:
            raise ValueError(f"{part} is not an address or CIDR") from exc
        if net.prefixlen == 0 or not (net.is_private or net.is_loopback or net.is_link_local):
            raise ValueError(f"{part} is not a LAN address")
        out.append(str(net))
    return out


def source_allowed(sources: list[str], address: str) -> bool:
    if not sources:
        return True
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    for entry in sources:
        try:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def create_token(conn, user_id: int, name: str, scopes: list[str], days: int,
                 sources_text: str | None = None, now: float | None = None) -> dict:
    name = (name or "").strip()
    if not NAME_RE.match(name):
        raise ValueError("name: 1 to 64 letters, digits, dot, dash, underscore or colon")
    chosen = [s for s in SCOPES if s in set(scopes or [])]
    if not chosen:
        raise ValueError("choose at least one scope")
    if any(s not in SCOPES for s in (scopes or [])):
        raise ValueError("unknown scope")
    try:
        days = int(days)
    except (TypeError, ValueError) as exc:
        raise ValueError("expiry must be a whole number of days") from exc
    if not MIN_DAYS <= days <= MAX_DAYS:
        raise ValueError(f"expiry must be {MIN_DAYS} to {MAX_DAYS} days")
    sources = parse_sources(sources_text or "")
    token = PREFIX + secrets.token_urlsafe(32)
    prefix = token[:12]
    stamp = time.time() if now is None else now
    created = datetime.fromtimestamp(stamp, timezone.utc)
    expires = created + timedelta(days=days)
    cur = conn.execute(
        "INSERT INTO api_tokens (user_id, name, prefix, token_hash, scopes, sources, "
        "created_at, expires_at) VALUES (?,?,?,?,?,?,?,?)",
        (
            int(user_id), name, prefix, _hash(token), json.dumps(chosen),
            json.dumps(sources) if sources else None,
            created.isoformat(timespec="seconds"), expires.isoformat(timespec="seconds"),
        ),
    )
    conn.commit()
    return {
        "id": int(cur.lastrowid), "name": name, "prefix": prefix, "token": token,
        "scopes": chosen, "sources": sources, "expires_at": expires.isoformat(timespec="seconds"),
    }


def list_tokens(conn, now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    out = []
    rows = conn.execute(
        "SELECT * FROM api_tokens ORDER BY id DESC"
    ).fetchall()
    for row in rows:
        try:
            expires_epoch = datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00")).timestamp()
        except ValueError:
            expires_epoch = 0
        if row["revoked_at"]:
            state = "revoked"
        elif expires_epoch <= now:
            state = "expired"
        else:
            state = "active"
        out.append({
            "id": row["id"], "name": row["name"], "prefix": row["prefix"],
            "scopes": json.loads(row["scopes"]), "sources": json.loads(row["sources"]) if row["sources"] else [],
            "created_at": row["created_at"], "expires_at": row["expires_at"],
            "last_used_at": row["last_used_at"], "last_used_ip": row["last_used_ip"],
            "revoked_at": row["revoked_at"], "state": state,
        })
    return out


def revoke_token(conn, token_id: int) -> bool:
    cur = conn.execute(
        "UPDATE api_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
        (now_iso(), token_id),
    )
    conn.commit()
    return cur.rowcount > 0


# ------------------------------------------------------------------ failures

def failure_locked(conn, ip: str, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    cutoff = datetime.fromtimestamp(now - FAIL_WINDOW_MINUTES * 60, timezone.utc).isoformat(timespec="seconds")
    row = conn.execute(
        "SELECT COUNT(*) c FROM api_token_failures WHERE ip=? AND ts>=?", (ip or "", cutoff)
    ).fetchone()
    return int(row["c"]) >= FAIL_MAX


def _record_failure(conn, ip: str, now: float | None = None) -> None:
    now = time.time() if now is None else now
    ts = datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds")
    conn.execute("INSERT INTO api_token_failures (ip, ts) VALUES (?,?)", (ip or "", ts))
    cutoff = datetime.fromtimestamp(now - 86400, timezone.utc).isoformat(timespec="seconds")
    conn.execute("DELETE FROM api_token_failures WHERE ts<?", (cutoff,))
    conn.commit()


def authenticate(conn, authorization: str, ip: str, scope: str,
                 now: float | None = None):
    """Check a Bearer token for one scope.

    Returns the token row joined with its username. Raises TokenError on a
    failed attempt after writing the audit row and the failure row.
    """
    now = time.time() if now is None else now
    if failure_locked(conn, ip, now):
        raise TokenError(429, "too many failed token attempts", "rate_limited")
    raw = ""
    value = (authorization or "").strip()
    if value.lower().startswith("bearer "):
        raw = value[7:].strip()
    if not raw or not raw.startswith(PREFIX):
        return _fail(conn, ip, now, TokenError(401, "invalid token", "unknown", ""))

    digest = _hash(raw)
    row = conn.execute(
        "SELECT t.*, u.username FROM api_tokens t JOIN users u ON u.id=t.user_id "
        "WHERE t.token_hash=?", (digest,),
    ).fetchone()
    if row is None:
        return _fail(conn, ip, now, TokenError(401, "invalid token", "unknown", ""))
    if not hmac.compare_digest(row["token_hash"], digest):
        return _fail(conn, ip, now, TokenError(401, "invalid token", "unknown", ""))
    prefix = row["prefix"]
    if row["revoked_at"]:
        return _fail(conn, ip, now, TokenError(401, "invalid token", "revoked", prefix))
    try:
        expires = datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00")).timestamp()
    except ValueError:
        expires = 0
    if expires <= now:
        return _fail(conn, ip, now, TokenError(401, "invalid token", "expired", prefix))
    sources = json.loads(row["sources"]) if row["sources"] else []
    if not source_allowed(sources, ip):
        return _fail(conn, ip, now, TokenError(403, "address not allowed for this token", "source", prefix))
    scopes = json.loads(row["scopes"])
    if scope not in scopes:
        return _fail(conn, ip, now, TokenError(403, "token lacks this scope", "scope", prefix))

    ts = datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds")
    first_use = row["last_used_at"] is None
    conn.execute(
        "UPDATE api_tokens SET last_used_at=?, last_used_ip=? WHERE id=?",
        (ts, ip or "", row["id"]),
    )
    conn.commit()
    if first_use:
        audit_mod.record(conn, row["username"], "api_token.first_use", prefix,
                         {"name": row["name"], "scopes": scopes, "scope": scope}, ip or "")
    return row


def _fail(conn, ip: str, now: float, error: TokenError):
    _record_failure(conn, ip, now)
    audit_mod.record(
        conn, "api", "api_token.use_failed", error.prefix or "unknown",
        {"reason": error.reason}, ip or "",
    )
    raise error
