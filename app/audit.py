"""Tamper-evident audit log: append-only and hash-chained (NIST AU-2, AU-9, AU-10).

Every row records who did what, to which target, from which IP, and when.
Each row stores a SHA-256 hash over a canonical JSON encoding of its own
fields plus the previous row's hash, so the first row chains onto 64 zeros
and every later row proves the rows before it. SQLite triggers refuse
UPDATE and DELETE on the table, and scripts/audit_verify.py re-walks the
chain to prove it is intact.

Rules for callers:

- Never pass a password, token, key or secret in any argument. The detail
  field is for names, counts and states. As a second line of defense,
  record() masks values under keys named password, token, key or secret.
- detail must be JSON-serializable. It is stored as compact JSON text,
  capped at DETAIL_MAX characters.
- Insert only through record(). The application never updates or deletes
  audit rows.
"""
import hashlib
import json
from datetime import datetime, timezone

# The first row chains onto this. 64 zeros, never a real hash.
GENESIS_HASH = "0" * 64

DETAIL_MAX = 2000
ACTOR_MAX = 64
ACTION_MAX = 128
TARGET_MAX = 256
IP_MAX = 64

# The action names the hub writes. A convention, not a constraint: record()
# accepts any action string, but every route uses one of these.
ACTIONS = (
    "learning.extended",
    "learning.ended_early",
    "learning.length_changed",
    "learning.relearn_started",
    "learning.decision",
    "learning.production_started",
    "login.success",
    "login.failed",
    "login.locked",
    "logout",
    "account.unlocked",
    "password.changed",
    "user.created",
    "setup.done",
    "sensor.created",
    "sensor.key_revoked",
    "sensor.key_rotated",
    "finding.suppressed",
    "finding.resolved",
    "finding.reopened",
    "finding.unsuppressed",
    "finding.reviewed",
    "finding.decision_ended",
    "address.known_device",
    "address.decision_ended",
    "decisions.hours_changed",
    "engagement.imported",
    "engagement.changed",
    "retention.changed",
    "integration.settings_saved",
    "integration.run_started",
    "fleet.token_created",
    "fleet.token_revoked",
    "fleet.node_approved",
    "fleet.node_revoked",
    "api_token.created",
    "api_token.first_use",
    "api_token.use_failed",
    "api_token.revoked",
    "auth.2fa_enrolled",
    "auth.2fa_failed",
    "auth.recovery_used",
    "auth.require_2fa_changed",
    "alert.acknowledged",
    "automation.ownership_changed",
    "model.approved",
    "model.unapproved",
)

# Detail keys whose values get masked, so a caller who slips a secret into a
# detail dict still cannot write it into the log.
_SECRET_KEYS = {"password", "token", "key", "secret", "api_key", "apikey", "pass", "pw"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _redact(value):
    """Mask secret-shaped values at any depth inside a detail value."""
    if isinstance(value, dict):
        return {k: ("[redacted]" if str(k).lower() in _SECRET_KEYS else _redact(v))
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value]
    return value


def _detail_text(detail) -> str:
    if detail is None:
        detail = {}
    text = json.dumps(_redact(detail), sort_keys=True, separators=(",", ":"))
    if len(text) > DETAIL_MAX:
        # Truncation keeps the stored text what the hash covers. verify()
        # hashes the stored text, so a cut row still verifies.
        text = text[:DETAIL_MAX]
    return text


def _row_hash(ts, actor, action, target, detail, ip, prev_hash) -> str:
    payload = json.dumps(
        {"ts": ts, "actor": actor, "action": action, "target": target,
         "detail": detail, "ip": ip, "prev_hash": prev_hash},
        sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def last_hash(conn) -> str:
    """The hash of the newest row, or the genesis hash on an empty log."""
    row = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    return row[0] if row else GENESIS_HASH


def record(conn, actor, action, target, detail, ip) -> int:
    """Append one audit row and return its id.

    The row is chained onto the newest row's hash. BEGIN IMMEDIATE takes the
    write lock before the previous hash is read, so two threads cannot chain
    onto the same row.
    """
    ts = now_iso()
    actor = (actor or "system")[:ACTOR_MAX]
    action = (action or "")[:ACTION_MAX]
    target = (target or "")[:TARGET_MAX]
    ip = (ip or "")[:IP_MAX]
    detail_text = _detail_text(detail)
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    prev = last_hash(conn)
    row_hash = _row_hash(ts, actor, action, target, detail_text, ip, prev)
    cur = conn.execute(
        "INSERT INTO audit_log (ts, actor, action, target, detail, ip, prev_hash, hash) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (ts, actor, action, target, detail_text, ip, prev, row_hash),
    )
    conn.commit()
    return cur.lastrowid


def verify(conn):
    """Walk the chain from the first row.

    Returns the id of the first broken row, or None when the chain is
    intact. An empty log is intact. A row is broken when its stored
    prev_hash does not match the row before it, or when the SHA-256 over
    its fields and prev_hash does not match its stored hash.
    """
    prev = GENESIS_HASH
    cur = conn.execute("SELECT * FROM audit_log ORDER BY id")
    cols = [d[0] for d in cur.description]
    for values in cur:
        row = dict(zip(cols, values))
        if row["prev_hash"] != prev:
            return row["id"]
        if _row_hash(row["ts"], row["actor"], row["action"], row["target"],
                     row["detail"], row["ip"], row["prev_hash"]) != row["hash"]:
            return row["id"]
        prev = row["hash"]
    return None


def list_recent(conn, limit=200):
    """The newest rows, newest first."""
    return conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()


def count(conn) -> int:
    return conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]