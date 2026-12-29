"""Platform tables: sites, sensors, sensor keys, events and the scan ledger.

This module is the only code that writes these tables. The ingest app
(app/ingest.py) reaches the database through it and nothing else.

Platform rows belong to the household, not to one user: they carry site_id,
not user_id, and only admins can read them (docs/PLATFORM.md).
"""
import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from . import keystore, outbox

SITE_ID = 1  # one site per instance; the column is there for later

# A rotated sensor key keeps verifying for this long after the rotation, so
# an operator can update the sensor without losing batches. See
# docs/SECURITY.md, "Key wrapping and rotation".
ROTATE_OVERLAP_SECONDS = 24 * 3600

# The platform tables are created by the numbered migrations in
# app/migrations/ (app/schema.py runs them).

SENSOR_KINDS = (
    "scanner", "honeypot", "host", "dns", "ai-audit", "ext", "other",
    # Telemetry lane (additive): first-class, out-of-process gateway and DNS
    # sensors. Each owns its device credentials outside the hub.
    "unifi", "opnsense", "dnswatch",
    # AI activity lane (additive, 2026-12-21): optional, on a model host only.
    "ai-activity",
)
# Integrations run inside the hub. Their sensor rows have no key, so nothing
# can send events as an integration through the ingest app.
INTEGRATION_SENSOR_KIND = "integration"
SENSOR_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")
TELEMETRY_EVENT_KINDS = (
    "net.flow.rollup", "net.dns.rollup", "web.category.rollup", "net.health",
    "net.device", "net.client", "net.alert", "ai.egress",
)
EVENT_KINDS: tuple[str, ...] = (
    "scan.run", "scan.host", "scan.diff", "ai.exposure",
    "pot.hit", "pot.session", "pot.canary",
    "host.inventory", "host.exposure", "sensor.health",
    "ext.finding", "ext.clear",
) + TELEMETRY_EVENT_KINDS
# Fleet lane (additive, 2026-12-14).
FLEET_EVENT_KINDS = ("node.heartbeat",)
EVENT_KINDS = EVENT_KINDS + FLEET_EVENT_KINDS
# Web exposure lane (additive, 2026-12-15): read-only GET proofs from the scanner.
WEB_EVENT_KINDS = ("web.exposure",)
# Exposure lane (additive, 2026-12-15). A gateway sensor reports its WAN port
# forwards as state: the latest event per forward wins (see port_forwards).
# Not a rollup kind, so it stays out of TELEMETRY_EVENT_KINDS.
EXPOSURE_EVENT_KINDS = ("net.portforward",)
EVENT_KINDS = EVENT_KINDS + WEB_EVENT_KINDS + EXPOSURE_EVENT_KINDS
# AI activity lane (additive, 2026-12-21): who called a local model and what a
# load displaced. Metadata only; see docs/design/local-ai-activity.md.
AI_ACTIVITY_EVENT_KINDS = ("ai.request", "ai.model_event", "ai.request.rollup")
EVENT_KINDS = EVENT_KINDS + AI_ACTIVITY_EVENT_KINDS
# Automation lane (additive, 2026-12-23): one job that starts by itself and
# whether its code needs a model. See docs/AUTOMATIONS.md.
AUTOMATION_EVENT_KINDS = ("host.automation",)
EVENT_KINDS = EVENT_KINDS + AUTOMATION_EVENT_KINDS
# Model integrity lane (additive, 2026-12-29): header metadata and hashes of
# model artifacts from the core host sensor only. See docs/design/ai-integrity.md.
MODEL_EVENT_KINDS = ("model.artifact",)
EVENT_KINDS = EVENT_KINDS + MODEL_EVENT_KINDS
AI_ACTIVITY_SENSOR_KIND = "ai-activity"
# A key that would hold what a person or a model wrote. The sensor never sends
# one; the hub refuses the event anyway, so a changed sensor cannot store it.
AI_CONTENT_KEYS = frozenset((
    "prompt", "prompts", "message", "messages", "body", "request_body", "response_body",
    "completion", "completions", "content", "arguments", "tool_arguments", "tool_result",
    "tool_results", "response", "embedding", "embeddings",
))
AI_CONFIDENCE = ("exact", "strong", "probable", "inferred", "conflict", "unattributed")
# Model artifacts carry hashes and metadata only. Any of these keys is refused.
MODEL_FORMATS = ("gguf", "safetensors", "onnx", "diffusers")
MODEL_HASH_FIELDS = ("sha256", "chat_template_sha256", "tokenizer_sha256", "config_sha256",
                     "adapter_base_model_sha256")
MODEL_FORBIDDEN_KEYS = frozenset((
    "chat_template", "template", "template_text", "text", "completion", "response",
    "tensor_data", "tensor_bytes", "weights", "safetensors_data",
)) | AI_CONTENT_KEYS
_MODEL_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
# A node row is made by the join route, never by the Sensors form, so the
# kind is not in SENSOR_KINDS.
NODE_SENSOR_KIND = "node"
NODE_ROLES = ("code", "review", "sensor", "relay")
NODE_HEARTBEAT_S = 300
JOIN_TOKEN_PREFIX = "ppj_"
JOIN_TOKEN_MAX_HOURS = 168
TEAM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
MAX_HEARTBEAT_VERSIONS = 20
# Fleet step 2: what each node role may push to POST /ingest/v1/artifact,
# and the schema (name, major version) each artifact kind must carry.
ARTIFACT_SCHEMAS = {
    "declared-inventory": ("phrour-repograph.declared-inventory", "1"),
    "reach": ("phrour-repograph.reach", "1"),
    "host-list": ("photophore.host-list", "1"),
}
ARTIFACTS_BY_ROLE = {"code": ("declared-inventory", "reach", "host-list")}
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_ARTIFACT_BODY_BYTES = MAX_ARTIFACT_BYTES + 4096
MAX_ARTIFACTS_PER_NODE = 64
# A reach artifact is named after its Repograph repo, which can carry a host
# and a path ("git.example.test/team/project"). The name is stored text,
# never a file path.
ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,119}$")
ARTIFACT_KEYS = {"v", "kind", "name", "sha256", "content"}
# Which kinds each sensor kind may send. A stolen honeypot key cannot write
# scan ledger rows or scanner findings.
KINDS_BY_SENSOR = {
    "scanner": ("scan.run", "scan.host", "scan.diff", "ai.exposure", "web.exposure", "sensor.health"),
    "honeypot": ("pot.hit", "pot.session", "pot.canary", "sensor.health"),
    "host": ("host.inventory", "host.exposure", "host.automation", "model.artifact", "sensor.health"),
    "dns": ("sensor.health",),
    "ai-audit": ("ai.exposure", "sensor.health"),
    # An external plugin reports findings the hub cannot see by itself. A
    # scanner or honeypot key cannot write these kinds.
    "ext": ("ext.finding", "ext.clear", "sensor.health"),
    "other": ("sensor.health",),
    # Telemetry sensors send aggregates and change-driven inventory only.
    "unifi": ("net.flow.rollup", "net.health", "net.device", "net.client",
              "net.alert", "ai.egress", "sensor.health", "net.portforward"),
    "opnsense": ("net.flow.rollup", "net.dns.rollup", "web.category.rollup",
                 "net.health", "net.device", "net.alert", "ai.egress", "sensor.health",
                 "net.portforward"),
    "dnswatch": ("net.dns.rollup", "web.category.rollup", "sensor.health"),
    "ai-activity": AI_ACTIVITY_EVENT_KINDS + ("sensor.health",),
    # Fleet nodes (code, review) send heartbeats only, and only once approved.
    "node": ("node.heartbeat", "sensor.health"),
}
# Hypervisor integrations (additive, 2026-12-15): read-only inventory,
# posture, change and log events from Proxmox VE, PBS, libvirt and Incus.
HV_EVENT_KINDS = ("hv.inventory", "hv.version", "hv.posture", "hv.change", "hv.auth", "hv.task")
# Git server integration (additive, 2026-12-27): read-only workflow, repo,
# commit and bot events. Never accepted from the ingest app.
GIT_EVENT_KINDS = ("git.workflow", "git.repo", "git.commit", "git.bot")
# Kinds only an integration may write (never accepted from the ingest app).
INTEGRATION_EVENT_KINDS = ("integ.sync", "vuln.match", "vuln.clear", "vuln.validated", "asset.unlisted",
                           "asset.down") + HV_EVENT_KINDS + GIT_EVENT_KINDS
# Kinds the hub writes for itself (never accepted from the ingest app).
HUB_EVENT_KINDS = ("hub.tls",)
SEVERITIES = ("info", "low", "medium", "high")
EVENT_KEYS = {"v", "sensor_id", "event_id", "ts", "kind", "severity", "target", "summary", "data"}

MAX_BODY_BYTES = 1024 * 1024
MAX_BATCH = 500
MAX_TARGET = 256
MAX_SUMMARY = 512
MAX_DATA_BYTES = 64 * 1024
MAX_RAW_FIELD = 4096
NONCE_TTL_S = 600
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def init(conn: sqlite3.Connection) -> None:
    """Startup fixes after the schema migration: the site row, secret wrapping."""
    conn.execute(
        "INSERT OR IGNORE INTO sites (id, name, created_at) VALUES (?,?,?)",
        (SITE_ID, "home", now_iso()),
    )
    conn.commit()
    migrate_wrapped(conn)


def migrate_wrapped(conn: sqlite3.Connection) -> dict:
    """Wrap every plaintext secret in one transaction. Returns the counts.

    Runs at startup from init(). Idempotent: a value that already carries
    the v1: prefix is left alone. Never logs or prints a value.
    """
    ks = keystore.get_store()
    counts = {"sensor_keys": 0, "server_secret": 0, "user_secrets": 0}
    for row in conn.execute("SELECT sensor_pk, key FROM sensor_keys").fetchall():
        if keystore.is_wrapped(row["key"]):
            continue
        conn.execute(
            "UPDATE sensor_keys SET key=? WHERE sensor_pk=?",
            (ks.wrap(row["key"], f"sensor_key:{row['sensor_pk']}"), row["sensor_pk"]),
        )
        counts["sensor_keys"] += 1
    row = conn.execute("SELECT value FROM settings WHERE key='server_secret'").fetchone()
    if row is not None and not keystore.is_wrapped(row["value"]):
        conn.execute(
            "UPDATE settings SET value=? WHERE key='server_secret'",
            (ks.wrap(row["value"], "server_secret"),),
        )
        counts["server_secret"] += 1
    for row in conn.execute("SELECT user_id, name, value FROM user_secrets").fetchall():
        if keystore.is_wrapped(row["value"]):
            continue
        conn.execute(
            "UPDATE user_secrets SET value=? WHERE user_id=? AND name=?",
            (ks.wrap(row["value"], f"user_secret:{row['user_id']}:{row['name']}"),
             row["user_id"], row["name"]),
        )
        counts["user_secrets"] += 1
    conn.commit()
    return counts


# ---------------------------------------------------------------- sensors

def parse_sources(text: str) -> list[str]:
    """Comma or space separated addresses or CIDRs. Raises ValueError."""
    out = []
    for part in re.split(r"[,\s]+", text.strip()):
        if not part:
            continue
        net = ipaddress.ip_network(part, strict=False)
        if net.prefixlen == 0:
            raise ValueError(f"{part} allows every address")
        out.append(str(net))
    if not out:
        raise ValueError("at least one source address is needed")
    return out


def register_sensor(conn, name: str, kind: str, label: str, sources: list[str], interval_s: int,
                    kinds=SENSOR_KINDS, commit: bool = True) -> str:
    """Create a sensor and return its key. The key is shown to the admin once."""
    if not SENSOR_NAME_RE.match(name):
        raise ValueError("name: 3 to 32 of a-z, 0-9 and -, starting with a letter or digit")
    if kind not in kinds:
        raise ValueError("unknown sensor kind")
    if not 60 <= interval_s <= 86400:
        raise ValueError("interval must be 60 to 86400 seconds")
    if conn.execute("SELECT 1 FROM sensors WHERE name=?", (name,)).fetchone():
        raise ValueError("a sensor with that name exists")
    key = secrets.token_urlsafe(32)
    cur = conn.execute(
        "INSERT INTO sensors (site_id, name, kind, label, allowed_sources, interval_s, created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (SITE_ID, name, kind, label[:80], json.dumps(sources), interval_s, now_iso()),
    )
    conn.execute(
        "INSERT INTO sensor_keys (sensor_pk, key, created_at) VALUES (?,?,?)",
        (cur.lastrowid, keystore.get_store().wrap(key, f"sensor_key:{cur.lastrowid}"), now_iso()),
    )
    if commit:
        conn.commit()
    return key


def get_sensor(conn, sensor_pk: int):
    return conn.execute("SELECT * FROM sensors WHERE id=?", (sensor_pk,)).fetchone()


def rotate_sensor_key(conn, sensor_pk: int) -> str:
    """Make a new key for one sensor and return it once, in the clear.

    The old key moves to sensor_key_retired and keeps verifying for
    ROTATE_OVERLAP_SECONDS, so an operator can update the sensor without
    losing batches. Expired retired keys are dropped on every rotation.
    Raises ValueError when the sensor is unknown or revoked.
    """
    if conn.execute("SELECT 1 FROM sensors WHERE id=? AND revoked_at IS NULL", (sensor_pk,)).fetchone() is None:
        raise ValueError("no active sensor with that id")
    current = conn.execute(
        "SELECT key FROM sensor_keys WHERE sensor_pk=?", (sensor_pk,)
    ).fetchone()
    if current is None:
        raise ValueError("that sensor has no key")
    new_key = secrets.token_urlsafe(32)
    now = time.time()
    conn.execute(
        "INSERT INTO sensor_key_retired (sensor_pk, key, rotated_at, expires_at) VALUES (?,?,?,?)",
        (sensor_pk, current["key"], now_iso(), now + ROTATE_OVERLAP_SECONDS),
    )
    conn.execute(
        "UPDATE sensor_keys SET key=?, created_at=? WHERE sensor_pk=?",
        (keystore.get_store().wrap(new_key, f"sensor_key:{sensor_pk}"), now_iso(), sensor_pk),
    )
    conn.execute("DELETE FROM sensor_key_retired WHERE expires_at<=?", (now,))
    conn.commit()
    return new_key


def key_candidates(conn, sensor) -> list[str]:
    """The keys that may verify one sensor's batches: the current key first,
    then every retired key still inside its overlap window. Values come back
    unwrapped, for signing.check only; never store or log them."""
    keys = [sensor["key"]]
    rows = conn.execute(
        "SELECT key FROM sensor_key_retired WHERE sensor_pk=? AND expires_at>? ORDER BY id",
        (sensor["id"], time.time()),
    ).fetchall()
    ks = keystore.get_store()
    for row in rows:
        keys.append(ks.unwrap(row["key"], f"sensor_key:{sensor['id']}"))
    return keys


def revoke_sensor(conn, sensor_pk: int) -> None:
    conn.execute(
        "UPDATE sensors SET revoked_at=? WHERE id=? AND revoked_at IS NULL", (now_iso(), sensor_pk)
    )
    conn.execute("DELETE FROM sensor_keys WHERE sensor_pk=?", (sensor_pk,))
    conn.commit()


def list_sensors(conn):
    return conn.execute("SELECT * FROM sensors WHERE site_id=? ORDER BY id", (SITE_ID,)).fetchall()


def active_sensor(conn, name: str):
    """The sensor row plus its unwrapped key, or None when unknown or
    revoked. Raises keystore.KeystoreError when the stored key is not
    wrapped: plaintext secrets are not accepted after migration."""
    row = conn.execute(
        "SELECT s.*, k.key FROM sensors s JOIN sensor_keys k ON k.sensor_pk=s.id "
        "WHERE s.name=? AND s.revoked_at IS NULL",
        (name,),
    ).fetchone()
    if row is None:
        return None
    sensor = dict(row)
    sensor["key"] = keystore.get_store().unwrap(row["key"], f"sensor_key:{row['id']}")
    return sensor


def source_allowed(sensor, address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    for net in json.loads(sensor["allowed_sources"]):
        if ip in ipaddress.ip_network(net):
            return True
    return False


def use_nonce(conn, sensor_pk: int, nonce: str, now: float | None = None) -> bool:
    """Record a nonce. False when this sensor used it inside the window."""
    now = time.time() if now is None else now
    conn.execute("DELETE FROM sensor_nonces WHERE seen_at < ?", (now - NONCE_TTL_S,))
    try:
        conn.execute(
            "INSERT INTO sensor_nonces (sensor_pk, nonce, seen_at) VALUES (?,?,?)",
            (sensor_pk, nonce, now),
        )
    except sqlite3.IntegrityError:
        conn.commit()
        return False
    conn.commit()
    return True


def record_reject(conn, sensor_pk: int, reason: str) -> None:
    conn.execute(
        "UPDATE sensors SET rejected=rejected+1, last_error=?, last_error_at=? WHERE id=?",
        (reason[:200], now_iso(), sensor_pk),
    )
    conn.commit()


# ---------------------------------------------------------------- events

def _iso(value) -> str | None:
    if not isinstance(value, str) or not value.endswith("Z") or len(value) > 40:
        return None
    try:
        dt = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plain(value, limit: int) -> bool:
    return isinstance(value, str) and len(value) <= limit and not _CTRL_RE.search(value)


def validate_event(ev, sensor_name: str, kinds=EVENT_KINDS):
    """Return (clean_event, None) or (None, reason)."""
    if not isinstance(ev, dict):
        return None, "event is not an object"
    extra = set(ev) - EVENT_KEYS
    if extra:
        return None, "unknown keys: " + ",".join(sorted(extra))[:80]
    if ev.get("v") != 1:
        return None, "v must be 1"
    if ev.get("sensor_id") != sensor_name:
        return None, "sensor_id does not match the signed sensor"
    try:
        event_id = str(uuid.UUID(str(ev.get("event_id"))))
    except ValueError:
        return None, "event_id is not a uuid"
    ts = _iso(ev.get("ts"))
    if ts is None:
        return None, "ts must be ISO 8601 UTC ending in Z"
    if ev.get("kind") not in kinds:
        return None, "unknown kind"
    if ev.get("severity") not in SEVERITIES:
        return None, "unknown severity"
    if not _plain(ev.get("target"), MAX_TARGET):
        return None, f"target must be text, at most {MAX_TARGET} characters, no control characters"
    if not _plain(ev.get("summary"), MAX_SUMMARY):
        return None, f"summary must be text, at most {MAX_SUMMARY} characters, no control characters"
    data = ev.get("data", {})
    if not isinstance(data, dict):
        return None, "data is not an object"
    for k, v in data.items():
        if k.startswith("raw_") and not (isinstance(v, str) and len(v) <= MAX_RAW_FIELD):
            return None, f"{k[:40]} must be text of at most {MAX_RAW_FIELD} characters"
    data_json = json.dumps(data, separators=(",", ":"), sort_keys=True)
    if len(data_json.encode()) > MAX_DATA_BYTES:
        return None, "data is too large"
    clean = {
        "event_id": event_id, "ts": ts, "kind": ev["kind"], "severity": ev["severity"],
        "target": ev["target"], "summary": ev["summary"], "data": data, "data_json": data_json,
    }
    if ev["kind"] in AI_ACTIVITY_EVENT_KINDS:
        reason = _ai_activity(ev["kind"], data)
        if reason:
            return None, reason
    if ev["kind"] == "model.artifact":
        reason = _model_artifact(data)
        if reason:
            return None, reason
    if ev["kind"] == "scan.run":
        run, reason = _scan_run(data)
        if reason:
            return None, reason
        clean["scan_run"] = run
    return clean, None


def _content_key(value) -> str:
    """The first content-bearing key anywhere in the data, or empty."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key in item:
                if str(key).lower() in AI_CONTENT_KEYS:
                    return str(key)[:40]
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return ""


def _ai_activity(kind: str, data: dict) -> str | None:
    """Why an AI activity event is refused, or None."""
    key = _content_key(data)
    if key:
        return f"{key} is content; this kind carries metadata only"
    if data.get("schema") != f"photophore.{kind}/1":
        return f"data.schema must be photophore.{kind}/1"
    if kind == "ai.request.rollup":
        if not isinstance(data.get("dim"), dict) or not isinstance(data.get("count"), int):
            return "a rollup needs data.dim and data.count"
        return None
    service, origin, model = data.get("service"), data.get("origin"), data.get("model")
    if not isinstance(service, dict) or not _plain(service.get("id"), 128):
        return "data.service.id is missing"
    if not isinstance(model, dict):
        return "data.model is missing"
    if not isinstance(origin, dict) or origin.get("confidence") not in AI_CONFIDENCE:
        return "data.origin.confidence is missing or unknown"
    return None


def _forbidden_model_key(value) -> str:
    """The first content-bearing key anywhere in model.artifact data, or empty."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, child in item.items():
                if str(key).lower() in MODEL_FORBIDDEN_KEYS:
                    return str(key)[:40]
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)
    return ""


def _bounded_model_value(value, depth: int = 0) -> str | None:
    """Bound nesting, item count and string length for one model.artifact payload."""
    if depth > 4:
        return "data is nested too deeply"
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return "data holds a non-finite number"
        if abs(value) > 2 ** 63:
            return "data holds a number that is too large"
        return None
    if isinstance(value, str):
        return None if len(value) <= 1024 else "data holds text longer than 1024 characters"
    if isinstance(value, dict):
        if len(value) > 64:
            return "data holds an object with more than 64 keys"
        for key, child in value.items():
            if not isinstance(key, str) or not key or len(key) > 64:
                return "data holds an invalid key"
            reason = _bounded_model_value(child, depth + 1)
            if reason:
                return reason
        return None
    if isinstance(value, list):
        if len(value) > 128:
            return "data holds a list with more than 128 items"
        for child in value:
            reason = _bounded_model_value(child, depth + 1)
            if reason:
                return reason
        return None
    return "data holds an unsupported value"


def _model_artifact(data: dict) -> str | None:
    """Why one model.artifact event is refused, or None."""
    reason = _bounded_model_value(data)
    if reason:
        return reason
    key = _forbidden_model_key(data)
    if key:
        return f"{key} is content; model.artifact carries hashes and metadata only"
    if data.get("format") not in MODEL_FORMATS:
        return "data.format must be gguf, safetensors, onnx or diffusers"
    path = data.get("path")
    if not isinstance(path, str) or not path or not _plain(path, MAX_TARGET):
        return f"data.path must be text, at most {MAX_TARGET} characters, no control characters"
    for field in MODEL_HASH_FIELDS:
        if field not in data:
            continue
        value = data[field]
        if not isinstance(value, str) or (value and not _MODEL_HASH_RE.fullmatch(value)):
            return f"data.{field} must be a lowercase hex SHA-256 or empty"
    error = data.get("error", "")
    if not isinstance(error, str) or (error and not _plain(error, 300)):
        return "data.error must be text, at most 300 characters, no control characters"
    if not error and not data.get("sha256"):
        return "data.sha256 or data.error is required"
    adapters = data.get("adapter_hashes")
    if adapters is not None:
        if not isinstance(adapters, list) or len(adapters) > 32:
            return "data.adapter_hashes must be a list of at most 32 hashes"
        if any(not isinstance(item, str) or not _MODEL_HASH_RE.fullmatch(item) for item in adapters):
            return "data.adapter_hashes entries must be lowercase hex SHA-256 digests"
    for field, limit in (("model_id", 128), ("name", MAX_TARGET), ("family", MAX_TARGET),
                         ("architecture", 128), ("revision", 128), ("source", MAX_TARGET),
                         ("license", MAX_TARGET), ("quant", 64), ("general_type", 64),
                         ("adapter_type", 64)):
        if field in data:
            value = data[field]
            if not isinstance(value, str) or not _plain(value, limit):
                return f"data.{field} must be text, at most {limit} characters, no control characters"
    for field in ("size", "tensor_count", "metadata_key_count", "header_length",
                  "total_tensor_bytes"):
        if field in data:
            value = data[field]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return f"data.{field} must be a non-negative integer"
    if "mtime" in data:
        value = data["mtime"]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            return "data.mtime must be a non-negative number"
    for field in ("file_type", "parameter_count", "lora_rank"):
        if field in data and data[field] is not None:
            value = data[field]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return f"data.{field} must be a non-negative integer or null"
    for field in ("adapter", "merge"):
        if field in data and not isinstance(data[field], bool):
            return f"data.{field} must be true or false"
    for field, limit, size in (("dtypes", 32, 32), ("metadata_keys", 128, 128)):
        if field in data:
            value = data[field]
            if not isinstance(value, list) or len(value) > limit:
                return f"data.{field} must be a list of at most {limit} strings"
            if any(not isinstance(item, str) or not _plain(item, size) for item in value):
                return f"data.{field} entries must be short text strings"
    files = data.get("adapter_files")
    if files is not None:
        if not isinstance(files, list) or len(files) > 32:
            return "data.adapter_files must be a list of at most 32 paths"
        if any(not isinstance(item, str) or not _plain(item, MAX_TARGET) for item in files):
            return f"data.adapter_files entries must be text of at most {MAX_TARGET} characters"
    return None


def _scan_run(data: dict):
    started, ended = _iso(data.get("started_at")), _iso(data.get("ended_at"))
    count = data.get("result_count")
    fields = {k: data.get(k) for k in ("target", "ports", "check")}
    if not all(_plain(v, MAX_TARGET) for v in fields.values()):
        return None, "scan.run needs data.target, data.ports and data.check as short text"
    if started is None or ended is None:
        return None, "scan.run needs data.started_at and data.ended_at"
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        return None, "scan.run needs data.result_count >= 0"
    return {**fields, "started_at": started, "ended_at": ended, "result_count": count}, None


def ingest_batch(conn, sensor, events, kinds=EVENT_KINDS) -> dict:
    """Store a verified sensor's batch. Duplicates count as stored, so a
    sensor can resend its outbox safely. Bad events are reported one by one."""
    result: dict[str, Any] = {"accepted": 0, "duplicates": 0, "rejected": []}
    accepted_rollups = []
    received = now_iso()
    seen_at = time.time()
    wrote_outbox = False
    allowed = KINDS_BY_SENSOR.get(sensor["kind"])
    if allowed is not None:
        kinds = tuple(k for k in kinds if k in allowed)
    for ev in events:
        clean, reason = validate_event(ev, sensor["name"], kinds)
        if reason == "unknown kind" and isinstance(ev, dict) and ev.get("kind") in EVENT_KINDS:
            reason = f"kind {str(ev.get('kind'))[:20]} is not allowed for a {sensor['kind']} sensor"
        if reason:
            eid = ev.get("event_id") if isinstance(ev, dict) else None
            result["rejected"].append({"event_id": str(eid)[:64] if eid else None, "reason": reason})
            continue
        cur = conn.execute(
            "INSERT OR IGNORE INTO events (site_id, sensor_pk, event_id, ts, received_at, kind, severity, "
            "target, summary, data) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (sensor["site_id"], sensor["id"], clean["event_id"], clean["ts"], received, clean["kind"],
             clean["severity"], clean["target"], clean["summary"], clean["data_json"]),
        )
        if cur.rowcount == 0:
            result["duplicates"] += 1
            continue
        result["accepted"] += 1
        event_pk = int(cur.lastrowid or 0)
        outbox.write(conn, "event", f"event:{event_pk}", {
            "event_id": event_pk, "sensor": sensor["name"], "sensor_kind": sensor["kind"],
            "kind": clean["kind"], "severity": clean["severity"], "target": clean["target"],
            "summary": clean["summary"], "ts": clean["ts"], "received_at": received,
            "last_seen": seen_at, "interval_s": sensor["interval_s"],
        }, ts=clean["ts"], site_id=sensor["site_id"])
        wrote_outbox = True
        if clean["kind"] in TELEMETRY_EVENT_KINDS:
            accepted_rollups.append(clean)
        if clean["kind"] == "node.heartbeat":
            record_heartbeat(conn, sensor["id"], clean["data"], commit=False)
        if clean["kind"] in ("scan.host", "host.inventory"):
            address = clean["target"].strip()[:256]
            if address:
                conn.execute(
                    "INSERT INTO assets (site_id, address, first_seen, last_seen) "
                    "VALUES (?,?,?,?) ON CONFLICT(site_id, address) DO UPDATE SET "
                    "first_seen=MIN(first_seen, excluded.first_seen), "
                    "last_seen=MAX(last_seen, excluded.last_seen)",
                    (sensor["site_id"], address, clean["ts"], clean["ts"]),
                )
        run = clean.get("scan_run")
        if run:
            conn.execute(
                "INSERT INTO scan_ledger (site_id, sensor_pk, event_pk, target, ports, check_name, "
                "started_at, ended_at, result_count) VALUES (?,?,?,?,?,?,?,?,?)",
                (sensor["site_id"], sensor["id"], cur.lastrowid, run["target"], run["ports"],
                 run["check"], run["started_at"], run["ended_at"], run["result_count"]),
            )
    if accepted_rollups:
        from . import rollups  # in-hub fold; no network, no credentials

        rollups.store_events(conn, sensor["site_id"], sensor["id"], accepted_rollups)
    conn.execute(
        "UPDATE sensors SET last_seen=?, accepted=accepted+?, rejected=rejected+? WHERE id=?",
        (seen_at, result["accepted"], len(result["rejected"]), sensor["id"]),
    )
    if result["rejected"]:
        conn.execute(
            "UPDATE sensors SET last_error=?, last_error_at=? WHERE id=?",
            (result["rejected"][-1]["reason"][:200], received, sensor["id"]),
        )
    conn.commit()
    if wrote_outbox:
        outbox.publish()
    return result


def list_events(conn, kind: str = "", severity: str = "", limit: int = 500):
    sql = ("SELECT e.*, s.name AS sensor_name FROM events e JOIN sensors s ON s.id=e.sensor_pk "
           "WHERE e.site_id=?")
    args: list = [SITE_ID]
    if kind in EVENT_KINDS:
        sql += " AND e.kind=?"
        args.append(kind)
    if severity in SEVERITIES:
        sql += " AND e.severity=?"
        args.append(severity)
    sql += " ORDER BY e.id DESC LIMIT ?"
    args.append(limit)
    return conn.execute(sql, args).fetchall()


def list_scan_ledger(conn, limit: int = 500):
    return conn.execute(
        "SELECT l.*, s.name AS sensor_name FROM scan_ledger l JOIN sensors s ON s.id=l.sensor_pk "
        "WHERE l.site_id=? ORDER BY l.id DESC LIMIT ?",
        (SITE_ID, limit),
    ).fetchall()


# ---------------------------------------------------------------- metrics

METRICS_TOKEN_SETTING = "metrics_token_sha256"


def new_metrics_token(conn) -> str:
    """Make a bearer token for Prometheus. Only its hash is stored."""
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (METRICS_TOKEN_SETTING, digest),
    )
    conn.commit()
    return token


def metrics_enabled(conn) -> bool:
    return conn.execute("SELECT 1 FROM settings WHERE key=?", (METRICS_TOKEN_SETTING,)).fetchone() is not None


def metrics_token_ok(conn, token: str) -> bool:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (METRICS_TOKEN_SETTING,)).fetchone()
    if row is None or not token:
        return False
    return hmac.compare_digest(row["value"], hashlib.sha256(token.encode()).hexdigest())


def metrics_text(conn, now: float | None = None) -> str:
    """Prometheus text format. Label values are admin-chosen sensor names and
    fixed enums only; attacker text never reaches a label."""
    now = time.time() if now is None else now
    lines = [
        "# HELP photophore_sensor_up 1 when the sensor sent a batch within two intervals.",
        "# TYPE photophore_sensor_up gauge",
    ]
    sensors = conn.execute(
        "SELECT name, kind, interval_s, last_seen, accepted, rejected FROM sensors "
        "WHERE site_id=? AND revoked_at IS NULL ORDER BY name",
        (SITE_ID,),
    ).fetchall()
    for s in sensors:
        up = int(s["last_seen"] is not None and now - s["last_seen"] <= 2 * s["interval_s"])
        lines.append(f'photophore_sensor_up{{sensor="{s["name"]}",kind="{s["kind"]}"}} {up}')
    lines += ["# HELP photophore_sensor_last_seen_seconds Unix time of the last accepted batch.",
              "# TYPE photophore_sensor_last_seen_seconds gauge"]
    for s in sensors:
        if s["last_seen"] is not None:
            lines.append(f'photophore_sensor_last_seen_seconds{{sensor="{s["name"]}"}} {s["last_seen"]:.0f}')
    lines += ["# HELP photophore_ingest_events_total Events per sensor and result.",
              "# TYPE photophore_ingest_events_total counter"]
    for s in sensors:
        lines.append(f'photophore_ingest_events_total{{sensor="{s["name"]}",result="accepted"}} {s["accepted"]}')
        lines.append(f'photophore_ingest_events_total{{sensor="{s["name"]}",result="rejected"}} {s["rejected"]}')
    lines += ["# HELP photophore_events Stored events by kind and severity.",
              "# TYPE photophore_events gauge"]
    for r in conn.execute(
        "SELECT kind, severity, COUNT(*) AS n FROM events WHERE site_id=? GROUP BY kind, severity ORDER BY kind, severity",
        (SITE_ID,),
    ):
        if (r["kind"] in EVENT_KINDS or r["kind"] in INTEGRATION_EVENT_KINDS) and r["severity"] in SEVERITIES:
            lines.append(f'photophore_events{{kind="{r["kind"]}",severity="{r["severity"]}"}} {r["n"]}')
    n_runs = conn.execute("SELECT COUNT(*) FROM scan_ledger WHERE site_id=?", (SITE_ID,)).fetchone()[0]
    lines += ["# HELP photophore_scan_runs Scan runs in the scan ledger.",
              "# TYPE photophore_scan_runs gauge", f"photophore_scan_runs {n_runs}"]
    unread = conn.execute("SELECT COUNT(*) FROM alerts WHERE state='new'").fetchone()[0]
    pending = conn.execute("SELECT COUNT(*) FROM alerts WHERE delivery='pending'").fetchone()[0]
    lines += ["# HELP photophore_alerts_unread Alerts not read yet.",
              "# TYPE photophore_alerts_unread gauge", f"photophore_alerts_unread {unread}",
              "# HELP photophore_alerts_pending Alert copies queued for the webhook.",
              "# TYPE photophore_alerts_pending gauge", f"photophore_alerts_pending {pending}"]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- integrations

def integration_sensor(conn, name: str):
    """The keyless sensor row an integration writes its events under."""
    sensor_name = f"integ-{name}"
    row = conn.execute("SELECT * FROM sensors WHERE name=?", (sensor_name,)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO sensors (site_id, name, kind, label, allowed_sources, interval_s, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (SITE_ID, sensor_name, INTEGRATION_SENSOR_KIND, f"{name} integration", "[]", 86400, now_iso()),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM sensors WHERE name=?", (sensor_name,)).fetchone()
    return row


def record_integration_events(conn, name: str, items: list[tuple]) -> dict:
    """Store (kind, severity, target, summary, data) tuples from one integration."""
    sensor = integration_sensor(conn, name)
    events = [{"v": 1, "sensor_id": sensor["name"], "event_id": str(uuid.uuid4()), "ts": now_iso(),
               "kind": k, "severity": sev, "target": t[:MAX_TARGET], "summary": summ[:MAX_SUMMARY], "data": d}
              for k, sev, t, summ, d in items]
    return ingest_batch(conn, sensor, events, kinds=EVENT_KINDS + INTEGRATION_EVENT_KINDS)


def record_integration_run(conn, name: str, started: str, status: str, summary: dict) -> None:
    conn.execute(
        "INSERT INTO integration_runs (site_id, name, started_at, ended_at, status, summary) VALUES (?,?,?,?,?,?)",
        (SITE_ID, name, started, now_iso(), status, json.dumps(summary, sort_keys=True)),
    )
    conn.execute(
        "DELETE FROM integration_runs WHERE name=? AND id NOT IN "
        "(SELECT id FROM integration_runs WHERE name=? ORDER BY id DESC LIMIT 50)",
        (name, name),
    )
    if status == "ok":
        conn.execute("UPDATE sensors SET last_seen=? WHERE name=? AND revoked_at IS NULL",
                     (time.time(), f"integ-{name}"))
    conn.commit()


def last_integration_run(conn, name: str):
    row = conn.execute(
        "SELECT * FROM integration_runs WHERE name=? AND site_id=? ORDER BY id DESC LIMIT 1", (name, SITE_ID)
    ).fetchone()
    if row is None:
        return None
    out = dict(row)
    out["summary"] = json.loads(row["summary"])
    return out


def current_inventory(conn) -> list[dict]:
    """Hosts from the latest discovery run of each active scanner.

    Built from the scan.host events that follow that run's scan.run discovery
    event. Banners come from raw_services (remote text): parsed strictly and
    returned as data, never as markup or commands.
    """
    hosts: dict[str, dict] = {}
    scanners = conn.execute(
        "SELECT id FROM sensors WHERE site_id=? AND kind='scanner' AND revoked_at IS NULL", (SITE_ID,)
    ).fetchall()
    for sc in scanners:
        start = conn.execute(
            "SELECT MAX(id) FROM events WHERE sensor_pk=? AND kind='scan.run' AND data LIKE '%\"check\":\"discovery\"%'",
            (sc["id"],),
        ).fetchone()[0]
        if start is None:
            continue
        for ev in conn.execute(
            "SELECT target, data FROM events WHERE sensor_pk=? AND kind='scan.host' AND id>? ORDER BY id",
            (sc["id"], start),
        ):
            data = json.loads(ev["data"])
            ports = []
            for line in str(data.get("raw_services", "")).split("\n"):
                parts = line.split("\t")
                if len(parts) != 4 or not parts[0].isdigit():
                    continue
                ports.append({"port": int(parts[0]), "service": parts[1], "product": parts[2], "version": parts[3]})
            hosts[ev["target"]] = {
                "address": ev["target"], "mac": data.get("mac", ""), "vendor": data.get("vendor", ""),
                "ports": ports, "ai_ports": data.get("ai_ports", []),
            }
    return [hosts[k] for k in sorted(hosts, key=lambda a: tuple(int(x) for x in a.split(".")) if a.count(".") == 3 else (999,))]


PORTFORWARD_PROTOCOLS = {"tcp": ("tcp",), "udp": ("udp",), "tcp_udp": ("tcp", "udp"),
                         "both": ("tcp", "udp"), "any": ("tcp", "udp")}


def port_forwards(conn) -> list[dict]:
    """WAN port forwards that are enabled now, from net.portforward events.

    The latest event per (sensor, target) wins; `state: gone` or `enabled:
    false` removes the forward. Only active gateway sensors count. Each row is
    {lan_ip, lan_port, proto, wan_port, name, sensor}; lan_port is an int.
    """
    rows = conn.execute(
        "SELECT e.target, e.data, s.name AS sensor FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        "WHERE e.site_id=? AND e.kind='net.portforward' AND s.revoked_at IS NULL AND e.id IN ("
        " SELECT MAX(id) FROM events WHERE site_id=? AND kind='net.portforward' GROUP BY sensor_pk, target)",
        (SITE_ID, SITE_ID),
    ).fetchall()
    out = []
    for row in rows:
        try:
            dim = (json.loads(row["data"]) or {}).get("dim") or {}
            lan_port = int(str(dim.get("lan_port", "")))
        except (TypeError, ValueError, AttributeError):
            continue
        if dim.get("state") == "gone" or dim.get("enabled") is False:
            continue
        lan_ip = str(dim.get("lan_ip") or "").strip()
        proto = str(dim.get("proto") or "tcp").strip().lower()
        if not lan_ip or not 0 < lan_port < 65536 or proto not in PORTFORWARD_PROTOCOLS:
            continue
        out.append({"lan_ip": lan_ip, "lan_port": lan_port, "proto": proto,
                    "wan_port": str(dim.get("wan_port") or "")[:32], "name": str(dim.get("name") or "")[:120],
                    "sensor": row["sensor"]})
    return sorted(out, key=lambda f: (f["lan_ip"], f["lan_port"], f["proto"], f["sensor"]))

# ---------------------------------------------------------------- overview

def _row_data(row) -> dict:
    try:
        data = json.loads(row["data"])
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _cutoff_iso(now: float, days: float) -> str:
    when = datetime.fromtimestamp(now, timezone.utc) - timedelta(days=days)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _unix_iso(value) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sensor_status(conn, now: float | None = None) -> list[dict]:
    """Active sensors with an up or stale state and the time they last sent."""
    now = time.time() if now is None else now
    out = []
    for s in conn.execute(
        "SELECT * FROM sensors WHERE site_id=? AND revoked_at IS NULL ORDER BY name", (SITE_ID,)
    ):
        last = s["last_seen"]
        up = last is not None and 0 <= now - last <= 2 * s["interval_s"]
        out.append({
            "name": s["name"], "kind": s["kind"], "label": s["label"],
            "interval_s": s["interval_s"], "last_seen": last,
            "last_seen_iso": _unix_iso(last), "up": up,
            "age_s": None if last is None else max(0.0, now - last),
        })
    return out


def latest_discovery(conn) -> dict | None:
    """The most recent scan.run discovery phase: how many hosts answered."""
    for r in conn.execute(
        "SELECT * FROM events WHERE site_id=? AND kind='scan.run' ORDER BY id DESC LIMIT 60", (SITE_ID,)
    ):
        data = _row_data(r)
        if data.get("check") == "discovery":
            return {"ts": r["ts"], "target": r["target"], "hosts": data.get("result_count")}
    return None


def diff_counts(conn, since_ts: str) -> dict:
    rows = conn.execute(
        "SELECT severity, COUNT(*) AS n FROM events WHERE site_id=? AND kind='scan.diff' AND ts>=? "
        "GROUP BY severity",
        (SITE_ID, since_ts),
    ).fetchall()
    by = {r["severity"]: r["n"] for r in rows if r["severity"] in SEVERITIES}
    return {"total": sum(by.values()), "by_severity": by}


def ai_services(conn) -> list[dict]:
    """Current AI services, rebuilt from ai.exposure events and scan.diff
    lifecycle events (ai-gone, auth-lost)."""
    services: dict[str, dict] = {}
    rows = conn.execute(
        "SELECT e.* FROM events e WHERE e.site_id=? AND e.kind IN ('ai.exposure','scan.diff') "
        "ORDER BY e.id",
        (SITE_ID,),
    ).fetchall()
    for r in rows:
        data = _row_data(r)
        if r["kind"] == "ai.exposure":
            if not data.get("service"):
                continue
            prev = services.get(r["target"], {})
            # A no-auth finding is direct evidence; the compact event may
            # carry no auth key at all.
            auth = data.get("auth") or ("none" if data.get("finding") == "no-auth" else prev.get("auth", "unknown"))
            services[r["target"]] = {
                "target": r["target"],
                "service": data.get("service") or prev.get("service", ""),
                "auth": auth,
                "ts": r["ts"],
            }
        elif data.get("change") == "ai-gone":
            services.pop(r["target"], None)
        elif data.get("change") == "auth-lost" and r["target"] in services:
            services[r["target"]]["auth"] = "none"
    return [services[k] for k in sorted(services)]


def pot_counts(conn, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    sql = ("SELECT COUNT(*) FROM events WHERE site_id=? "
           "AND kind IN ('pot.hit','pot.session','pot.canary') AND ts>=?")
    hits24 = conn.execute(sql, (SITE_ID, _cutoff_iso(now, 1))).fetchone()[0]
    hits7 = conn.execute(sql, (SITE_ID, _cutoff_iso(now, 7))).fetchone()[0]
    return {"hits24": hits24, "hits7d": hits7}


def overview(conn, now: float | None = None) -> dict:
    """Everything the admin sees first: sensor health and the pillar counts."""
    now = time.time() if now is None else now
    discovery = latest_discovery(conn)
    diffs = diff_counts(conn, _cutoff_iso(now, 1))
    services = ai_services(conn)
    return {
        "sensors": sensor_status(conn, now),
        "network": {
            "hosts": discovery["hosts"] if discovery else None,
            "ts": discovery["ts"] if discovery else None,
            "target": discovery["target"] if discovery else None,
            "diffs24": diffs["total"],
            "diffs24_by_severity": diffs["by_severity"],
        },
        "ai": {
            "services": len(services),
            "no_auth": sum(1 for s in services if s["auth"] == "none"),
            "items": services,
        },
        "deception": pot_counts(conn, now),
    }


# ---------------------------------------------------------------- settings

DEFAULT_RETENTION_DAYS = 180
MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650
RETENTION_SETTING = "events.retention_days"
PRUNE_STATE_SETTING = "events.pruned_at"
PRUNE_MIN_INTERVAL_S = 3600


def _get_setting(conn, key: str):
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None


def _put_setting(conn, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def retention_days(conn) -> int:
    try:
        days = int(_get_setting(conn, RETENTION_SETTING))
    except (TypeError, ValueError):
        return DEFAULT_RETENTION_DAYS
    return min(max(days, MIN_RETENTION_DAYS), MAX_RETENTION_DAYS)


def set_retention_days(conn, days) -> int:
    try:
        days = int(days)
    except (TypeError, ValueError):
        raise ValueError("retention must be a whole number of days")
    if not MIN_RETENTION_DAYS <= days <= MAX_RETENTION_DAYS:
        raise ValueError(f"retention must be {MIN_RETENTION_DAYS} to {MAX_RETENTION_DAYS} days")
    _put_setting(conn, RETENTION_SETTING, str(days))
    conn.commit()
    return days


def prune_events(conn, days: int | None = None, now: float | None = None) -> int:
    """Delete events older than the retention window, and rows that reference
    them (scan ledger entries). Returns the number deleted."""
    now = time.time() if now is None else now
    days = retention_days(conn) if days is None else int(days)
    cutoff = _cutoff_iso(now, days)
    ids = [
        r["id"] for r in conn.execute(
            "SELECT id FROM events WHERE site_id=? AND received_at < ?", (SITE_ID, cutoff)
        )
    ]
    if not ids:
        conn.commit()
        return 0
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        marks = ",".join("?" * len(chunk))
        conn.execute(f"DELETE FROM scan_ledger WHERE event_pk IN ({marks})", chunk)
        conn.execute(f"DELETE FROM events WHERE id IN ({marks})", chunk)
    conn.commit()
    return len(ids)


def maybe_prune(conn, now: float | None = None) -> int:
    """Prune at most once per hour. The hub calls this on admin page loads."""
    now = time.time() if now is None else now
    try:
        last = float(_get_setting(conn, PRUNE_STATE_SETTING))
    except (TypeError, ValueError):
        last = None
    if last is not None and 0 <= now - last < PRUNE_MIN_INTERVAL_S:
        return 0
    pruned = prune_events(conn, now=now)
    outbox.prune(conn)
    from . import rollups  # hourly rollup retention, 90 days by default

    rollups.prune(conn, now=now)
    _put_setting(conn, PRUNE_STATE_SETTING, str(now))
    conn.commit()
    return pruned


# ---------------------------------------------------------------- fleet

def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_join_token(conn, role: str, team: str, label: str, sources: list[str],
                      hours: int, created_by: str = "", now: float | None = None) -> str:
    """Make a one-time join token and return it once. Only its hash is kept."""
    if role not in NODE_ROLES:
        raise ValueError("unknown node role")
    team = team.strip()
    if team and not TEAM_RE.match(team):
        raise ValueError("team: up to 40 letters, digits, space, dot, dash or underscore")
    if not 1 <= int(hours) <= JOIN_TOKEN_MAX_HOURS:
        raise ValueError(f"expiry must be 1 to {JOIN_TOKEN_MAX_HOURS} hours")
    if not sources:
        raise ValueError("at least one source address is needed")
    now = time.time() if now is None else now
    token = JOIN_TOKEN_PREFIX + secrets.token_urlsafe(24)
    conn.execute(
        "INSERT INTO fleet_join_tokens (site_id, token_hash, role, team, label, allowed_sources, "
        "created_at, created_by, expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (SITE_ID, _token_hash(token), role, team, label.strip()[:80], json.dumps(sources),
         now_iso(), created_by[:64], now + int(hours) * 3600),
    )
    conn.commit()
    return token


def list_join_tokens(conn):
    return conn.execute(
        "SELECT t.*, s.name AS node_name FROM fleet_join_tokens t "
        "LEFT JOIN sensors s ON s.id=t.sensor_pk WHERE t.site_id=? ORDER BY t.id DESC",
        (SITE_ID,),
    ).fetchall()


def revoke_join_token(conn, token_pk: int) -> None:
    conn.execute(
        "UPDATE fleet_join_tokens SET revoked_at=? WHERE id=? AND used_at IS NULL AND revoked_at IS NULL",
        (now_iso(), token_pk),
    )
    conn.commit()


def _clip(value, limit: int) -> str:
    text = value if isinstance(value, str) else ""
    return _CTRL_RE.sub("", text)[:limit]


def redeem_join_token(conn, token: str, name: str, hostname: str, address: str,
                      now: float | None = None) -> dict:
    """Use a join token: make a pending node and return its name and key.

    Raises ValueError with a reason for the hub's log; the ingest app sends
    the caller a generic answer. A failed attempt does not use the token.
    """
    now = time.time() if now is None else now
    if not isinstance(token, str) or not token.startswith(JOIN_TOKEN_PREFIX) or len(token) > 100:
        raise ValueError("malformed token")
    row = conn.execute(
        "SELECT * FROM fleet_join_tokens WHERE token_hash=?", (_token_hash(token),)
    ).fetchone()
    if row is None:
        raise ValueError("unknown token")
    if row["revoked_at"] or row["used_at"]:
        raise ValueError("token already used or revoked")
    if row["expires_at"] <= now:
        raise ValueError("token expired")
    if not source_allowed(row, address):
        raise ValueError(f"join from {address[:45]} is outside the token's sources")
    ip = ipaddress.ip_address(address)
    own = [f"{ip}/{ip.max_prefixlen}"]
    key = register_sensor(conn, name, NODE_SENSOR_KIND, row["label"] or row["role"], own,
                          NODE_HEARTBEAT_S, kinds=(NODE_SENSOR_KIND,), commit=False)
    sensor_pk = conn.execute("SELECT id FROM sensors WHERE name=?", (name,)).fetchone()["id"]
    conn.execute(
        "INSERT INTO fleet_nodes (sensor_pk, role, team, hostname, status, joined_from, joined_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (sensor_pk, row["role"], row["team"], _clip(hostname, 64), "pending", str(ip), now_iso()),
    )
    cur = conn.execute(
        "UPDATE fleet_join_tokens SET used_at=?, sensor_pk=? WHERE id=? AND used_at IS NULL",
        (now_iso(), sensor_pk, row["id"]),
    )
    if cur.rowcount != 1:  # another join won the race
        conn.rollback()
        raise ValueError("token already used or revoked")
    conn.commit()
    return {"sensor": name, "key": key, "status": "pending", "role": row["role"],
            "team": row["team"], "heartbeat_s": NODE_HEARTBEAT_S}


def node_status(conn, sensor_pk: int) -> str | None:
    row = conn.execute("SELECT status FROM fleet_nodes WHERE sensor_pk=?", (sensor_pk,)).fetchone()
    return row["status"] if row else None


def approve_node(conn, sensor_pk: int, by: str) -> bool:
    cur = conn.execute(
        "UPDATE fleet_nodes SET status='approved', approved_at=?, approved_by=? "
        "WHERE sensor_pk=? AND status='pending'",
        (now_iso(), by[:64], sensor_pk),
    )
    conn.commit()
    return cur.rowcount == 1


def revoke_node(conn, sensor_pk: int) -> None:
    """Reject a pending node or revoke an approved one; its key is deleted."""
    conn.execute("UPDATE fleet_nodes SET status='revoked' WHERE sensor_pk=?", (sensor_pk,))
    revoke_sensor(conn, sensor_pk)


def record_heartbeat(conn, sensor_pk: int, data: dict, commit: bool = True) -> None:
    """Keep the newest heartbeat: hostname and tool versions, clipped."""
    versions = data.get("versions")
    if not isinstance(versions, dict):
        versions = {}
    clean = {
        "versions": {_clip(k, 40): _clip(v, 64) for k, v in list(versions.items())[:MAX_HEARTBEAT_VERSIONS]
                     if isinstance(k, str) and isinstance(v, str)},
        "platform": _clip(data.get("platform"), 80),
        "sdk": _clip(data.get("sdk"), 20),
    }
    hostname = _clip(data.get("hostname"), 64)
    conn.execute(
        "UPDATE fleet_nodes SET last_heartbeat=?, heartbeat=?, "
        "hostname=CASE WHEN ?<>'' THEN ? ELSE hostname END WHERE sensor_pk=?",
        (time.time(), json.dumps(clean, sort_keys=True), hostname, hostname, sensor_pk),
    )
    if commit:
        conn.commit()


def list_nodes(conn):
    return conn.execute(
        "SELECT n.*, s.name, s.label, s.allowed_sources, s.interval_s, s.last_seen, s.accepted, "
        "s.rejected, s.last_error, s.last_error_at, s.revoked_at FROM fleet_nodes n "
        "JOIN sensors s ON s.id=n.sensor_pk WHERE s.site_id=? ORDER BY n.joined_at",
        (SITE_ID,),
    ).fetchall()


def node_row(conn, sensor_pk: int):
    return conn.execute("SELECT * FROM fleet_nodes WHERE sensor_pk=?", (sensor_pk,)).fetchone()


def store_artifact(conn, sensor, envelope) -> tuple[dict | None, str | None]:
    """Keep a node's artifact: (result, None), or (None, why it was refused).

    The envelope is the signed body: {"v": 1, "kind", "name", "sha256",
    "content"}. content is the artifact's exact JSON text; sha256 is over its
    UTF-8 bytes. The hub checks the role, the size, the hash and the schema
    before it writes anything. One row per node, kind and name: a newer push
    replaces the older one, and the same hash again only refreshes the time.
    """
    node = node_row(conn, sensor["id"])
    if node is None or node["status"] != "approved":
        return None, "node is not approved"
    if not isinstance(envelope, dict) or set(envelope) != ARTIFACT_KEYS or envelope.get("v") != 1:
        return None, "artifact body needs exactly v=1, kind, name, sha256 and content"
    kind, name, digest, content = (envelope.get(k) for k in ("kind", "name", "sha256", "content"))
    if kind not in ARTIFACT_SCHEMAS:
        return None, "unknown artifact kind"
    if kind not in ARTIFACTS_BY_ROLE.get(node["role"], ()):
        return None, f"a {node['role']} node may not push {kind}"
    if not isinstance(name, str) or not ARTIFACT_NAME_RE.match(name):
        return None, "artifact name: 1 to 120 letters, digits, space, dot, dash, underscore, slash or colon"
    if not isinstance(content, str):
        return None, "artifact content must be the document's JSON text"
    raw = content.encode("utf-8")
    if len(raw) > MAX_ARTIFACT_BYTES:
        return None, f"artifact over {MAX_ARTIFACT_BYTES} bytes"
    actual = hashlib.sha256(raw).hexdigest()
    if not isinstance(digest, str) or digest.lower() != actual:
        return None, "artifact sha256 does not match its content"
    try:
        doc = json.loads(content)
    except ValueError:
        return None, "artifact content is not JSON"
    schema, major = ARTIFACT_SCHEMAS[kind]
    version = doc.get("schema_version") if isinstance(doc, dict) else None
    if not isinstance(doc, dict) or doc.get("schema") != schema:
        return None, f"{kind} must be a {schema} document"
    if not isinstance(version, str) or version.split(".")[0] != major:
        return None, f"{kind} schema_version must be {major}.x"
    if kind == "reach" and doc.get("repo") != name:
        return None, "a reach artifact is named after its repo"
    prev = conn.execute(
        "SELECT id, sha256 FROM fleet_artifacts WHERE sensor_pk=? AND kind=? AND name=?",
        (sensor["id"], kind, name),
    ).fetchone()
    received = now_iso()
    if prev is not None and prev["sha256"] == actual:
        conn.execute("UPDATE fleet_artifacts SET received_at=? WHERE id=?", (received, prev["id"]))
        changed = False
    else:
        if prev is None:
            count = conn.execute("SELECT COUNT(*) FROM fleet_artifacts WHERE sensor_pk=?",
                                 (sensor["id"],)).fetchone()[0]
            if count >= MAX_ARTIFACTS_PER_NODE:
                return None, f"node already holds {MAX_ARTIFACTS_PER_NODE} artifacts"
        conn.execute(
            "INSERT INTO fleet_artifacts (sensor_pk, kind, name, sha256, size, received_at, content) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT (sensor_pk, kind, name) DO UPDATE SET "
            "sha256=excluded.sha256, size=excluded.size, received_at=excluded.received_at, "
            "content=excluded.content",
            (sensor["id"], kind, name, actual, len(raw), received, raw),
        )
        changed = True
    conn.execute("UPDATE sensors SET last_seen=?, accepted=accepted+1 WHERE id=?",
                 (time.time(), sensor["id"]))
    conn.commit()
    return {"kind": kind, "name": name, "sha256": actual, "size": len(raw), "changed": changed}, None


def list_artifacts(conn, sensor_pk: int | None = None):
    """Artifact rows without their content, newest first."""
    sql = ("SELECT a.id, a.sensor_pk, a.kind, a.name, a.sha256, a.size, a.received_at, "
           "s.name AS node_name, n.team, n.role, n.status FROM fleet_artifacts a "
           "JOIN sensors s ON s.id=a.sensor_pk JOIN fleet_nodes n ON n.sensor_pk=a.sensor_pk "
           "WHERE s.site_id=?")
    args: list = [SITE_ID]
    if sensor_pk is not None:
        sql += " AND a.sensor_pk=?"
        args.append(sensor_pk)
    return conn.execute(sql + " ORDER BY a.received_at DESC, a.id DESC", args).fetchall()


def artifact_documents(conn, kind: str) -> list[dict]:
    """Parsed artifacts of one kind from approved, unrevoked nodes, newest first.

    Each item: node, team, name, received_at, sha256 and doc. A row that no
    longer parses (it cannot, since the hub checked it) is skipped.
    """
    rows = conn.execute(
        "SELECT a.name, a.sha256, a.received_at, a.content, s.name AS node_name, n.team "
        "FROM fleet_artifacts a JOIN sensors s ON s.id=a.sensor_pk "
        "JOIN fleet_nodes n ON n.sensor_pk=a.sensor_pk "
        "WHERE s.site_id=? AND a.kind=? AND n.status='approved' AND s.revoked_at IS NULL "
        "ORDER BY a.received_at DESC, a.id DESC",
        (SITE_ID, kind),
    ).fetchall()
    out = []
    for r in rows:
        try:
            doc = json.loads(bytes(r["content"]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        out.append({"node": r["node_name"], "team": r["team"], "name": r["name"],
                    "received_at": r["received_at"], "sha256": r["sha256"], "doc": doc})
    return out

