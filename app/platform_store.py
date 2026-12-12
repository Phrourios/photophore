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
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone

SITE_ID = 1  # one site per instance; the column is there for later

SCHEMA = """
CREATE TABLE IF NOT EXISTS sites (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sensors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL DEFAULT 1 REFERENCES sites(id),
  name TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  allowed_sources TEXT NOT NULL DEFAULT '[]',
  interval_s INTEGER NOT NULL DEFAULT 900,
  created_at TEXT NOT NULL,
  revoked_at TEXT,
  last_seen REAL,
  accepted INTEGER NOT NULL DEFAULT 0,
  rejected INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  last_error_at TEXT
);

CREATE TABLE IF NOT EXISTS sensor_keys (
  sensor_pk INTEGER PRIMARY KEY REFERENCES sensors(id),
  key TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sensor_nonces (
  sensor_pk INTEGER NOT NULL REFERENCES sensors(id),
  nonce TEXT NOT NULL,
  seen_at REAL NOT NULL,
  PRIMARY KEY (sensor_pk, nonce)
);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL DEFAULT 1 REFERENCES sites(id),
  sensor_pk INTEGER NOT NULL REFERENCES sensors(id),
  event_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  received_at TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  target TEXT NOT NULL,
  summary TEXT NOT NULL,
  data TEXT NOT NULL DEFAULT '{}',
  UNIQUE (sensor_pk, event_id)
);
CREATE INDEX IF NOT EXISTS idx_events_site ON events(site_id, id);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind, severity);

CREATE TABLE IF NOT EXISTS scan_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL DEFAULT 1 REFERENCES sites(id),
  sensor_pk INTEGER NOT NULL REFERENCES sensors(id),
  event_pk INTEGER NOT NULL REFERENCES events(id),
  target TEXT NOT NULL,
  ports TEXT NOT NULL,
  check_name TEXT NOT NULL,
  started_at TEXT NOT NULL,
  ended_at TEXT NOT NULL,
  result_count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scan_ledger_site ON scan_ledger(site_id, id);

CREATE TABLE IF NOT EXISTS integration_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL DEFAULT 1 REFERENCES sites(id),
  name TEXT NOT NULL,
  started_at TEXT NOT NULL,
  ended_at TEXT NOT NULL,
  status TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_integration_runs ON integration_runs(name, id);

CREATE TABLE IF NOT EXISTS finding_acks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL DEFAULT 1 REFERENCES sites(id),
  event_pk INTEGER NOT NULL REFERENCES events(id),
  target TEXT NOT NULL,
  finding_code TEXT NOT NULL,
  acknowledged_at TEXT NOT NULL,
  acknowledged_by TEXT NOT NULL DEFAULT '',
  UNIQUE (site_id, event_pk)
);
CREATE INDEX IF NOT EXISTS idx_finding_acks_site ON finding_acks(site_id);
"""

SENSOR_KINDS = ("scanner", "honeypot", "host", "dns", "ai-audit", "other")
# Integrations run inside the hub. Their sensor rows have no key, so nothing
# can send events as an integration through the ingest app.
INTEGRATION_SENSOR_KIND = "integration"
SENSOR_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")
EVENT_KINDS = (
    "scan.run", "scan.host", "scan.diff", "ai.exposure",
    "pot.hit", "pot.session", "pot.canary",
    "host.inventory", "host.exposure", "sensor.health",
)
# Which kinds each sensor kind may send. A stolen honeypot key cannot write
# scan ledger rows or scanner findings.
KINDS_BY_SENSOR = {
    "scanner": ("scan.run", "scan.host", "scan.diff", "ai.exposure", "sensor.health"),
    "honeypot": ("pot.hit", "pot.session", "pot.canary", "sensor.health"),
    "host": ("host.inventory", "host.exposure", "sensor.health"),
    "dns": ("sensor.health",),
    "ai-audit": ("ai.exposure", "sensor.health"),
    "other": ("sensor.health",),
}
# Kinds only an integration may write (never accepted from the ingest app).
INTEGRATION_EVENT_KINDS = ("integ.sync", "vuln.match", "asset.unlisted", "asset.down")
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
    conn.executescript(SCHEMA)
    conn.execute(
        "INSERT OR IGNORE INTO sites (id, name, created_at) VALUES (?,?,?)",
        (SITE_ID, "home", now_iso()),
    )
    conn.commit()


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


def register_sensor(conn, name: str, kind: str, label: str, sources: list[str], interval_s: int) -> str:
    """Create a sensor and return its key. The key is shown to the admin once."""
    if not SENSOR_NAME_RE.match(name):
        raise ValueError("name: 3 to 32 of a-z, 0-9 and -, starting with a letter or digit")
    if kind not in SENSOR_KINDS:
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
        (cur.lastrowid, key, now_iso()),
    )
    conn.commit()
    return key


def revoke_sensor(conn, sensor_pk: int) -> None:
    conn.execute(
        "UPDATE sensors SET revoked_at=? WHERE id=? AND revoked_at IS NULL", (now_iso(), sensor_pk)
    )
    conn.execute("DELETE FROM sensor_keys WHERE sensor_pk=?", (sensor_pk,))
    conn.commit()


def list_sensors(conn):
    return conn.execute("SELECT * FROM sensors WHERE site_id=? ORDER BY id", (SITE_ID,)).fetchall()


def active_sensor(conn, name: str):
    """The sensor row plus its key, or None when unknown or revoked."""
    return conn.execute(
        "SELECT s.*, k.key FROM sensors s JOIN sensor_keys k ON k.sensor_pk=s.id "
        "WHERE s.name=? AND s.revoked_at IS NULL",
        (name,),
    ).fetchone()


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
    if ev["kind"] == "scan.run":
        run, reason = _scan_run(data)
        if reason:
            return None, reason
        clean["scan_run"] = run
    return clean, None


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
    result = {"accepted": 0, "duplicates": 0, "rejected": []}
    received = now_iso()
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
        run = clean.get("scan_run")
        if run:
            conn.execute(
                "INSERT INTO scan_ledger (site_id, sensor_pk, event_pk, target, ports, check_name, "
                "started_at, ended_at, result_count) VALUES (?,?,?,?,?,?,?,?,?)",
                (sensor["site_id"], sensor["id"], cur.lastrowid, run["target"], run["ports"],
                 run["check"], run["started_at"], run["ended_at"], run["result_count"]),
            )
    conn.execute(
        "UPDATE sensors SET last_seen=?, accepted=accepted+?, rejected=rejected+? WHERE id=?",
        (time.time(), result["accepted"], len(result["rejected"]), sensor["id"]),
    )
    if result["rejected"]:
        conn.execute(
            "UPDATE sensors SET last_error=?, last_error_at=? WHERE id=?",
            (result["rejected"][-1]["reason"][:200], received, sensor["id"]),
        )
    conn.commit()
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
            services[r["target"]] = {
                "target": r["target"],
                "service": data.get("service") or prev.get("service", ""),
                "auth": data.get("auth", prev.get("auth", "unknown")),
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


# ---------------------------------------------------------------- findings

SCAN_FINDING_SEVERITIES = ("medium", "high")


def _finding_code(row, data: dict) -> str | None:
    code = data.get("finding")
    if isinstance(code, str) and code.strip():
        return code.strip()[:120]
    if row["kind"] == "scan.diff":
        change = data.get("change")
        if isinstance(change, str) and change.strip():
            return change.strip()[:120]
    return None


def open_findings(conn) -> list[dict]:
    """Open findings rebuilt from events, newest first within severity.

    A finding opens on an ai.exposure event with a finding code, or on a
    medium or high scan.diff. It closes on a later scan.diff whose change is
    finding-resolved for the same target and code.
    """
    rows = conn.execute(
        "SELECT e.*, s.name AS sensor_name FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        "WHERE e.site_id=? AND e.kind IN ('ai.exposure','scan.diff') ORDER BY e.id",
        (SITE_ID,),
    ).fetchall()
    open_rows: dict[tuple[str, str], object] = {}
    for r in rows:
        data = _row_data(r)
        if r["kind"] == "scan.diff" and data.get("change") == "finding-resolved":
            code = data.get("finding")
            if isinstance(code, str) and code.strip():
                open_rows.pop((r["target"], code.strip()[:120]), None)
            continue
        if r["kind"] == "ai.exposure":
            if not data.get("finding"):
                continue
        elif r["severity"] not in SCAN_FINDING_SEVERITIES:
            continue
        code = _finding_code(r, data)
        if not code:
            continue
        open_rows[(r["target"], code)] = r
    acks = {
        row["event_pk"]: row
        for row in conn.execute("SELECT * FROM finding_acks WHERE site_id=?", (SITE_ID,)).fetchall()
    }
    rank = {sev: i for i, sev in enumerate(SEVERITIES)}
    out = []
    for (target, code), r in open_rows.items():
        ack = acks.get(r["id"])
        out.append({
            "event_pk": r["id"],
            "target": target,
            "code": code,
            "severity": r["severity"] if r["severity"] in rank else "info",
            "ts": r["ts"],
            "summary": r["summary"],
            "sensor_name": r["sensor_name"],
            "acknowledged": ack is not None,
            "acknowledged_at": ack["acknowledged_at"] if ack else None,
            "acknowledged_by": ack["acknowledged_by"] if ack else "",
        })
    out.sort(key=lambda f: (rank.get(f["severity"], 0), f["ts"]), reverse=True)
    return out


def acknowledge_finding(conn, event_pk: int, by: str = "") -> dict:
    """Record an admin acknowledgement for the event that opened a finding."""
    row = conn.execute(
        "SELECT e.* FROM events e WHERE e.id=? AND e.site_id=?", (event_pk, SITE_ID)
    ).fetchone()
    if row is None:
        raise ValueError("no such finding")
    data = _row_data(row)
    if row["kind"] == "ai.exposure":
        if not data.get("finding"):
            raise ValueError("that event is not a finding")
    elif row["kind"] == "scan.diff":
        if data.get("change") == "finding-resolved" or row["severity"] not in SCAN_FINDING_SEVERITIES:
            raise ValueError("that event is not a finding")
    else:
        raise ValueError("that event is not a finding")
    code = _finding_code(row, data)
    if not code:
        raise ValueError("that event is not a finding")
    conn.execute(
        "INSERT INTO finding_acks (site_id, event_pk, target, finding_code, acknowledged_at, "
        "acknowledged_by) VALUES (?,?,?,?,?,?) ON CONFLICT(site_id, event_pk) DO UPDATE SET "
        "acknowledged_at=excluded.acknowledged_at, acknowledged_by=excluded.acknowledged_by",
        (SITE_ID, event_pk, row["target"], code, now_iso(), by[:80]),
    )
    conn.commit()
    return {"event_pk": event_pk, "target": row["target"], "code": code}


# ---------------------------------------------------------------- retention

RETENTION_SETTING = "event_retention_days"
DEFAULT_RETENTION_DAYS = 180
MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650
PRUNE_STATE_SETTING = "event_prune_last"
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
    them (scan ledger entries, finding acks). Returns the number deleted."""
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
        conn.execute(f"DELETE FROM finding_acks WHERE event_pk IN ({marks})", chunk)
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
    _put_setting(conn, PRUNE_STATE_SETTING, str(now))
    conn.commit()
    return pruned
