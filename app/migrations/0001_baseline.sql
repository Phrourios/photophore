-- Migration 1: the baseline, the schema of release 0.3.0 (tag v0.3.0).
-- It is app/db.py SCHEMA followed by app/platform_store.py SCHEMA, copied
-- from that tag without change. Every statement uses IF NOT EXISTS, so a
-- database made by 0.3.0 or earlier (no user_version) is adopted as
-- version 1 with no change to its rows. Never edit this file: add a new
-- numbered file instead.

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  token_hash TEXT UNIQUE NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  ua TEXT
);

CREATE TABLE IF NOT EXISTS login_failures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  ip TEXT NOT NULL,
  ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_failures_username ON login_failures(username, ts);
CREATE INDEX IF NOT EXISTS idx_login_failures_ip ON login_failures(ip, ts);

CREATE TABLE IF NOT EXISTS ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  ts TEXT NOT NULL,
  host TEXT NOT NULL,
  purpose TEXT NOT NULL,
  method TEXT NOT NULL,
  url TEXT NOT NULL,
  bytes_out INTEGER NOT NULL DEFAULT 0,
  bytes_in INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  note TEXT
);
CREATE INDEX IF NOT EXISTS idx_ledger_user ON ledger(user_id, id);

CREATE TABLE IF NOT EXISTS audits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  ts TEXT NOT NULL,
  score INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  audit_id INTEGER NOT NULL REFERENCES audits(id),
  name TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_checks_audit ON audit_checks(audit_id);

CREATE TABLE IF NOT EXISTS drops (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  mime TEXT NOT NULL DEFAULT 'application/octet-stream',
  size INTEGER NOT NULL,
  blob_uuid TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'key',
  kdf_salt TEXT,
  kdf_iters INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  max_downloads INTEGER NOT NULL DEFAULT 0,
  downloads INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS drop_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  drop_id INTEGER NOT NULL REFERENCES drops(id),
  token_hash TEXT UNIQUE NOT NULL,
  expires_at TEXT,
  max_uses INTEGER NOT NULL DEFAULT 0,
  uses INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS optouts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  broker_key TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'todo',
  letter TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(user_id, broker_key)
);

CREATE TABLE IF NOT EXISTS optout_profiles (
  user_id INTEGER PRIMARY KEY REFERENCES users(id),
  full_name TEXT NOT NULL DEFAULT '',
  address TEXT NOT NULL DEFAULT '',
  city TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT '',
  zip TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS watch_targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  label TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watch_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  ts TEXT NOT NULL,
  source TEXT NOT NULL,
  found INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS watch_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target_id INTEGER NOT NULL REFERENCES watch_targets(id),
  run_id INTEGER NOT NULL REFERENCES watch_runs(id),
  ts TEXT NOT NULL,
  source TEXT NOT NULL,
  detail TEXT
);

CREATE TABLE IF NOT EXISTS dns_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target_id INTEGER NOT NULL REFERENCES watch_targets(id),
  ts TEXT NOT NULL,
  mx TEXT NOT NULL DEFAULT '[]',
  txt TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  target TEXT NOT NULL,
  title TEXT NOT NULL,
  fix TEXT NOT NULL,
  evidence_event_ids TEXT NOT NULL DEFAULT '[]',
  state TEXT NOT NULL DEFAULT 'open',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_state ON findings(state, severity);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  finding_id INTEGER,
  severity TEXT NOT NULL,
  kind TEXT NOT NULL,
  target TEXT NOT NULL,
  title TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'new',
  delivery TEXT NOT NULL DEFAULT 'local',
  delivery_note TEXT,
  delivered_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_state ON alerts(state, id);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_secrets (
  user_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  value TEXT NOT NULL,
  PRIMARY KEY (user_id, name)
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '{}',
  ip TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE is not allowed');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only: DELETE is not allowed');
END;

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

-- Keys a rotation retired. Both the current key and an unexpired retired
-- key verify during the overlap window; after it, only the current key
-- does. Values here are wrapped like sensor_keys.key (app/keystore.py).
CREATE TABLE IF NOT EXISTS sensor_key_retired (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sensor_pk INTEGER NOT NULL REFERENCES sensors(id),
  key TEXT NOT NULL,
  rotated_at TEXT NOT NULL,
  expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sensor_key_retired ON sensor_key_retired(sensor_pk, expires_at);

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

-- Telemetry rollups. One row per (window, kind, dimension); the sensor sends
-- aggregates, never raw flows or DNS rows (docs/TELEMETRY.md).
CREATE TABLE IF NOT EXISTS net_rollups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL DEFAULT 1 REFERENCES sites(id),
  window_start TEXT NOT NULL,
  window_seconds INTEGER NOT NULL DEFAULT 3600,
  kind TEXT NOT NULL,
  dim_key TEXT NOT NULL,
  client TEXT NOT NULL DEFAULT '',
  dest TEXT NOT NULL DEFAULT '',
  domain TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  bucket TEXT NOT NULL DEFAULT 'top',
  count INTEGER NOT NULL DEFAULT 0,
  bytes_in INTEGER NOT NULL DEFAULT 0,
  bytes_out INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT,
  last_seen TEXT,
  sensor_pk INTEGER REFERENCES sensors(id),
  provenance TEXT NOT NULL DEFAULT '{}',
  UNIQUE (site_id, window_start, kind, dim_key)
);
CREATE INDEX IF NOT EXISTS idx_net_rollups_window ON net_rollups(window_start);
CREATE INDEX IF NOT EXISTS idx_net_rollups_kind ON net_rollups(kind, window_start);
-- Fleet (additive, 2026-12-14): one-time join tokens and the nodes that
-- used them. A node is a sensor row of kind 'node' plus one fleet_nodes row;
-- its batches are refused until an admin approves it
-- (research/2026-12-14-fleet-architecture.md).
CREATE TABLE IF NOT EXISTS fleet_join_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL DEFAULT 1 REFERENCES sites(id),
  token_hash TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL,
  team TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL DEFAULT '',
  allowed_sources TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  expires_at REAL NOT NULL,
  used_at TEXT,
  sensor_pk INTEGER REFERENCES sensors(id),
  revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS fleet_nodes (
  sensor_pk INTEGER PRIMARY KEY REFERENCES sensors(id),
  role TEXT NOT NULL,
  team TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  joined_from TEXT NOT NULL DEFAULT '',
  joined_at TEXT NOT NULL,
  approved_at TEXT,
  approved_by TEXT,
  last_heartbeat REAL,
  heartbeat TEXT NOT NULL DEFAULT '{}'
);
