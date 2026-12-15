-- Migration 2: fleet step 2 (2026-12-14). The newest artifact per node, kind
-- and name. A code node pushes its declared inventory and its reach
-- documents; the content is derived facts, never source code.
-- IF NOT EXISTS: a database made by an unreleased build after 0.3.0 can
-- already hold this table.
CREATE TABLE IF NOT EXISTS fleet_artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sensor_pk INTEGER NOT NULL REFERENCES sensors(id),
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL,
  received_at TEXT NOT NULL,
  content BLOB NOT NULL,
  UNIQUE (sensor_pk, kind, name)
);
