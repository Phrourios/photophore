-- Migration 3: the live center outbox (2026-12-15). One row per stored
-- event, finding change and alert, written in the same transaction as the
-- change. The id is the SSE event id and the resume cursor.
-- IF NOT EXISTS matches migration 2: a build between 0.3.0 and this one can
-- hold the database without user_version.
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  topic TEXT NOT NULL,
  entity TEXT NOT NULL,
  site_id INTEGER NOT NULL DEFAULT 1 REFERENCES sites(id),
  payload TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_outbox_site ON outbox(site_id, id);
CREATE INDEX IF NOT EXISTS idx_outbox_topic ON outbox(topic, id);
