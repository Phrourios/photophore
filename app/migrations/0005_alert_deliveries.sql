-- Migration 5: per-channel alert delivery state (2026-12-15).
-- One row per (alert, channel): pending, sent, failed, held (over the rate
-- limit, waiting for the digest) or digested. The alerts row keeps the
-- overall delivery state for the inbox and for older readers.
-- IF NOT EXISTS: safe if a database already holds the table.
CREATE TABLE IF NOT EXISTS alert_deliveries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id INTEGER NOT NULL REFERENCES alerts(id),
  channel TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending',
  note TEXT,
  created_at TEXT NOT NULL,
  sent_at TEXT,
  UNIQUE (alert_id, channel)
);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_channel
  ON alert_deliveries(channel, state, sent_at);
