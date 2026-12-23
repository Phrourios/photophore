-- Migration 8: how a finding closed, what a person decided, engagements (2026-12-23).
-- The columns on findings say which event proved that a finding is over, and
-- when a check last looked at it. A rebuild writes them again.
ALTER TABLE findings ADD COLUMN resolved_at TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN resolved_event_id INTEGER;
ALTER TABLE findings ADD COLUMN resolved_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN last_checked_at TEXT NOT NULL DEFAULT '';
-- A person's decision. It is keyed by findings.key and not by id, so it
-- survives a findings rebuild. decision: reviewed, accepted or known-device.
-- expires_at is '' for a decision without an end.
CREATE TABLE IF NOT EXISTS finding_decisions (
  finding_key TEXT PRIMARY KEY,
  decision TEXT NOT NULL,
  reason TEXT NOT NULL,
  author TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL DEFAULT ''
);
-- When the hub last told a person that a finding waits for a decision.
CREATE TABLE IF NOT EXISTS decision_reminders (
  finding_key TEXT PRIMARY KEY,
  sent_at TEXT NOT NULL
);
-- An authorised test, read from a scope file (photophore.engagement 1.0).
CREATE TABLE IF NOT EXISTS engagements (
  slug TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL DEFAULT '',
  targets TEXT NOT NULL DEFAULT '[]',
  sha256 TEXT NOT NULL,
  imported_at TEXT NOT NULL
);
