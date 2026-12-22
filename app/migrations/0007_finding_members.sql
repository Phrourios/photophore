-- Migration 7: members of a grouped finding (2026-12-22).
-- One finding can stand for many conditions with one fix: the advisories that
-- match one service, or the guests on one management bridge. The members are
-- kept here and not read back from events, so event retention cannot make a
-- finding look fixed. finding_key is findings.key.
CREATE TABLE IF NOT EXISTS finding_members (
  finding_key TEXT NOT NULL,
  member TEXT NOT NULL,
  severity TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}',
  event_id INTEGER NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  PRIMARY KEY (finding_key, member)
);
