-- Migration 9: ownership for automation jobs and repositories (2026-12-28).
-- One row per site and target, where target is the finding target shown for
-- the row on the Automations page. The fields hold an owner name, an ISO
-- review date and a short budget note. No secret is stored here.
CREATE TABLE IF NOT EXISTS automation_ownership (
  site_id INTEGER NOT NULL DEFAULT 1 REFERENCES sites(id),
  target TEXT NOT NULL,
  owner TEXT NOT NULL DEFAULT '',
  review_at TEXT NOT NULL DEFAULT '',
  budget TEXT NOT NULL DEFAULT '',
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (site_id, target)
);
