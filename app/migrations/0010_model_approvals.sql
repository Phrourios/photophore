-- Migration 10: model integrity approvals (2026-12-29).
-- One row per site, host sensor, artifact path and model id. It holds the
-- approved hashes and metadata only: never file contents, prompts or template
-- text. approval_sha256 is an HMAC over the row fields with the hub secret.
CREATE TABLE IF NOT EXISTS model_approvals (
  site_id INTEGER NOT NULL DEFAULT 1 REFERENCES sites(id),
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  model_id TEXT NOT NULL,
  approved_sha256 TEXT NOT NULL,
  approved_template_sha256 TEXT NOT NULL DEFAULT '',
  approved_config_sha256 TEXT NOT NULL DEFAULT '',
  approved_quant TEXT NOT NULL DEFAULT '',
  approved_tensor_count INTEGER NOT NULL DEFAULT 0,
  approved_adapters TEXT NOT NULL DEFAULT '[]',
  approved_by TEXT NOT NULL,
  approved_at TEXT NOT NULL,
  approval_sha256 TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (site_id, host, path, model_id)
);
