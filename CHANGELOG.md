# Changelog

All notable changes to Photophore are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased] - 0.1.0

First public release. Nothing below is released yet.

### Privacy modules

- Scorecard: password breach check in the browser (HIBP k-anonymity, only a
  5-character hash prefix leaves), password strength, WebRTC local address
  exposure, fingerprint surface, email breach check with your own HIBP API
  key, and SPF and DMARC posture for your domain.
- Sanitize: strip JPEG and PNG metadata and redact images in the browser.
  Files never upload.
- Drop: end-to-end encrypted file links (AES-256-GCM in the browser), with
  key links or password links, expiry and download caps.
- Optout: a people-search broker list with status tracking and generated
  opt-out letters.
- Watch: email breach and domain DNS change checks, from the UI or
  `scripts/run_watch.py`.
- Egress ledger: every outbound server call goes through `app/egress.py`
  and is shown in the UI.

### Platform

- Hub: sensor registry with per-sensor keys and source allow lists, events
  page, scan ledger page and sensors page, admin only.
- Ingest app (`scripts/run_ingest.py`): `POST /ingest/v1/events` with
  HMAC-SHA256 signed batches, timestamp and nonce checks, a body cap, a
  batch cap and rate limits, and `GET /metrics` for Prometheus with a bearer
  token. Binds 127.0.0.1 or one private LAN address, never a wildcard or a
  public address.
- Scanner sensor (`sensors/scanner/`): scoped nmap discovery with a deny
  list and `no_probe` ports, read-only AI service checks (llama-swap,
  llama.cpp server, Ollama, LM Studio, vLLM, Open WebUI, ComfyUI, KoboldCpp,
  LocalAI, text-generation-webui, MCP HTTP endpoints and a generic
  OpenAI-compatible check), snapshot diffs, a local outbox and signed push
  to the ingest app, and a systemd service and timer.
- Host sensor (`sensors/host/`): listening sockets with owners, AI
  processes, secret variable names only (values never leave, and secret
  argv values are redacted), Docker published ports and UFW rules. Runs as
  root with three capabilities, read-only.
- Prometheus bridge (`sensors/prometheus/`): read-only target health and
  fixed PromQL checks, one finding per target or check identity, recovery
  clears, bounded input and no inbound port.
- Wazuh bridge (`sensors/wazuh/`): Wazuh Integrator alerts as `ext.finding`
  events, per-agent and per-rule dedupe, optional TTL clear, an explicit
  operator clear and a serialized outbox for concurrent alerts.
- Honeypot sensor (`sensors/honeypot/`): decoy Ollama, OpenAI-style and LM
  Studio APIs, an MCP JSON-RPC endpoint with decoy tools, canaries, decoy
  keys, capped bodies, rate limits and a local outbox.
- Findings: one tracked list with severity, evidence links, a plain fix,
  resolve, suppress and reopen; derived from scan diffs, AI exposures, host
  exposures, vuln matches and decoy hits, with a watermark and no severity
  downgrade.
- Integrations: ExploitGraph (offline OSV snapshot, reachability matches)
  and PhrourRepograph (observed inventory import), each with its page,
  sync, settings and run log. ExploitGraph accepts an optional
  PhrourRepograph reach document (`PHOTOPHORE_EXPLOITGRAPH_REACH_PATH`):
  findings and `vuln.match` events carry the code evidence level.
  Contract: `docs/integrations/exploitgraph.md`.
- Connector SDK: versioned `connector.json` manifest, offline validator and
  file-hash check (`python3 -m photophore_sdk verify`), contract constants,
  a reference manifest for the arr-guard example, and manifest chips on the
  Integrations page. Existing event kinds, HMAC signing and the two built-in
  integrations are unchanged.
- Blueprint, roadmap and the Security Onion comparison in `docs/`.

### Packaging and project

- `Containerfile` and `compose.yaml` for the hub and the ingest app: non-root
  user, data in a named volume, hub on 127.0.0.1:8420 and ingest on
  127.0.0.1:8421 by default.
- Production Docker image: OCI labels and a version build arg, no tests or
  `.git` in the image, a login-page health check. Published-image compose
  file `deploy/docker/compose.published.yaml` for
  `docker.io/ttindall/photophore`, and `scripts/publish-image.sh` for a
  multi-arch build with optional SBOM and provenance. The first public image
  was pushed on 2026-12-12 as `0.1.0` and `latest`, with SBOM and provenance
  attestations. Host, backup and rollback notes are in
  `deploy/docker/README.md`.
- CI on Python 3.12 and 3.13 with the node-based browser tests, actions
  pinned by commit SHA.
- `SECURITY.md`, `CONTRIBUTING.md`, issue templates and a pull request
  template.
- Apache-2.0 license.
