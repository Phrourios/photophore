# Maturity session, 2026-12-16

Date: 2026-12-16. Status: working note for the maturity stage. It records
the data used, the scope decision and the work plan for the session.

## Short answer

Photophore does not need more surface area to beat a broad AI SOC. The
research-backed separation is already clear: local AI and MCP exposure
truth, signed one-way sensors, decoys and canaries, an egress ledger,
metadata-only evidence, code-to-exposure joins and a 41 MB SQLite hub.
The move into maturity is to close the Phase 0 gates and make status
claims match the code before adding another feature.

## Why the competitor does not set the roadmap

AiSOC at `https://github.com/beenuar/AiSOC` is a broad, service-heavy
SOC-in-a-box. The repository README and docs read on 2026-12-16 record:
AGPL-3.0; 16 services in core (~8 GB RAM) and 22 in full (~12 GB); Kafka,
Postgres, Redis and Qdrant in core; ClickHouse, Neo4j and OpenSearch in
full; a bundled local 3B model; 98 connector types and thousands of
detection rules; a prompt and tool-call Investigation Ledger; and a signed
OCSF 1.9.0 evidence bundle that uses deployment-key HMAC (tamper-evidence,
not non-repudiation). Its own README says it has no discovery and can only
see telemetry a user connects.

That is a different product and a different constraint set. Photophore
should not chase connector count, a rule library, an LLM copilot or a
Kafka/Postgres footprint. Those choices would break the 41 MB, no-egress,
one-way sensor model the research says is the layer of separation.

## Research that decides the stage

- `research/2026-12-15-hub-and-competitors.md`: local-only signed evidence
  chain, small-site AI exposure measurement and deterministic-first
  evidence are the strongest differentiators; OCSF, CycloneDX, STIX and
  similar exports make evidence portable, not a separate race.
- `docs/VISION.md`: local AI operations, metadata and hashes by default,
  observe first, no general EDR or packet platform, no cloud service.
- `docs/AGENT-SWARM.md`: metadata-only agent config and MCP tool hashing;
  contents never sent.
- `docs/PRODUCTION-READINESS.md` and `docs/ROADMAP.md`: Phase 0 gates come
  first. The 2026-12-15 decision freezes feature work until they close.

## Verified state on 2026-12-16

- `master` is at tag `v0.4.0rc1` plus 29 commits. `app/version.py` reports
  `0.4.0rc1`; public release remains `v0.3.0`.
- TOTP, recovery codes, `auth.require_2fa` and scoped API tokens are merged
  in `v0.4.0rc1` (`7044c97`, `app/migrations/0006_admin_auth.sql`,
  `app/mfa.py`, `app/totp.py`, `app/api_tokens.py`,
  `tests/test_admin_auth.py`). The gate table still said "In flight" until
  this session corrected it.
- The suite collects 1,492 tests (`python -m pytest --collect-only -q`,
  2026-12-16). README, `docs/HARDWARE.md`, `web/index.html`,
  `web/data/site.json` and `tests/test_docs_claims.py` carried 1466 from
  2026-12-15.
- Phase A features are in rc1: live feed, cases, MCP profiles, alert
  channels, web exposure checks, Strix import, fleet code nodes, learning
  mode and hypervisors.
- Open Phase 0 gates: TLS default for remote ingest, signed releases,
  0.2.x upgrade and restore evidence, hermetic CI proof, the 7-day soak
  and the external review. The soak started 2026-12-15.

## Roadmap change in this branch

- `docs/ROADMAP.md` gains a dated "Maturity stage, 2026-12-16" section:
  gate order, a scope guard and the wedge kept.
- `docs/PRODUCTION-READINESS.md` corrects the TOTP status and records the
  rc1 state.
- `docs/index.md`, `docs/DEPLOYMENT-MODELS.md`, `README.md`,
  `docs/HARDWARE.md`, `docs/WHY.md`, `docs/PLATFORM.md`, `web/` and the
  docs claim test are corrected for status and count drift.

## Work session today

1. Gate board and status truth: fix the stale TOTP, Phase A, soak, test
   count and release status lines in the docs and site data. Check:
   `python -m pytest -q tests/test_docs_claims.py tests/test_docs_links.py tests/test_site.py tests/test_admin_auth.py`.
2. Append the maturity roadmap section and this note. Check the offline
   docs tests again.
3. Do not add a feature branch today. The next work item after this
   session is the TLS default for remote ingest: installer generates the
   local CA and certificate through `scripts/photophore_ca.py`, sets the
   hub and ingest TLS paths, sensor examples and generated configs use
   `https://` with `ca_file`, and a test refuses plain HTTP to a
   non-loopback hub. Check: TLS sensor tests, `scripts/smoke.py`, docs.
4. Then close the remaining gates in roadmap order: 0.2.x upgrade and
   restore evidence, signed release verification, hermetic CI, soak
   numbers, external review.

## Non-goals for this stage

No endpoint or browser agent code, passkeys or OIDC, add-on catalog or
third-party publishing, new sensors or connectors, LLM triage copilot,
connector breadth or a packet platform. Those are later phases or out of
scope. They do not enter the maturity branch.

## Limits

The full test suite was not run in this session. The soak hub was not
touched. AiSOC facts come from the repository README and docs pages read
on 2026-12-16; no AiSOC deployment was run. Test count was collected with
`--collect-only`; that counts collected tests, not passing tests.

## Addendum: Phase 0 closeout, 2026-12-16

Later on 2026-12-16 the Phase 0 engineering gates were closed except the
required 7-day soak and the external review.

- TLS default: `scripts/install.sh` and `scripts/install-appliance.sh`
  generate the local CA and hub certificate with `scripts/photophore_ca.py`,
  write `PHOTOPHORE_TLS_CERT`, `PHOTOPHORE_TLS_KEY` and
  `PHOTOPHORE_HTTPS=1`, and run the hub through `scripts/run_hub.py`.
  `scripts/run_ingest.py` refuses a plain HTTP non-loopback bind unless
  `PHOTOPHORE_INGEST_ALLOW_PLAINTEXT=1` is set. Sensors and the SDK refuse
  plain HTTP to a non-loopback hub. The SDK and the Wazuh and Prometheus
  bridges pass `allow_plaintext` through when explicitly configured.
- Upgrade and restore: `tests/fixtures/schema-v0.2.0.sql` was added from
  tag `v0.2.0`; `tests/test_schema_migrations.py` covers 0.2.0 and 0.3.0
  fixtures, tag-built databases from both releases, and an encrypted
  backup, restore and upgrade pass for both.
- Signed releases: `scripts/publish-image.sh` reads the pushed buildx digest
  metadata and signs it with cosign by default. `scripts/release-sign.sh`
  signs and verifies the image digest, `SHA256SUMS` and the annotated tag.
  `tests/test_release_signing.py` covers sign, verify, tamper refusal and
  the publish-image signing path.
- Hermetic CI: `.github/workflows/ci.yml` runs the suite in a user, mount
  and network namespace with loopback only, a read-only HOME bind mount
  and no pytest cache. `tests/test_integrations.py` now honours
  `PHOTOPHORE_TEST_EXPLOITGRAPH_SRC`. Full hermetic local run on
  2026-12-16: 1509 passed, 4 skipped, 0 failed, exit 0 (138.45 s). The
  skips were the ExploitGraph source tests (2), shellcheck missing, and
  the root permission test.
- Local restore drill: encrypted backup and restore of a scratch database
  restored 2 audit rows, integrity `ok`, schema version 6, KEM
  X25519+ML-KEM-768. An LXC appliance drill is still to be recorded.
- Product use check: a scratch hub and ingest with the installer TLS layout
  passed login with the secure cookie, 20 pages, a signed event push, a
  finding state cycle and case create, note and state actions on
  2026-12-16. Plain HTTP to the TLS ports failed to connect.
- Docs and roadmap: updated in `docs/ROADMAP.md`,
  `docs/PRODUCTION-READINESS.md`, `docs/index.md`,
  `docs/DEPLOYMENT-MODELS.md`, `docs/VISION.md`, `docs/DEPLOY.md`,
  `docs/QUICKSTART.md`, `docs/RELEASE.md`, `docs/STORAGE.md`,
  `docs/SDK.md`, `docs/PWA.md`, `docs/ONION.md`, `docs/TELEMETRY.md`,
  `docs/DEPLOYMENT.md`, `README.md`, `CHANGELOG.md`, `deploy/`,
  `research/README.md`, and the web status data.
- Prep for Phase 1 is in `research/2026-12-16-phase1-prep.md`.

Still open: the 7-day soak of `v0.4.0rc1`, the external security review,
release-time signing of the public v0.4.0 image and tag, and the LXC
appliance restore drill record.

Code-signing check, 2026-12-16: a read-only Microsoft Azure Resource
Manager query showed the Artifact Signing account is provisioned
(`provisioningState` Succeeded) and has no certificate profiles. The
operator confirmed the identity validation is still in progress in the
Microsoft Azure portal. The README, docs index, roadmap, production
readiness and photophore.dev status now state that Microsoft is validating
our organization identity for Azure Artifact Signing and that Windows and
macOS agents will ship signed only.
