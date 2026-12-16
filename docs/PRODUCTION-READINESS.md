# Production readiness

Status: Phase 0, 2026-12-15. An internal production-path review of this
repository set the gates below. This page records each gate and its status.
A gate is done only when the repository proves it with a test, a command
output or a published measurement. Nothing on this page is a promise.

| Gate | Why it blocks production | Status | Evidence in this repository |
|---|---|---|---|
| Hermetic tests | A test that reads the host's files or network fails on a clean machine and hides real breaks | Partly done | The scanner no longer reads the host's `/usr/share/nmap/nmap-services`: a checked-in table in `tests/fixtures/nmap-services` replaced it on 2026-12-12, and `tests/test_scanner_native.py` passes with `/usr/share/nmap` empty. The `security.yml` workflow added 2026-12-12 runs pip-audit on the lock, ruff bandit rules on `app/` and `sensors/`, and gitleaks over the full history. The `lint` job in `ci.yml` runs ruff and mypy. A CI run with no network beyond loopback and no writable home directory is not proven yet. |
| Schema migrations | A pack upgrade must not lose evidence | Done (2026-12-15, PR #50) | Numbered, forward-only files in `app/migrations/`, run by `app/schema.py`; `PRAGMA user_version` holds the last applied number. `tests/test_schema_migrations.py` upgrades a 0.3.0 database with a row in every table and checks that every row survives. An upgrade test from 0.2.x is open. |
| TOTP, TLS and sensor key protection | The hub holds the site map and every sensor key | Partly done (2026-12-16) | TLS is native since 0.2.0 (`app/tls.py`, `scripts/photophore_ca.py`) and sensor keys are wrapped under a KEK since 0.2.0 (`app/keystore.py`). Cert expiry and missing CA raise a `hub.tls` finding since 2026-12-15 (`app/certcheck.py`, `tests/test_certcheck.py`). TOTP, recovery codes, `auth.require_2fa` and scoped API tokens are merged in `v0.4.0rc1` (`app/migrations/0006_admin_auth.sql`, `app/mfa.py`, `app/totp.py`, `app/api_tokens.py`, `tests/test_admin_auth.py`; test passes 2026-12-16). TLS as the default remote-ingest path is open: installers still default to plain HTTP, and the docs now say plain HTTP is same-host only (`docs/DEPLOY.md`). There is no OIDC. |
| Backup and restore test | A backup that cannot be restored loses the evidence | Done (2026-12-15) | `tests/test_backup.py` and `tests/test_backup_enc.py` run in `ci.yml`; `scripts/restore.py` checks integrity before it renames the result. A restore drill on the appliance is still to be recorded. |
| Seven-day soak | A clean seven-day run is the v0.1 exit criterion | In flight | The soak hub runs day 1 of 7 on a frozen build (2026-12-15). No soak log or published number is in the repository yet. Release gate, decision 2026-12-15: after learning, a home LAN in production mode averages 1 or fewer alerts per day that are not never-normal, over the soak. |
| Signed releases | An unsigned image or binary can be replaced before install | Open | `scripts/publish-image.sh` publishes the image without cosign (`deploy/docker/README.md` says not signed yet). `docs/RELEASE.md` lists cosign as a manual step. Decision 2026-12-15: Azure code signing in progress, Apple enrolment to prepare; Windows and macOS agents ship signed only. |
| Upgrade and restore test from every release | An upgrade from the shipped release must keep every row | Partly done | 0.3.0 upgrade is covered in `tests/test_schema_migrations.py`. A 0.2.x fixture and test are open. Restore has unit tests, not a release-level test. |
| Ruff and mypy | Lint and type errors hide real breaks | Done (2026-12-15, PR #50) | `ci.yml` `lint` job: `ruff check app sensors sdk` and `mypy` on the module list in `pyproject.toml`. |
| External security review | A 1.0 claim needs a reviewer who is not the author | Open | Decision 2026-12-15: 1.0 waits for an independent external review, booked after v0.4 soaks clean. |

## Decisions, 2026-12-15

- Feature freeze after today's branches until the Phase 0 gates close:
  TOTP, TLS default for remote sensors, signed releases, upgrade and
  restore test, a passed 7-day soak. The endpoint agent and the browser
  extension stay design only until then.
- Release path: merge to Forgejo today, deploy the dogfood hub, tag
  `v0.4.0-rc1`, put the soak hub on rc1 for a new 7-day soak, publish to
  GitHub and update public site claims only after that soak passes.
- Release gate: after learning, a home LAN in production mode averages 1
  or fewer alerts per day that are not never-normal, over the soak.
- One site per instance through 2027 H1, no MSP multi-tenant mode. 1.0
  waits for an independent external security review, booked after v0.4
  soaks clean.

## What done means

- **Hermetic tests.** `python -m pytest -q` passes on a host with no nmap
  data, no network beyond loopback, and no writable home directory. CI runs
  on the same terms.
- **Schema migrations.** Numbered, forward-only migration files, a
  `PRAGMA user_version` per file, and a test that upgrades a database from
  the previous release and checks the rows survive.
- **TOTP, TLS and keys.** TOTP enrolment for admin accounts, TLS on the hub
  listener by default with a `Secure` session cookie, and sensor keys
  encrypted at rest. Release 0.2.0 delivered the native TLS listener and
  the encrypted-at-rest keys; TOTP shipped in `v0.4.0rc1`; a default-on TLS
  listener is open.
  Sensor keys stay HMAC-SHA256 wrapped under the KEK; no Ed25519
  replacement is planned (see the dated note in ROADMAP.md).
- **Seven-day soak.** Seven days on one small box with seeded exposures,
  with measured resident memory, disk use, alert counts and false
  positives published in the repository.

## How to read this page

An empty or partial evidence column means the gate is open, even when the
code looks finished. The next section to fill is the one a release needs
first; today that is the soak, because the v0.1 exit criteria already name
it.

## Phase 0 progress, release 0.2.0, 2026-12-12

Dated note. Release 0.2.0 finished these pieces of the Phase 0 work:

- Sessions: 10-minute idle timeout for admins, 15 for users, 12 hours
  absolute; the session cookie is renamed over TLS (`app/auth.py`).
- Sign-in lockout after 10 failures in 15 minutes, per username and per
  non-loopback IP, with an admin unlock.
- Security response headers on every response, including a CSP nonce and
  HSTS over TLS (`app/main.py`).
- Native TLS 1.3 for the hub and the ingest app, with a local CA tool and
  sensor `ca_file` support.
- Secrets at rest: sensor keys, the CSRF server secret and user secrets
  wrapped with AES-256-GCM under a KEK outside the database
  (`app/keystore.py`, `scripts/keys.py`), plus sensor key rotation with a
  24-hour overlap.
- Tamper-evident audit log: a SHA-256 hash chain, SQLite triggers that
  refuse UPDATE and DELETE, the `/audit` page and
  `scripts/audit_verify.py`.
- Encrypted backups to a recipient key the hub cannot read
  (`scripts/backup.py --keygen`, `scripts/restore.py`).
- Supply chain: hash-pinned `requirements.lock.txt` files installed with
  `--require-hashes`, and the `security.yml` workflow.

Still open in this phase: TOTP, numbered migrations with a
`PRAGMA user_version`, lint and type check, and the 7-day soak.

## Lint, type check and numbered migrations, 2026-12-15

Dated note. These now run:

- Schema migrations. `app/schema.py` runs the numbered files in
  `app/migrations/` in order, each in one transaction with its
  `PRAGMA user_version` update. Migration 1 is the baseline: the 0.3.0
  schema, copied from tag `v0.3.0`. Migration 2 adds `fleet_artifacts`
  (fleet step 2). A database with `user_version` 0 and the hub tables (0.3.0
  or earlier) is adopted as version 1 with no row change. A database with a
  version newer than the code is refused with a message that names both
  versions, and the hub and the ingest app do not start. `db.init_schema()`
  calls the runner; the hub, the ingest app and every script that opens the
  hub database (`keys.py`, `run_alerts.py`, `run_integrations.py`,
  `run_watch.py`, `smoke.py`) go through it. The read-only tools
  (`export_sarif.py`, `audit_verify.py`) do not migrate but refuse a newer
  schema; `restore.py` reports the schema version and warns on a newer one.
  `scripts/migrate.py` is unchanged: it records `schema_user_version` in the
  bundle, and the hub migrates or refuses the database on its first start.
- Tests. `tests/test_schema_migrations.py` builds a 0.3.0 database from
  `tests/fixtures/schema-v0.3.0.sql`, puts a row in every table, migrates it
  and checks every row and the `user_version`. When the tag `v0.3.0` is in
  the checkout, a second test runs the 0.3.0 code itself to make the
  database. Other tests cover a new database, the newer-version refusal,
  the rollback of a failed migration and the hub and ingest refusal to start.
  Not tested: a failed migration inside the container image.
- Lint. The `lint` job in `.github/workflows/ci.yml` runs
  `ruff check app sensors sdk` (ruff 0.17.6) with ruff's default rules (E4,
  E7, E9, F) plus the S rules in `ruff.toml`. Line length and the other E
  rules are off on purpose.
- Type check. The same job runs mypy 2.4.1 on the modules listed in
  `pyproject.toml` under `[tool.mypy]`: `app/schema.py`, `app/db.py`,
  `app/platform_store.py`, `app/keystore.py`, `app/signing.py` and
  `app/egress.py`. More modules join the list as they pass.

Still open in this phase: TOTP, the hermetic CI run (no network, no
writable home), the 7-day soak, TLS as the default for remote sensors,
signed releases, upgrade tests from 0.2.x, and the external review.

## Agreed gates, 2026-12-15

The gate table at the top was rewritten on 2026-12-15: backup and restore
is done, TOTP is in flight on `feat/admin-auth`, the soak is in flight on
the soak hub, and signed releases, the 0.2.x upgrade test, the hermetic CI
run and the external review stay open. The release path, freeze and
release gate are recorded under "Decisions, 2026-12-15" above.

## Gate correction, 2026-12-16

Dated note. Supersedes the TOTP lines above:

- TOTP, recovery codes, the `auth.require_2fa` setting and scoped API
  tokens are merged in `v0.4.0rc1` (2026-12-15, commit `7044c97`).
  Evidence: `app/migrations/0006_admin_auth.sql`, `app/totp.py`,
  `app/mfa.py`, `app/api_tokens.py`, `tests/test_admin_auth.py`
  (passes 2026-12-16).
- `v0.4.0rc1` is tagged (2026-12-15) for the 7-day soak; `master` is 29
  commits ahead. The public release remains `v0.3.0`.
- The suite collects 1,492 tests (2026-12-16). `docs/index.md`,
  `docs/DEPLOYMENT-MODELS.md`, `README.md`, `docs/HARDWARE.md`,
  `docs/WHY.md`, `docs/PLATFORM.md`, `web/` and `tests/test_docs_claims.py`
  were corrected on the same date. Status drift remains a gate task, not
  a code feature.
