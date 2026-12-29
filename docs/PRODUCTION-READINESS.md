# Production readiness

Status: Phase 0 closeout, 2026-12-16. An internal production-path review of this
repository set the gates below. This page records each gate and its status.
A gate is done only when the repository proves it with a test, a command
output or a published measurement. Nothing on this page is a promise.

| Gate | Why it blocks production | Status | Evidence in this repository |
|---|---|---|---|
| Hermetic tests | A test that reads the host's files or network fails on a clean machine and hides real breaks | Done (2026-12-16) | The `ci.yml` test job runs in an unprivileged user, mount and network namespace with only loopback up, a read-only bind mount for `HOME`, and no pytest cache (`-p no:cacheprovider`). The scanner uses `tests/fixtures/nmap-services`. `security.yml` runs pip-audit, ruff bandit rules and gitleaks; the `lint` job runs ruff and mypy. Full local run under the same terms on 2026-12-16: 1509 passed, 4 skipped, 0 failed, exit 0. |
| Schema migrations | A pack upgrade must not lose evidence | Done (2026-12-16) | Numbered, forward-only files in `app/migrations/`, run by `app/schema.py`; `PRAGMA user_version` holds the last applied number. `tests/test_schema_migrations.py` upgrades 0.2.0 and 0.3.0 databases with a row in every table (`tests/fixtures/schema-v0.2.0.sql`, `schema-v0.3.0.sql`) and checks that every row survives. Optional tests run the 0.2.0 and 0.3.0 code from the tags to make the database. |
| TOTP, TLS and sensor key protection | The hub holds the site map and every sensor key | Done (2026-12-16) | TLS is native since 0.2.0 (`app/tls.py`, `scripts/photophore_ca.py`) and sensor keys are wrapped under a KEK since 0.2.0 (`app/keystore.py`). Cert expiry and missing CA raise a `hub.tls` finding (`app/certcheck.py`, `tests/test_certcheck.py`). TOTP, recovery codes, `auth.require_2fa` and scoped API tokens are merged in `v0.4.0rc1` (`app/migrations/0006_admin_auth.sql`, `app/mfa.py`, `app/totp.py`, `app/api_tokens.py`, `tests/test_admin_auth.py`). Both installers generate a local CA and certificate, write `PHOTOPHORE_TLS_CERT`, `PHOTOPHORE_TLS_KEY` and `PHOTOPHORE_HTTPS=1`, and start the hub and ingest with TLS 1.3. `scripts/run_ingest.py` refuses plain HTTP on a non-loopback bind unless `PHOTOPHORE_INGEST_ALLOW_PLAINTEXT=1` is set. Sensors and the SDK refuse `http://` to a non-loopback hub (`tests/test_tls.py`, `tests/test_sdk.py`). A scratch TLS hub and ingest passed login with the `__Host-` secure cookie, 20 pages, signed event push and case creation on 2026-12-16. There is no OIDC. |
| Backup and restore test | A backup that cannot be restored loses the evidence | Done (2026-12-15; release test and local drill 2026-12-16) | `tests/test_backup.py` and `tests/test_backup_enc.py` run in `ci.yml`; `scripts/restore.py` checks integrity before it renames the result. `tests/test_schema_migrations.py::test_release_backup_restore_and_upgrade_keeps_every_row` backs up and restores 0.2.0 and 0.3.0 databases through the CLI scripts and migrates them. Local encrypted drill 2026-12-16: 2 audit rows before and after restore, integrity `ok`, schema version 6, KEM X25519+ML-KEM-768. An LXC appliance drill is still to be recorded. |
| Seven-day soak | A clean seven-day run is the v0.1 exit criterion | Done for 0.4.0rc1 (2026-12-22) | Passed 7 of 7 days. Numbers are in the 2026-12-22 note below. The soak ran `0.4.0rc1`, not a later build. |
| Alert rate on a real network | People turn off a tool that alerts all day | Open | After learning, a home LAN in production mode averages 1 or fewer alerts per day that are not never-normal (decision 2026-12-15). `scripts/preview_production.py` on the hub event log gave 8.78 per day on 2026-12-29 for master `1a35409` and 7.12 after the noise fixes; see the dated note below. The seeded soak cannot prove this gate. |
| Signed releases | An unsigned image or binary can be replaced before install | Done (2026-12-23, from 0.4.0) | `.github/workflows/release.yml` builds the image from the tag, signs its digest with cosign through the workflow's identity, verifies the signature, attests the image and the release files, and starts the image once. [Verify a release](VERIFY.md) has the commands. Images up to 0.3.0 and the 0.4.0 release candidates are unsigned. |
| Windows and macOS code signing | Unsigned agent binaries cannot be trusted to install | In progress (2026-12-16) | Microsoft is validating our organization identity for Azure Artifact Signing in the portal. The Artifact Signing account exists and has no certificate profiles yet. Apple Developer Program enrolment is next. Windows and macOS agents ship signed only. |
| Upgrade and restore test from every release | An upgrade from the shipped release must keep every row | Done (2026-12-16) | `tests/test_schema_migrations.py` covers fixtures from 0.2.0 and 0.3.0, tag-built databases from both releases, and a backup/restore/upgrade pass through `scripts/backup.py` and `scripts/restore.py` for both. The 0.4.0rc1 schema is the latest migration set; the local restore drill is recorded above. |
| Ruff and mypy | Lint and type errors hide real breaks | Done (2026-12-15, PR #50) | `ci.yml` `lint` job: `ruff check app sensors sdk` and `mypy` on the module list in `pyproject.toml`. |
| External security review | A 1.0 claim needs a reviewer who is not the author | Open | Decision 2026-12-15: 1.0 waits for an independent external review, booked after v0.4 soaks clean. |

## Decision, 2026-12-23: 0.4.0 is released with the alert-rate gate open

Dated note. The operator released 0.4.0 before this gate closed. It stays
open, and this page does not count it as passed:

- **Alert rate.** The last measurement is 3.2 alerts per day against a goal of
  1, after 3 days of learning. A new hub starts in learning mode for 14 days,
  where most alerts stay in the inbox and are not sent. The preview runs again
  on 2026-12-29 or later.

The build was not soaked either: the 7-day soak ran `0.4.0rc1`. An earlier
hub was updated in place to `0.4.0rc3` on 2026-12-23 with no change in its 50
open findings.

## Decisions, 2026-12-15

- Feature freeze after the 2026-12-15 branches until the Phase 0 gates close:
  TOTP, TLS default for remote sensors, signed releases, upgrade and
  restore test, a passed 7-day soak. The endpoint agent and the browser
  extension stay design only until then.
- Release path: run the build on our own hub, tag `v0.4.0rc1`, soak it for
  7 days, and update public claims only after that soak passes.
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
  the encrypted-at-rest keys; TOTP shipped in `v0.4.0rc1`; both installers
  enable TLS 1.3 with `PHOTOPHORE_HTTPS=1` by default on 2026-12-16.
  Sensor keys stay HMAC-SHA256 wrapped under the KEK; no Ed25519
  replacement is planned (see the dated note in ROADMAP.md).
- **Seven-day soak.** Seven days on one small box with seeded exposures,
  with measured resident memory, disk use, alert counts and false
  positives published in the repository.

## How to read this page

An empty or partial evidence column means the gate is open, even when the
code looks finished. The next section to fill is the one a release needs
first; today that is the alert rate on a real network.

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
- The suite collects 1,513 tests (2026-12-16). `docs/index.md`,
  `docs/DEPLOYMENT-MODELS.md`, `README.md`, `docs/HARDWARE.md`,
  `docs/WHY.md`, `docs/PLATFORM.md`, `web/` and `tests/test_docs_claims.py`
  were corrected on the same date. Status drift remains a gate task, not
  a code feature.

## Phase 0 closeout, 2026-12-16

Dated note. This closes the engineering gates above except the required
7-day soak and the external review.

- Hermetic tests: `ci.yml` runs the suite in an unprivileged user, mount
  and network namespace with loopback only, a read-only `HOME` bind mount
  and no pytest cache. Full local run under those terms on 2026-12-16:
  1509 passed, 4 skipped, 0 failed, exit 0 (138.45 s).
- Schema and upgrades: fixtures and tests cover 0.2.0 and 0.3.0, plus
  tag-built databases. Release backup, restore and upgrade pass for both
  through the CLI scripts.
- TLS, TOTP and keys: installers generate the local CA and certificate and
  enable TLS 1.3 with `PHOTOPHORE_HTTPS=1`; remote plain HTTP bind is
  refused by the ingest app, sensors and SDK unless explicitly opted out.
  A scratch TLS hub and ingest passed login, 20 pages, signed push and a
  case create on 2026-12-16.
- Backup and restore: release-level test added; local encrypted drill
  restored 2 audit rows with integrity `ok` and schema version 6.
- Signed releases: `publish-image.sh` signs the digest by default;
  `release-sign.sh` signs and verifies checksums, tag and image digest.
  Tests pass. The actual v0.4.0 image and tag signing happen at release,
  after the soak.
- Product use check: scratch hub and ingest with the installer TLS layout,
  secure session cookie, page sweep, signed ingest, finding actions and
  case note/state actions passed on 2026-12-16.
- Still open: the 7-day soak of `v0.4.0rc1` (in flight), the independent
  external security review booked after a clean soak, the release-time
  signing step, the Microsoft Azure Artifact Signing identity validation
  and Apple Developer Program enrolment for signed Windows and macOS
  agents, and a recorded restore drill in the LXC appliance.
- Phase 1 order of work is in [ROADMAP.md](ROADMAP.md).

## The alert-rate gate needs real events, 2026-12-21

Dated note. The release gate says that a home LAN in production mode averages 1
or fewer alerts per day that are not never-normal. The seeded soak passed it
with 0 alerts on days 2 to 6. That number does not prove the gate: the soak
network never restarts a process, edits a file or renews an address, and those
are what raised alerts.

A replay of the event log of a real network (21,150 events, 2026-12-15 to
2026-12-22) with `scripts/preview_production.py`'s method, learning until
2026-12-18T15:20Z:

| Build | Production alerts in 3.4 days | Open findings |
|---|---|---|
| `master` at `a0bedf2` | 263 | 573 |
| with the 2026-12-21 fixes | 11 | 144 |

The gate is still open. 11 alerts in 3.4 days is about 3 per day, after 3 days
of learning. The gate is defined after a full learning period of 14 days, which
the log does not hold yet. Run the preview again on 2026-12-29 or later.

From now on a release needs both: the seeded soak, which shows that nothing
planted is missed, and a passed preview on a real log, which shows that people
can live with the result.

## Seven-day soak of 0.4.0rc1, 2026-12-16 to 2026-12-22

Dated note. The soak passed. The hub ran in production mode on a Debian 13 LXC
with 2 cores and a 2 GB limit, 3 sensors, 1 integration and 6 seeded exposures.
`scripts/soak_day.py` wrote one record per day.

| Day | Seeded found | False high | Alerts in 24 h | Events in 24 h | Hub and ingest memory | Database |
|---|---|---|---|---|---|---|
| 1 | 6 of 6 | 0 | 225 | 518 | 136.6 MB | 5.5 MB |
| 2 | 6 of 6 | 0 | 0 | 294 | 136.2 MB | 6.1 MB |
| 3 | 6 of 6 | 0 | 0 | 294 | 136.2 MB | 6.5 MB |
| 4 | 6 of 6 | 0 | 0 | 294 | 133.1 MB | 6.9 MB |
| 5 | 6 of 6 | 0 | 0 | 293 | 142.5 MB | 7.2 MB |
| 6 | 6 of 6 | 0 | 0 | 295 | 130.4 MB | 7.5 MB |
| 7 | 6 of 6 | 0 | 0 | 293 | 130.5 MB | 7.7 MB |

- **Day 1:** 217 of the alerts are advisory matches from the first ExploitGraph
  run on the seeded services, raised within 2 seconds.
- **Day 5:** the memory figure includes 10.8 MB for the alert job, which ran
  during the measurement.
- **What it does not show:** nothing on the soak network changes, so 0 alerts
  says nothing about daily use. Load was about 300 events per day.
- **Which build:** the soak ran `0.4.0rc1`. `0.4.0rc2` and later have changes
  to findings, learning, the scanner and the host sensor, and have not been
  soaked.

## Alert-rate preview on a real event log, 2026-12-29

Dated note. `scripts/preview_production.py` replayed a read-only copy of the
CT 117 hub database (31,195 events, 2026-12-15T15:19Z to 2026-12-29T16:15Z,
default 70% learning split 2026-12-25T11:10Z, 4.21 production days).

| Build | Production alerts | Other alerts per day | Gate 1.0 |
|---|---:|---:|---|
| `master` 1a35409 | 37 | 8.78 | fail |
| branch `fix/alert-rate-noise-20261229` | 30 | 7.12 | fail |

The branch removes 7 product-bug alerts:

- one duplicate alert for a single agent config change (event alert plus
  new-finding alert);
- one `Version changed ... before to lighttpd` alert when the baseline had no
  version for the port yet;
- four `tcpwrapped` alerts: nmap's `tcpwrapped` is not a service;
- one new-service alert for a new service label (`http-proxy`) on an
  already-known port.

The 37 alerts classify as 7 product bugs fixed above, 15 one-time host-sensor
unit-walk rollout alerts (symlinked user units first watched on
2026-12-26T23:12Z; the sensor scope now records the rule change and
rebaselines such units on upgrade), and 15 real or one-time new events: new
host 10.0.0.134, new services on 10.0.0.35 and 10.0.0.203, first embedding
model calls with its llama-server process and listener, the lsw-apply
automation finding and process, opendeck and padstack units plus the padstack
AGENTS.md change, tailscaled 8768 listeners and rpc.statd listeners after a
reboot.

The gate stays open. 30 alerts over 4.21 days is 7.12 per day. Excluding the
15 rollout units leaves 15 alerts (3.56 per day) from real new devices,
services, model calls and listeners. A 14-day split matching the configured
learning period puts the rollout in learning but leaves 0.04 production days
(0 alerts), too short to measure. Run the preview again after a full 14-day
learning baseline with several days of production events, or review and
accept the real new events and the one-time rollout.
