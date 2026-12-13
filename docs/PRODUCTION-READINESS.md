# Production readiness

Status: Phase 0, 2026-12-12. An internal production-path review of this
repository set the gates below. This page records each gate and its status.
A gate is done only when the repository proves it with a test, a command
output or a published measurement. Nothing on this page is a promise.

| Gate | Why it blocks production | Status | Evidence in this repository |
|---|---|---|---|
| Hermetic tests | A test that reads the host's files or network fails on a clean machine and hides real breaks | Not done | The scanner no longer reads the host's `/usr/share/nmap/nmap-services`: a checked-in table in `tests/fixtures/nmap-services` replaced it on 2026-12-12, and `tests/test_scanner_native.py` passes with `/usr/share/nmap` empty. The `security.yml` workflow added 2026-12-12 runs pip-audit on the lock, ruff bandit rules on `app/` and `sensors/`, and gitleaks over the full history. Lint and type check are still open. |
| Schema migrations | A pack upgrade must not lose evidence | Not done | `app/db.py` creates tables with `CREATE TABLE IF NOT EXISTS`. The database keeps no `PRAGMA user_version` and the repository has no numbered migration files. |
| TOTP, TLS and sensor key protection | The hub holds the site map and every sensor key | Not done | TLS is native since 0.2.0: `PHOTOPHORE_TLS_CERT` and `PHOTOPHORE_TLS_KEY` serve TLS 1.3 only on the hub and the ingest app, with `scripts/photophore_ca.py` as the local CA tool. Sensor keys are wrapped at rest under a KEK since 0.2.0 (`app/keystore.py`). There is still no TOTP and no OIDC. See the dated note below. |
| Seven-day soak | A clean seven-day run is the v0.1 exit criterion | Not done | [BLUEPRINT.md](BLUEPRINT.md) records the soak as not run. The repository holds no soak log or published number. |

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
  the encrypted-at-rest keys; TOTP and a default-on TLS listener are open.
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
