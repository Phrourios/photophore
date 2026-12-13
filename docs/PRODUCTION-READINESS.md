# Production readiness

Status: Phase 0, 2026-12-12. An internal production-path review of this
repository set the gates below. This page records each gate and its status.
A gate is done only when the repository proves it with a test, a command
output or a published measurement. Nothing on this page is a promise.

| Gate | Why it blocks production | Status | Evidence in this repository |
|---|---|---|---|
| Hermetic tests | A test that reads the host's files or network fails on a clean machine and hides real breaks | Not done | The scanner no longer reads the host's `/usr/share/nmap/nmap-services`: a checked-in table in `tests/fixtures/nmap-services` replaced it on 2026-12-12, and `tests/test_scanner_native.py` passes with `/usr/share/nmap` empty. The rest of the gate, lint, type check, SAST and dependency audit, is open. |
| Schema migrations | A pack upgrade must not lose evidence | Not done | `app/db.py` creates tables with `CREATE TABLE IF NOT EXISTS`. The database keeps no `PRAGMA user_version` and the repository has no numbered migration files. |
| TOTP, TLS and sensor key protection | The hub holds the site map and every sensor key | Not done | Auth is a local username and password with an admin flag. There is no TOTP and no OIDC. TLS comes from an outside proxy such as Tailscale serve. `sensor_keys.key` stores the sensor HMAC key in plaintext SQLite. |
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
  encrypted at rest or replaced by Ed25519 so the hub holds public keys
  only.
- **Seven-day soak.** Seven days on one small box with seeded exposures,
  with measured resident memory, disk use, alert counts and false
  positives published in the repository.

## How to read this page

An empty or partial evidence column means the gate is open, even when the
code looks finished. The next section to fill is the one a release needs
first; today that is the soak, because the v0.1 exit criteria already name
it.
