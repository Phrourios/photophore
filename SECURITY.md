# Security policy

Photophore holds private data (drops, watch lists, API keys) and reads
input from the network on purpose (the ingest app and the honeypot).
A flaw in Photophore can expose a household. Please report problems
privately.

## Supported versions

The latest minor release gets fixes. Updated 2026-12-15: 0.3.0 shipped on
2026-12-14, so 0.3.x is the supported line.

| Version | Supported |
|---|---|
| `0.3.x` | Yes |
| `0.2.x` | Security fixes only, until 2027-03-31 (proposed date, pending operator confirmation) |
| `main` | Yes |
| `0.1.x` and older | No |

## Report a vulnerability

Use GitHub private vulnerability reporting: open the repository's Security
tab and choose "Report a vulnerability". Do not open a public issue, pull
request or discussion.

If you cannot use GitHub, email
[security@phrourios.com](mailto:security@phrourios.com) with "Photophore
security" in the subject. Phrourios Security, the project's steward,
handles these reports.

Include:

- The affected component (hub, ingest app, scanner, a privacy module) and
  the commit or version.
- Steps to reproduce, or a proof of concept that uses harmless data.
- The impact you expect (for example account takeover, data read across
  users, a forged sensor event, a scanner that probes outside its scope).

## What happens next

| Step | Target |
|---|---|
| Acknowledge the report | 3 business days |
| First assessment and severity | 10 business days |
| Fix or mitigation plan | 90 days, shorter for critical issues |
| Public advisory | After a fix ships, or at 90 days by agreement |

Reporters are credited in the advisory unless they ask not to be.

## Scope

In scope:

- All code in this repository: the hub, the ingest app, the sensors, the
  browser code under `static/`, `Containerfile` and `compose.yaml`.
- Breaks of the rules in `docs/DESIGN.md` and `docs/PLATFORM.md`, for
  example an outbound call that skips the egress ledger, a user who reads
  another user's rows, a hub that binds a public address, or a sensor that
  acts on a target outside its scope file.

Out of scope:

- An instance that the operator exposed to the internet against the
  deploy docs.
- Attacks that need control of the host that runs Photophore.
- Findings in third-party services the instance calls (Have I Been Pwned,
  DNS resolvers). Report those to the service.

## Transport encryption

TLS is the normal path for remote sensors. Plain HTTP is for the same host
only (loopback). The decision on 2026-12-15 sets TLS as the default for
remote ingest; that default is a Phase 0 gate and the installers do not
set it yet, so set it by hand as below for any sensor on another host.

TLS is off by default in the installers. When the operator sets
`PHOTOPHORE_TLS_CERT` and `PHOTOPHORE_TLS_KEY`, the ingest app and the hub
serve TLS 1.3 only and a TLS 1.2 client is refused.

- The certificate comes from `scripts/photophore_ca.py`: a local ECDSA P-384
  CA and P-384 server certificates with hostname and IP SANs, 397 days at
  most. Keys are mode 0600.
- Sensors with an `https://` hub URL verify the certificate chain and the
  hostname against `sensor.ca_file`. A wrong CA or a wrong hostname fails the
  push.
- A sensor refuses `http://` to a non-loopback hub unless
  `sensor.allow_plaintext = true` is set, and logs a warning when it does.
- The per-batch HMAC is unchanged and stays the authentication layer. TLS is
  encryption and server authentication under it.

Post-quantum status, as measured on 2026-12-12 on Python 3.14.8 with OpenSSL
3.6.5: `openssl s_client` negotiated the hybrid group `X25519MLKEM768`.
The certificate signature is classical ECDSA P-384. Python 3.14 does not
expose the negotiated group to the server, so the server logs the protocol
and cipher, not the group.

Not covered: mutual TLS, client certificates, certificate revocation, and a
rekey or expiry alarm. Since 2026-12-15 the hub does raise a `hub.tls`
finding when its TLS certificate is expired or within 30 days of expiry,
and a finding when `ca.crt.pem` is missing beside the certificate
(`app/certcheck.py`). The per-batch HMAC key is stored by the hub, wrapped
under the KEK (see "Key wrapping and rotation", added 2026-12-12). No
independent review or benchmark of this path exists yet.

## Security response headers

Added in 0.2.0. Every hub response carries, from `app/main.py`:

- Content-Security-Policy with a per-request script nonce: `default-src
  'self'`, `script-src 'self' 'nonce-...'`, `object-src 'none'`,
  `base-uri 'none'`, `frame-ancestors 'none'`, `form-action 'self'`,
  `worker-src 'self'` and `manifest-src 'self'`. `connect-src` is `'self'`
  plus the browser egress hosts the UI announces (the HIBP prefix lookup).
- `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy: camera=(), microphone=(), geolocation=()` and
  `Cross-Origin-Opener-Policy: same-origin`.
- Strict-Transport-Security over TLS only, max-age one year.

## Sessions, lockout and passwords

Added in 0.2.0. Numbers live in `app/config.py`.

- Admin sessions end after 10 idle minutes, user sessions after 15. Every
  session ends 12 hours after it starts. Sessions store only a SHA-256
  hash of the token.
- Over TLS the session cookie is renamed to `__Host-photophore_session`
  and gets the `Secure` flag, so users sign in once more after the upgrade.
  The cookie stays HttpOnly with SameSite=Lax.
- Sign-in lockout: 10 failures in 15 minutes lock a username. Non-loopback
  clients also get a per-IP limit, because behind tailscale serve every
  client arrives from loopback and a per-IP lock there would lock out the
  admin too. Admins can unlock an account; unlocking clears the account's
  failure rows and the rows from its client IPs.
- New and changed passwords need at least 15 characters. Existing
  passwords still work. Hashes are bcrypt at cost 12.

## Key wrapping and rotation

Added 2026-12-12. NIST SC-12, SC-28, IA-5(2). The hub stores three kinds of
secret: sensor HMAC keys (`sensor_keys.key`), the CSRF server secret
(`settings.server_secret`) and per-user secrets (`user_secrets.value`, the
HIBP API key). A copied database alone cannot forge a sensor or a CSRF token
any more: each value is wrapped under a key-encryption key (KEK) that never
sits in the database.

- **The KEK.** 32 random bytes in a file outside the database, mode 0600.
  Path resolution: `$CREDENTIALS_DIRECTORY/photophore.kek` (systemd-creds),
  then `$PHOTOPHORE_KEK_FILE`, then `~/.config/photophore/hub.kek`. The hub
  creates the file on first start and refuses to start when its mode lets
  group or other in, when it holds the wrong number of bytes, or when it is
  missing while the database holds wrapped values. An appliance sets
  `PHOTOPHORE_KEK_FILE=/etc/photophore/hub.kek` (docs/DEPLOY.md).
- **The wrap.** AES-256-GCM from the `cryptography` library; `app/keystore.py`
  owns every AES call. Stored form: `v1:<nonce b64>:<ciphertext b64>`. The
  wrap binds the value to its purpose and row with GCM associated data, for
  example `sensor_key:4` or `user_secret:2:hibp_api_key`, so a wrapped value
  copied to another row or opened with another KEK fails.
- **Migration.** At startup the hub wraps every plaintext value in one
  transaction (`app/platform_store.py`, `migrate_wrapped`). Reads accept only
  wrapped values afterwards. No code path logs or prints a key.
- **Rotation with overlap.** The Sensors page has a rotate action for admins.
  It makes a new key, shows it once, and keeps the old key valid for 24 hours
  (`ROTATE_OVERLAP_SECONDS` in `app/platform_store.py`). Ingest verification
  tries the current key and then any unexpired retired key. The replay and
  timestamp checks are unchanged.
- **The CLI.** `scripts/keys.py status` counts wrapped and plaintext values
  without printing keys. `scripts/keys.py rewrap OLD NEW` moves every value
  to a new KEK file in one transaction, for a KEK leak or a host move.

Not covered: no TPM and no HSM binding (systemd-creds is the strongest
binding available today). The wrap protects the database file only while the
KEK file stays secret: an attacker who reads both files can open every value.
Backups do not contain the KEK; see "Encrypted backups" below.

## Encrypted backups

Added in 0.2.0. `scripts/backup.py` makes a consistent SQLite copy, checks
it with `PRAGMA integrity_check`, and encrypts it when a recipient key is
set with `PHOTOPHORE_BACKUP_RECIPIENT` or `--recipient`. Generate the pair
with `scripts/backup.py --keygen DIR`; keep `recipient.key` off the hub.

The scheme is hybrid X25519 plus ML-KEM-768 key agreement, HKDF-SHA-384 for
the file key, then AES-256-GCM in 1 MiB chunks. The chunk index and a final
flag are authenticated with each chunk, so a flipped byte, a truncated file
or a reordered chunk fails to decrypt. The hub writes backups but cannot
read them back. `scripts/restore.py` restores with the private key and runs
`PRAGMA integrity_check` before it renames the result into place.

A backup without its KEK opens but holds no readable secret: every sensor
then needs a new key. Back up the KEK file apart from the database, in your
own encrypted store. Full commands and the monthly restore drill are in
docs/STORAGE.md.

## Safe harbor

Good-faith research that follows this policy, avoids privacy violations and
data destruction, and does not touch systems you do not own or have
permission to test, is welcome. The project will not pursue action against
it.

## Audit log

The hub keeps a tamper-evident log of admin and account actions
(NIST AU-2, AU-9, AU-10) in the `audit_log` table.

What is recorded: sign-in success and failure, account lockout and admin
unlock, logout, password change, user created, first-run setup, sensor
created, sensor key revoked and sensor key rotated, finding suppressed,
resolved, reopened or unsuppressed, retention changes, integration settings
saved, and user-started integration runs. Each row holds a UTC timestamp, the actor,
the action, the target, a capped JSON detail field, and the client IP.

Integrity:

- Every row stores a SHA-256 hash over a canonical JSON encoding of its own
  fields plus the previous row's hash. The first row chains onto 64 zeros.
  Editing or removing a row breaks every hash after it.
- SQLite triggers refuse `UPDATE` and `DELETE` on the table. The
  application only inserts, through `app/audit.py:record()`.
- `python3 scripts/audit_verify.py` re-walks the chain and prints the row
  count and the last hash. Exit 0 means intact, 1 broken, 2 a usage error.
- Admins read the newest 200 rows at `/audit`, with the chain state and the
  last hash. The chain check runs each time the `/audit` page loads.

Secrets never enter the log: callers pass names, counts and states only,
and `record()` masks detail values under keys named password, token, key,
secret, api_key, apikey, pass or pw at any depth, in dicts and in lists
(recursive since 2026-12-15).

Not done yet: the signed daily checkpoint and the syslog export that the
hardening plan lists for this area. The chain detects edits, but a
checkpoint signed with a key the hub does not hold is what protects the
last row after a full database replace.
