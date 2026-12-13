# Photophore design

Photophore is a self-hosted privacy suite for everyday people. One instance per
household or person. It answers five questions about you:

| Module | Question | Where it runs |
|---|---|---|
| Scorecard | How visible are you? | browser + server |
| Sanitize | What are you about to leak? | browser only |
| Drop | How do you share without being watched? | browser + server |
| Optout | How do you get your data back? | browser + tracking |
| Watch | Is your exposure growing? | server |

## Privacy invariants

These are rules, not features. A change that breaks one needs a design note
here first.

1. **Your data stays in the instance.** The only outbound network calls the
   hub makes go through `app/egress.py`, which logs every call to the
   network ledger before it leaves. The ledger is shown to the user in the
   UI. Sensors make no hub calls: they push signed events to the ingest app.
2. **Client-side wherever possible.** Sanitization runs in the browser: files
   never upload. Drop encryption keys never reach the server. The password
   breach check hashes in the browser and sends only a 5-character SHA-1
   prefix (HIBP k-anonymity), so no server ever sees a password.
3. **Browser egress is enumerated, not hidden.** Where a check must call an
   outside service from the browser, the page lists the destination and the
   purpose before the call happens. There are no other browser calls; there is
   no telemetry, no analytics, no third-party CDN, no external fonts. All
   assets are served from `/static`.
4. **Per-user isolation.** Every table carries `user_id`. Queries filter by it.
   One user can never read another user's rows. Exception: platform tables
   (sensors, events, scan ledger) are household data with `site_id`, admin
   only. See `docs/PLATFORM.md`.
5. **Loopback bind, tailnet exposure.** The server binds 127.0.0.1. Access is
   through `tailscale serve` only. No public bind, ever. The ingest app is a
   separate process with its own bind rule, described in `docs/PLATFORM.md`.
6. **Secrets at rest.** Drop ciphertext sits in `data/drops/` with mode 600.
   Session tokens are stored hashed. Passwords are bcrypt. Sensor keys, the
   CSRF server secret and per-user secrets are wrapped with AES-256-GCM
   under a key-encryption key outside the database (`app/keystore.py`).

## What Photophore does not protect against

- A compromised machine or a compromised instance host.
- Traffic metadata: who you are and when you connect is visible to the network
  path to the instance.
- Data brokers' own claims. Opt-out status is what the user records; the app
  does not silently re-verify unless listing checks are enabled (ledgered).
- HIBP learns that an instance (or browser) asked about a hash prefix. Only
  the prefix leaves; the k-anonymity design means the suffix is never sent.

## Stack

- FastAPI + Jinja2 templates + vanilla JavaScript. No build step, no npm
  dependencies at runtime.
- SQLite (stdlib `sqlite3`, WAL mode) at `data/photophore.db`.
- Drop blobs on disk at `data/drops/<uuid>.bin`, never in the database.
- Python 3.12+, project venv at `.venv`.
- Libraries: fastapi, uvicorn, jinja2, httpx, bcrypt, cryptography,
  python-multipart.

## Data model

All tables except `settings` carry `user_id`.

- `users(id, username, pw_hash, is_admin, created_at)`
- `sessions(id, user_id, token_hash, created_at, expires_at, ua)`
- `ledger(id, user_id, ts, host, purpose, method, url, bytes_out, bytes_in, status, note)`
- `audits(id, user_id, ts, score)`
- `audit_checks(id, audit_id, name, status, detail)`. Status: pass, warn, fail, skipped
- `drops(id, user_id, name, mime, size, blob_uuid, mode, kdf_salt, kdf_iters, created_at, expires_at, max_downloads, downloads)`.
  Mode is `key` or `password`. There is no stored key and no password
  verifier: for key links the key travels in the URL fragment and never
  reaches the server; for password links the AES-GCM auth tag is the
  verifier, so a wrong password simply fails decryption.
- `drop_blobs(id, drop_id)` maps to `data/drops/<uuid>.bin`; the file name is
  the uuid, stored here
- `drop_links(id, drop_id, token_hash, expires_at, max_uses, uses)`
- `optouts(id, user_id, broker_key, status, letter, created_at, updated_at)`.
  Status: todo, sent, confirmed, declined
- `watch_targets(id, user_id, kind, value, label, created_at)`. Kind: email,
  username, domain. `value` is stored in the clear because the watch run needs
  it to query breach services; the table lives in the instance database.
- `watch_runs(id, user_id, ts, source, found)`
- `watch_events(id, target_id, run_id, ts, source, detail)`
- `settings(key, value)`. Instance-level: `hibp_api_key` (optional, per user
  it is stored in `user_secrets`), `allow_register`, `first_run_done`
- `user_secrets(user_id, name, value)`. Holds per-user API keys (HIBP). Mode of
  storage is the instance database, wrapped under the KEK; documented, not
  hidden.

## Auth

- bcrypt password hashes (cost 12). New and changed passwords need at least
  15 characters.
- Session: 32 random bytes in an HttpOnly, SameSite=Lax cookie; only the
  SHA-256 hash is stored. Admin sessions end after 10 idle minutes, user
  sessions after 15, and every session ends after 12 hours. Over TLS the
  cookie is renamed to `__Host-photophore_session` and gets the `Secure`
  flag.
- Sign-in lockout: 10 failures in 15 minutes lock a username, plus a per-IP
  limit for non-loopback clients. Admins can unlock an account.
- CSRF: every state-changing POST carries a per-session token checked by the
  server. SameSite=Lax is the first layer, the token the second. The server
  secret behind the token is wrapped under the KEK.
- Registration is off by default (`allow_register=false`). First run creates
  the admin account through the `/setup` page, which asks for the one-time
  setup token the hub prints to its log.

## Egress policy

`app/egress.py` exposes one function, `fetch(user_id, host, purpose, ...)`:

- refuses any host not on the allowlist in `config.py`;
- forces https;
- writes a ledger row before the request and updates it after (status, bytes,
  note);
- 20-second timeout, no redirects beyond the same host.

Modules must not import httpx directly. A test greps the tree for `httpx`
imports outside `egress.py` and fails the build if any appear.

Browser egress is allowed only for:

- `api.pwnedpasswords.com`: the 5-char prefix range check (scorecard).
  The page announces this call before making it.

## Module contracts

### Scorecard

Checks, in order of cost:

1. Password breach (browser): user types passwords; the browser SHA-1s each,
   sends the first 5 chars to HIBP, compares suffixes. Result: count of
   breaches per password, masked.
2. Password strength (browser, local): length, classes, repetition. Not
   zxcvbn; a small estimator, documented as such.
3. WebRTC local-IP exposure (browser, local): enumerate ICE candidates, warn
   if local addresses are exposed to the page context.
4. Fingerprint surface (browser, local): canvas hash, screen, UA, plugin list,
   font probe. Report entropy class, not a number nobody can verify.
5. Email breach (server, ledgered, needs the user's HIBP API key): skipped
   with a clear "skipped" status when no key is set.
6. Domain posture (server, ledgered DNS): if the user added a domain, check
   SPF and DMARC records. Missing DMARC is a warn.

Score: each check contributes; skipped checks lower the ceiling, they are not
pass. The dashboard stores the latest audit and its per-check detail.

### Sanitize

Browser only, no upload, ever.

- JPEG: parse markers, drop APP1/EXIF, APP13, XMP and IPTC segments, keep
  everything else byte-identical.
- PNG: drop `eXIf`, `tEXt`, `zTXt`, `iTXt` chunks; keep IDAT intact.
- Other formats: canvas re-encode fallback, labelled as lossy.
- Redaction: canvas overlay, drag rectangles, fill solid, export PNG.
- Output is always a new file; the original is never modified.

### Drop

Zero-knowledge file sharing.

- Upload: browser encrypts the file with AES-256-GCM under a random 256-bit
  key. Two link modes:
  - **Key link** (default): the key travels in the URL fragment
    (`/drop/<token>#<key>`), which browsers never send to a server. The
    server stores ciphertext only and never sees the key.
  - **Password link**: PBKDF2-SHA256 (600,000 iterations for new drops; old
    drops keep their stored count; random salt stored with the drop) derives
    the key from the password on both ends. No
    verifier is stored: the AES-GCM auth tag proves the password, so weak
    passwords are guessable offline only by whoever holds the ciphertext,
    which is the same exposure any encrypted archive has. Strong passwords
    recommended.
- Server stores ciphertext at `data/drops/<uuid>.bin`, mode 600.
- Link: 256-bit random token, stored hashed; optional expiry and download cap.
- Download: any holder of the link URL fetches ciphertext; the browser
  decrypts and offers the file. The server never serves plaintext.

### Optout

- A broker table in code (`optout_brokers.py`): key, name, opt-out URL,
  method notes. Start with the common US people-search brokers.
- Per broker: status (todo, sent, confirmed, declined), generated letter with
  the user's opt-out details, last-updated timestamp, reminder list.
- No automated requests to brokers in v1. Verification fetches (does my name
  still appear on the broker site?) are a later option and would be ledgered.

### Watch

- Targets: emails, usernames, domains the user marks.
- Run: manual button in v1, documented cron for scheduling.
- Sources:
  - HIBP breached-account API for emails, using the user's own API key
    (ledgered). Skipped when no key is set.
  - DNS diff for domains: MX and TXT changes between runs (ledgered DNS).
- Events are stored and shown on the watch page.

## Deployment

- `scripts/run.sh`: activates the venv, runs uvicorn on 127.0.0.1:8420.
- Tailnet access: `tailscale serve` proxying the loopback port (tailnet only).
- Containers: `Containerfile` and `compose.yaml` run the hub and the ingest
  app as a non-root user with host networking, so the hub keeps its
  127.0.0.1 bind and the ingest app sees real sensor addresses (its source
  allow list depends on them). Data lives in the `photophore-data` volume.
- Optional Tor onion service: documented in `docs/ONION.md`, not enabled
  without operator sign-off.
- Data directory `data/` is gitignored. `scripts/backup.py` makes a
  consistent, checked copy of the database and encrypts it when
  `PHOTOPHORE_BACKUP_RECIPIENT` is set; `scripts/restore.py` reads it back
  with the recipient key. Back up the KEK file apart from the database.
  Commands and the restore drill are in `docs/STORAGE.md`.

## Testing

- pytest suite in `tests/`: auth flow, isolation between users, ledger rows
  for every egress call, drop encrypt/decrypt round trip against the API
  shape, optout status transitions, watch run with a stubbed source.
- A tree test fails if any module imports httpx outside `egress.py`.
- Browser-side crypto (WebCrypto) is covered by a node script in `tests/js/`
  that mirrors the algorithm constants, not by pretending pytest runs a
  browser.