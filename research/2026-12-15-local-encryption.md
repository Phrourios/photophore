# Local encryption, admin tokens and graph-store safety

Date: 2026-12-15. Status: research and design note. No code changed in this
work. Branch: `research/local-encryption`, based on `feat/hub-features` at
`d36f9fa`.

This note answers three requests from the operator:

1. Add an optional local encryption function for sensitive cases and assets,
   aligned with the product goals and the Live-map roadmap.
2. Use correct post-quantum operations where they matter, and give
   admin-facing instances scoped tokens.
3. Make the local stores of PhrourRepograph and ExploitGraph safe, because
   they carry highly sensitive data.

Labels used below: **FACT** is read in the repository or in a primary source
this session. **ESTIMATE** is a reasoned number that nobody measured here.
**OPINION** is a design judgement. Source ids are in section 10. All web
sources were read on 2026-12-15.

## 0. The short answer

**OPINION:** Do not encrypt the whole database by default. Add field-level
envelope encryption for the sensitive records, with one data key per site,
wrapped by a key-encryption key (KEK). Unlock the KEK at boot with a key file
or a TPM 2.0 sealed secret. Offer a passphrase mode for cases that need it.
Keep AES-256-GCM for bulk data. Use hybrid X25519 plus ML-KEM-768 only where
a public key must protect long-lived data, such as backups, exports and
recovery. Add scoped, expiring API tokens and WebAuthn passkeys for admins.
Fix the file modes in all three products first.

The existing backup format already does the post-quantum part for backups.
The missing work is at rest, in the hub and in the two graph tools.

## 1. Threat model for a local hub

The hub runs on a home or small-site box. It holds cases, notes, findings,
assets, sensor keys, alert channel references and audit records. The
realistic threats are these.

| Threat | What it gets | Does encryption at rest help? |
|---|---|---|
| Disk theft, or a stolen backup disk | The SQLite file, the KEK file if it was on the same disk, drop blobs | Yes, when the KEK is not with the data. A backup encrypted to a recipient key stays unreadable. |
| Backup theft from a cloud drive or NAS share | A copy of the database and any plain backup | Yes, if every backup is encrypted to a recipient key and the private key is offline. |
| Another local user on the same host | Files readable through group or other permissions | Yes, if the files are 0700/0600 and the KEK is readable only by the service user. It does not help against the same UNIX user. |
| A compromised sensor | Its own HMAC key and the events it may send | No. The sensor never holds the database key. Its own key is already wrapped in the hub. |
| A stolen admin session | Everything the admin can read through the UI | No. Encryption at rest does not stop a live process from decrypting. Use second factor, short sessions, scoped tokens and audit. |
| A cloud backup or sync folder | Whatever the operator copied there | Yes, if the copy is encrypted before it leaves the box. |
| Root on the hub, or a compromised hub process | The KEK in memory, every unwrapped secret, every open case | No. A running hub holds keys and plaintext in memory. Python strings cannot be wiped. Swap and core dumps are a separate risk. |
| A stolen powered-off laptop | The disk | Yes, when the KEK is sealed to the TPM or kept on another device. |

**FACT:** the hub wraps sensor keys, the CSRF server secret and per-user
secrets under a KEK file outside the database (section 2). It keeps the
unwrapped values in process memory while it serves requests.

**OPINION:** Say this limit in the UI and in the docs. Encryption at rest
protects a disk or a backup. It does not protect a running hub from its own
administrator, from root, or from a stolen session.

## 2. What Photophore protects today

### 2.1 The hub

| Data | Protection today | Where the key lives |
|---|---|---|
| Sensor HMAC keys | AES-256-GCM wrap under the KEK, purpose `sensor_key:<id>` | 32-byte KEK file, mode 0600. Resolution: `$CREDENTIALS_DIRECTORY/photophore.kek`, `$PHOTOPHORE_KEK_FILE`, `~/.config/photophore/hub.kek` |
| CSRF `server_secret` | AES-256-GCM wrap, purpose `server_secret` | Same KEK |
| Per-user secrets, for example the HIBP API key | AES-256-GCM wrap, purpose `user_secret:<user>:<name>` | Same KEK |
| Metrics bearer token | SHA-256 hash only | Database. One global token, no scope, no expiry, no last-used time |
| Fleet join tokens | SHA-256 hash only, one-time, source-bound, expires | Database |
| Session tokens | SHA-256 hash only, 10 or 15 minute idle, 12 hour absolute | Database |
| Setup token | SHA-256 hash only; the token is printed to the log at start until an admin exists | Database and journal |
| Drop files | Ciphertext only. The browser encrypts with a key in the URL fragment, or with PBKDF2-SHA256 at 600,000 iterations plus AES-GCM | The browser holds the key. The server holds only the SHA-256 of the link token |
| Audit log | SHA-256 hash chain over each row and the previous row | No key. A writer who can edit the table can recompute the chain |
| Findings, events, assets, cases, case notes, alert rows | Plaintext in SQLite | Nothing |
| Alert channel config | TOML file, mode 0640 or stricter; secrets are separate files, mode 0600 | Filesystem, not the KEK |
| MCP audit | `mcp-audit.jsonl`, mode 0600, plaintext arguments and result sizes | Filesystem |
| Backups | Optional hybrid X25519 plus ML-KEM-768, HKDF-SHA-384, AES-256-GCM in 1 MiB chunks. Without a recipient, a plain 0600 copy | Recipient public key on the hub; private key offline |

**FACT:** the wrap format is `v1:<nonce>:<ciphertext>` and binds the value to
its purpose with GCM associated data. A copied value fails to open.
`app/keystore.py` owns every AES call in the hub. The KEK file is created
0600, and the hub refuses a file that group or other can read.

**FACT:** the TLS server is TLS 1.3 only, with ECDSA P-384 certificates from
a local CA. On OpenSSL 3.5 and later the default key-exchange group is the
hybrid `X25519MLKEM768`. The certificate signature stays classical P-384.

**FACT:** the backup KEM is a custom combiner. It runs X25519 and ML-KEM-768,
concatenates the shared secrets and derives the file key with HKDF-SHA-384
over a transcript that includes the ephemeral public key, the ML-KEM
ciphertext and the recipient key id. It is not HPKE. The format is versioned
and authenticated per chunk.

### 2.2 PhrourRepograph and ExploitGraph

**FACT:** PhrourRepograph writes `.phrour-repograph/graph.db`, plus
`history.db`, `observations.db` and `vectors.db` in the same folder. The
`Graph`, `HistoryStore`, `ObservationStore` and `VectorStore` constructors
call `mkdir(parents=True, exist_ok=True)` and then `sqlite3.connect()`. They
do not set a mode. SQLite creates the database with the process umask. With
the usual 022 umask, the folder is 0755 and the files are 0644. The writer
lock file is created 0600.

**FACT:** ExploitGraph writes `history.db` under
`$XDG_DATA_HOME/exploitgraph` or `~/.local/share/exploitgraph`, and writes
`assess.json` and `assess.sef.json` in the output folder. It uses the same
default `mkdir` and `write_text` pattern. The store and the reports inherit
the umask.

**FACT:** on a developer workstation on 2026-12-15 both stores were found world-readable
(0755 folders, 0644 files). The operator fixed them by hand to 0700 and 0600.
The code will create them insecure again on the next fresh store.

**FACT:** both UIs bind loopback only and refuse any other address. They
answer GET and HEAD and do not write files. That part is already safe.

**FACT:** a code node sends two derived documents to the hub:
`declared-inventory` and `reach`. Source code never leaves the machine. With
`--drop-paths`, every value under a `path` or `file` key becomes `h:` plus 16
hex characters of its SHA-256. The hub stores the newest document per node,
kind and name in `fleet_artifacts`, in plaintext.

## 3. Design options for sensitive records

### 3.1 Field-level envelope encryption

**OPINION:** This is the default recommendation.

- One 32-byte data encryption key (DEK) per site. The `sites` table already
  exists, and `site_id` is on the platform tables.
- Each sensitive value is encrypted with AES-256-GCM under the DEK.
  XChaCha20-Poly1305 is an acceptable alternative, but it adds a dependency
  (`libsodium` or PyNaCl) for no benefit on a machine with AES-NI.
- The stored form is a versioned envelope:
  `pe1:<key_id>:<nonce_b64>:<ciphertext_b64>`. The associated data is
  `table:column:row_id:site_id`. A value copied to another row or site fails
  to open.
- The DEK is wrapped by a KEK. The KEK comes from one of four sources:
  (a) a passphrase through Argon2id, (b) a 32-byte key file on another disk
  or a USB key, (c) a TPM 2.0 sealed secret, or (d) a hybrid X25519 plus
  ML-KEM-768 recipient for backups and exports.
- The envelope header records the algorithm and the key id, so a later key
  profile stays readable.

Which fields:

- Cases: `title` and `state` can stay clear for lists and filters, or the
  title can be encrypted with a blind index. Notes (`case_notes.body`),
  item notes and timeline free text must be encrypted.
- Assets: the address is already visible to every sensor and to the scanner.
  Encrypt only the operator label or note, not the address, or joins and
  first-seen checks stop working.
- Alert channel config: the config file holds no secrets today, only
  `*_file` paths. Keep it outside the database, mode 0640. Encrypt the
  secret files at rest only if they sit on the same disk; better, keep them
  on a separate key file or a TPM-sealed volume.
- MCP audit: encrypt the `args` field, or write the audit to an encrypted
  file. The profile and tool name can stay clear.
- Backups and exports: always encrypt when a recipient key is set. Make
  encryption the default for exports, not an option.

**FACT:** AES-256-GCM is approved by NIST SP 800-38D (2007, revision
announced in 2024). **FACT:** NIST SP 800-227 (September 2025) covers KEM use
and recommends a hybrid where a classical and a post-quantum algorithm are
combined.

### 3.2 Passphrase, key file and TPM

**Passphrase (Argon2id).** Use a 16-byte random salt, m = 64 MiB, t = 3,
p = 2, and a 32-byte output. Store the salt and parameters in the envelope
header. Argon2id is memory-hard, so it resists GPU guessing better than
PBKDF2. The cost is one unlock delay at start, or one per sensitive case if
the operator chooses per-case locking.

**Key file.** This is the current `hub.kek` model. It is simple and works
without a prompt. It protects against a stolen disk only when the key file
is on another disk or a USB key. If it sits in `/etc/photophore` on the same
disk, a whole-disk thief gets both.

**TPM 2.0.** Seal the KEK to the TPM with a policy. On Linux, `systemd-creds`
can encrypt a credential with `--with-key=tpm2`, or `tpm2-tools` can create a
sealed object under a primary key and a PCR policy. Bind to PCR 7 (Secure
Boot state) and, if the distribution uses a unified kernel image, PCR 11.
**OPINION:** Do not bind to PCR 4 or PCR 9 alone, because kernel and
bootloader updates change them and lock the operator out. Always keep a
recovery key.

**Hybrid recipient key.** Use X25519 plus ML-KEM-768, HKDF-SHA-384 and
AES-256-GCM, as `scripts/backup.py` already does. The recipient public key can
sit on the hub. The private key stays offline. This is the right shape for
backups and exports because the data outlives the machine and the attacker
can copy the ciphertext now.

**Recovery.** At enable time, generate a 32-byte recovery key, show it once,
and store the DEK wrapped under it in the database. Print the recovery key as
groups of base32 characters. Keep a copy offline. Without it, a lost KEK or a
dead TPM means the encrypted cases are gone.

### 3.3 SQLCipher

**FACT:** SQLCipher 4.21.0 is the latest stable release (2026-12-01). The
5.0.0 release candidate (2026-12-01) moves to AES-256-GCM and is not for
production. The Community Edition uses a BSD-style licence that requires
attribution in the application or its documentation. Commercial terms are
separate.

**FACT:** the Python standard library `sqlite3` cannot open a SQLCipher
database. A separate binding or a custom SQLite build is required. This note
did not verify a maintained Python binding.

**OPINION:** SQLCipher is a good fit only when the whole database must be
opaque, for example a review laptop that may be lost. It encrypts pages, so
every table is covered, including indexes and the audit chain. It does not
protect a running process. It also hides the schema, which makes support and
recovery harder.

Costs:

- A new native dependency and a build step on every platform.
- The MCP server opens the database read-only. It would need the key too, or
  it must stay on an unencrypted copy, which defeats the point.
- Backups become SQLCipher files, so the existing backup format and the
  restore drill must change.
- Key rotation is a full rekey of the file, not a rewrap of a small DEK.
- Search is unchanged inside SQLCipher, but the file is locked as a whole.

**OPINION:** Keep SQLCipher as an advanced option for a whole-store export or
a laptop, not as the default for the hub.

### 3.4 What is post-quantum relevant

Post-quantum relevant:

- Key exchange and key wrapping for long-lived data. A recorded TLS session
  or a recorded backup can be decrypted later if the KEM is classical. Use
  hybrid X25519 plus ML-KEM-768, or ML-KEM-1024 where policy asks for it.
- Signatures on releases, audit checkpoints and exported evidence. A quantum
  computer can forge ECDSA. Plan hybrid Ed25519 plus ML-DSA-65 or ML-DSA-87.
- Any public-key encryption of an export that leaves the box.

Not post-quantum relevant in the same way:

- AES-256 and ChaCha20 with 256-bit keys. Grover's algorithm gives at most a
  square-root speedup, so 256-bit keys still target 128-bit security. NIST
  SP 800-227 and the HPKE PQ draft both keep AES-256-GCM as suitable.
- SHA-256 and SHA-384 for hashing and HMAC. HMAC-SHA256 remains a strong
  symmetric authenticator.
- Argon2id. It is a password KDF, not a public-key operation.

**FACT:** FIPS 203 defines ML-KEM, FIPS 204 defines ML-DSA, and FIPS 205
defines SLH-DSA. All three were published on 2024-08-13. NIST lists a
potential errata update for FIPS 203 (planning note 2025-11-17), so track the
errata before a formal validation claim.

## 4. Recommendation

### 4.1 Default mode

**OPINION:** Encrypt sensitive fields at rest, not the whole database.

- Create the data directory 0700 and the database 0600 before SQLite opens
  it. Set `umask(0o077)` at process start. Do the same in both graph tools.
- Generate one DEK per site on first enable. Wrap it with the KEK.
- Encrypt `case_notes.body`, `case_items.note`, sensitive case titles when
  the operator marks a case sensitive, alert secret references when they
  move into the database, MCP audit arguments, and exported evidence.
- Keep the KEK in `/etc/photophore/hub.kek` (0600), or seal it with the TPM.
  On a basic install, keep the current key-file behaviour and leave field
  encryption off.
- Print a recovery key once when encryption is enabled. Show a warning until
  the operator confirms an offline copy.

### 4.2 Advanced mode

- Per-case passphrase with Argon2id, so a case stays locked after a restart
  until someone unlocks it. This is the mode for a case that must survive a
  stolen powered-off hub.
- TPM sealing with PCR 7 and PCR 11, plus the recovery key.
- Scoped API tokens and WebAuthn enforced for every admin.
- Signed audit checkpoints with Ed25519 plus ML-DSA-65. The hub keeps the
  public keys only.
- Encrypted exports by default, using the same recipient format as backups.

### 4.3 Basic mode

- Field encryption off. File modes 0700/0600. The KEK still wraps sensor keys
  and the server secret. Encrypted backups are available but optional.
- No unlock prompt. The hub starts on boot.

**OPINION:** The three install tiers map onto this directly. Basic is off,
intermediate turns on the key-file or TPM mode for cases and notes, and
advanced adds per-case passphrases, PQ exports, signed audit and hardware
second factor.

### 4.4 Key rotation

- Keep a `key_id` in every envelope.
- Rotate the DEK yearly, after a person leaves, or after a suspected leak.
  Rewrap and re-encrypt rows in small batches in one transaction per batch.
- Rotate the KEK by rewrapping the DEKs only. This is cheap.
- Rotate the backup or export recipient by generating a new hybrid key pair
  and keeping the old private key while old files exist.
- Never delete an old key until every envelope with its id is gone. Record
  the key id and the date in the audit log, never the key.

### 4.5 Search on encrypted fields

**OPINION:** Keep exact-match search with a blind index, and accept the
limits.

- Normalise text (lower case, trim, split on non-word characters).
- For each token, store `HMAC-SHA256(index_key, token)[:16]` in an
  `enc_index` table with the row id, field and site id.
- The index key is wrapped under the KEK and never leaves the hub.
- Search by hashing the query token and matching the index. Substring search,
  fuzzy search and range queries do not work on encrypted text. Say so in the
  UI.
- Keep clear columns for the fields that lists and joins need: case state,
  timestamps, severity, asset address, entity id.
- Rebuild the index after a restore and after a key rotation. Treat a missing
  index as a locked search, not as an empty result.

This costs storage: roughly one row per token per field, with a 16-byte
digest. A 4,000-character note with 600 unique words adds about 600 rows.
**ESTIMATE:** less than 20 KB per note before SQLite overhead. For a home hub
this is small.

### 4.6 Performance on a 2-core LXC

**ESTIMATE:** these numbers need a measurement on the target box.

- AES-256-GCM with AES-NI runs at gigabytes per second. The Python call
  overhead dominates small values, at roughly 5 to 20 microseconds per value.
- Argon2id at 64 MiB, t = 3, p = 2 should take about 0.3 to 1.0 second on two
  vCPUs. Do not use p = 4 on a 2-core box.
- ML-KEM-768 key generation, encapsulation and decapsulation are sub-
  millisecond to a few milliseconds in optimized C. Python adds little.
- SQLCipher page decryption adds a few percent to read-heavy work on a small
  database. It also adds a native dependency, which is the larger cost.
- Encrypting 1,000 events a day is irrelevant. Do not encrypt every scanner
  event. Encrypt cases, notes, assets labels, audit arguments and exports.

**OPINION:** Field encryption will not be the bottleneck on a 2-core LXC.
The unlock step and the blind-index writes are the costs to watch.

### 4.7 Libraries and licence status

| Library | Version read | Licence | Status |
|---|---|---|---|
| `cryptography` | 51.0.1, released 2026-12-03 | Apache-2.0 OR BSD-3-Clause | Active. Ships ML-KEM and ML-DSA from 48. SLH-DSA is not yet available |
| `argon2-cffi` | 25.1.0, released 2025-06-03 | MIT | Active, one maintainer, supports Python 3.14 |
| `webauthn` (py_webauthn) | 3.0.1, released 2026-09-25 | BSD-3-Clause | Active, two maintainers, production/stable |
| `PyOTP` | 2.12.5, released 2026-12-10 | MIT | Active, two maintainers |
| `tpm2-pytss` | latest on PyPI, read 2026-12-15 | not verified here | Python bindings for TPM2 TSS; use only if systemd-creds is not enough |

**FACT:** `cryptography` 51.0.1 is current on PyPI. The package page lists
Python 3.15 wheels and full provenance. **FACT:** ML-KEM and ML-DSA arrived
in release 48, according to the pyca tracking issue and the Trail of Bits
note recorded in the deep-research base. **UNVERIFIED:** whether the
installed OpenSSL build and the appliance base image expose every ML-DSA
operation the design needs. Test this on the target before a release claim.

## 5. Admin tokens and second factor

### 5.1 Scoped API tokens

Today the hub has one global Prometheus bearer token, one-time fleet join
tokens and drop-link tokens. It has no general API token, and the MCP server
has no authentication beyond file permissions.

**OPINION:** Add one token table and one verification path.

```
api_tokens(
  id, user_id, name, prefix, token_hash, scopes, created_at,
  expires_at, last_used_at, last_used_ip, revoked_at
)
```

Rules:

- Generate 32 random bytes. Show the token once as `ppat_<prefix>_<secret>`.
  Store only a SHA-256 hash and the 8-character prefix for lookup.
- Scopes are explicit: `findings:read`, `cases:read`, `cases:write`,
  `assets:read`, `sensors:read`, `sensors:write`, `metrics:read`,
  `mcp:read`. No wildcard by default.
- Expiry is required. Default 30 days, maximum 90.
- Record `last_used_at` and the client IP on every use. Write one audit row
  for create, revoke and first use. Never log the token.
- Revoke all tokens on a password change, an account disable and an admin
  demotion.
- Rate limit per token. Return 401 for unknown, expired or revoked tokens,
  with one message.
- Do not add a network API without TLS. The hub binds loopback, so a token
  mainly limits a local script or a stolen session, it does not replace
  network controls.

For the MCP server:

- Accept `PHOTOPHORE_MCP_TOKEN` or `--token-file` (mode 0600).
- Open the database read-only, look up the hash, check the scope and the
  expiry, and exit 2 on failure.
- Keep the server-side profile. A token scope and a profile are separate
  limits. The token says what the caller may ask for. The profile says what
  the server will answer.
- **OPINION:** State in the docs that a token does not protect against the
  same UNIX user, because that user can read the database file. The token
  adds scope, expiry and audit, not a boundary against the host owner.

### 5.2 Second factor for admins

**OPINION:** WebAuthn passkeys are the first choice. TOTP is the fallback.

- Add a `webauthn_credentials` table: credential id, public key, sign count,
  transports, AAGUID, created_at, last_used_at, name.
- Require user verification. Allow several keys per admin. Store recovery
  codes as hashes, shown once.
- WebAuthn needs a secure context. `localhost` counts. A tailnet name needs
  TLS, which the hub already supports with its local CA.
- The browser page uses `navigator.credentials.create()` and `.get()`. The
  server uses py_webauthn 3.0.1.
- TOTP: 30-second step, 6 digits, one-step window. Store the secret wrapped
  under the KEK. Persist the last accepted timecode and reject a reuse.
  Rate limit the check.
- Enforce a second factor for admins at the intermediate and advanced tiers.
  Leave it optional at basic.
- Keep the current bcrypt cost 12, the 10-minute admin idle timeout and the
  lockout. They are sound. A second factor sits on top.

**FACT:** py_webauthn is BSD-3-Clause and PyOTP is MIT. Both had releases in
2026 and both list production/stable status. **FACT:** PyOTP's own docs warn
that TOTP verification is stateless unless the application stores the last
timecode. The design above does that.

## 6. Post-quantum status of every cryptographic use

| Place | Algorithm today | Rating | Work |
|---|---|---|---|
| TLS between sensors and hub | TLS 1.3, hybrid X25519MLKEM768 when OpenSSL 3.5 or later is present; ECDSA P-384 certificate | PQ key exchange already, classical signature | Add a hybrid ML-DSA certificate path when the CA and `cryptography` support it. Until then, keep TLS 1.3 and the hybrid group. Record the negotiated group in the log when Python exposes it |
| Sensor HMAC | HMAC-SHA256 over timestamp, nonce and body | Fine as is | No change. The key is wrapped under the KEK |
| Node join and node keys | Random token, SHA-256 hash, HMAC-SHA256 batches | Fine as is | Keep source binding, expiry and one-time use. Put the token in the audit log by id, never by value |
| Keystore wrap | AES-256-GCM under a 32-byte KEK | Fine as is | Add TPM sealing and passphrase unlock. Keep the purpose binding |
| Setup token | SHA-256 hash, printed in the log | Fine cryptographically, weak operationally | Stop printing the token to the journal on every start. Write it to a 0600 file, or require a local console command |
| Sessions and CSRF | SHA-256 token hash, HMAC-SHA256 CSRF | Fine as is | Add token scopes and second factor. Keep the idle and absolute limits |
| MCP pseudonyms | HMAC-SHA256 with a server-side key | Fine as is | Move the key under the KEK. Encrypt the audit arguments |
| Encrypted backups | X25519 plus ML-KEM-768, HKDF-SHA-384, AES-256-GCM | PQ already, custom combiner | Keep the format. Adopt HPKE with `MLKEM768-X25519` when a Python implementation of draft-ietf-hpke-pq exists, or document the custom combiner as non-standard |
| Exports and fleet artifacts | Plaintext JSON | Needs a hybrid step | Encrypt exports to a recipient key. Encrypt `fleet_artifacts.content` at rest, or require `--drop-paths` and reject absolute path values |
| Audit log | SHA-256 hash chain | Fine for tamper evidence, not for authenticity | Add a signed checkpoint with Ed25519 plus ML-DSA-65. Keep the chain |
| Release and package signing | Planned Ed25519 plus ML-DSA | Needs the planned hybrid step | Follow D-083. Optional `[sign]` extra in the graph tools, required in the appliance |
| Drop sharing | Browser PBKDF2-SHA256 plus AES-GCM | Symmetric, so fine against a quantum computer | PBKDF2 is not memory-hard. Move to Argon2id in the browser if a small WASM build is acceptable, or keep 600,000 iterations and a long password |

### 6.1 Order of work

1. File modes and umask in the hub, PhrourRepograph and ExploitGraph. This is
   a small change with a large gain.
2. Scoped API tokens and WebAuthn, plus the TOTP fallback. This reduces the
   stolen-session risk now.
3. Field-level envelope encryption with a key-file KEK. Migrate case notes,
   case item notes and MCP audit arguments first.
4. Recovery key, rotation and a restore drill.
5. Passphrase mode and TPM sealing.
6. Encrypted exports and fleet artifacts, using the existing hybrid recipient
   format.
7. Hybrid signatures for audit checkpoints and releases.
8. Evaluate SQLCipher only if a whole-store requirement appears.

## 7. PhrourRepograph and ExploitGraph local data safety

### 7.1 What the code should do

Both tools should create private stores and keep them private.

- `umask(0o077)` at process start, or an explicit mode on every create.
- Create the store folder with `mkdir(mode=0o700, parents=True,
  exist_ok=True)`. `mode` is filtered by the umask, so set the umask too.
- Create the SQLite file with `os.open(path, O_RDWR | O_CREAT, 0o600)` before
  `sqlite3.connect()`, or chmod it immediately after creation. Do the same
  for `-wal` and `-shm` sidecars, which SQLite creates with the umask.
- Chmod an existing store to 0600 and its folder to 0700 on open, but only
  when the current user owns it. Do not silently change a store that belongs
  to another user.
- Refuse to run when the store folder or file is group- or world-readable,
  unless the operator passes an explicit `--allow-insecure-store`.
- Write reports, SEF records and export files with 0600.
- Add a test that creates a store under umask 022 and asserts 0700 and 0600.
  Skip the test on Windows.

### 7.2 Optional encryption of the stores

**OPINION:** Do not build a custom page cipher inside either tool. The graph
stores are derived from source, but paths, repository names and reach chains
are sensitive.

- First, set private modes. This solves the observed 0755/0644 problem.
- Second, make the store folder sit on an encrypted volume when the operator
  needs at-rest protection. LUKS or a home-directory encryption layer is
  simpler and safer than application crypto.
- Third, for a portable store, offer an optional encrypted export. Use the
  same hybrid recipient format as Photophore backups, or `age` 1.4.0, which
  is post-quantum by default. The tool decrypts to a temporary 0600 folder,
  runs, and removes the temporary copy.
- If the tool must keep an encrypted database in place, use SQLCipher as an
  optional extra, not as a hand-written page layer. Keep the core wheel
  standard-library only, as D-083 says for signing. **UNVERIFIED:** a
  maintained Python SQLCipher binding. Do not commit to this path before a
  spike proves it.

### 7.3 What the code node sends

**FACT:** the code node sends declared inventory and reach documents. Source
code stays local. `--drop-paths` replaces path and file values with a short
salted-free SHA-256 tag. The same path gives the same tag, so counts and
drift still work.

Risks:

- The tag is an unsalted SHA-256 of the path. An attacker who guesses common
  paths can confirm them by hashing. This is pseudonymity, not encryption.
- `fleet_artifacts` stores the document in plaintext on the hub.
- A document that omits `--drop-paths` carries real paths to the hub.

**OPINION:** Make `--drop-paths` the default for fleet pushes. Add a hub-side
check that rejects a `declared-inventory` or `reach` document whose `path` or
`file` values are not either absent or prefixed with `h:`. Keep an explicit
`--no-drop-paths` for a trusted local hub. Encrypt `fleet_artifacts.content`
at rest with the site DEK when field encryption is on.

### 7.4 Code fixes per repository

PhrourRepograph:

1. `graph.py`, `history.py`, `observe.py`, `vectors.py`: create folders 0700
   and files 0600; chmod on open; set the umask in the CLI entry point.
2. `index.py`: create `.phrour-repograph` with 0700.
3. `declared.py`, `report.py`, `review.py`: write outputs 0600.
4. `cli.py`: add `--allow-insecure-store` and a check with a clear message.
5. Tests for modes and for the WAL sidecars.
6. Make `--drop-paths` the default in the code-node script and the SDK push.

ExploitGraph:

1. `cli.py`: `_data_dir` creates 0700; `history.db` is 0600; `assess.json`
   and `assess.sef.json` are 0600.
2. `history.py`: open with 0600 and chmod an existing file.
3. `report.py` and `ui` payload writers: 0600 for any file that can contain
   paths or findings.
4. A mode test under umask 022.
5. Hash path values before a SEF record leaves the machine.

Photophore hub:

1. `app/db.py`: create `DATA_DIR` and `DROPS_DIR` with 0700; create
   `photophore.db` with 0600; set the umask at start.
2. `scripts/install.sh` and `scripts/install-appliance.sh`: keep the umask
   rules, and add a post-install check.
3. `fleet_artifacts`: encrypt content, or validate the path policy above.
4. `mcp-audit.jsonl`: keep 0600 and encrypt the `args` field when field
   encryption is on.

## 8. Build plan and Live-map phases

The Live-map dates are Phase A v0.2 "evidence and pulse" from January to
March 2027, Phase B v0.3 "assistant" from April to June 2027, Phase C v0.4
"assist" from July to September 2027, and Phase D v1.0 "drive" from October to
December 2027. Sizes are **ESTIMATE** agent-days for one agent with review.

### Phase A, v0.2

| # | Work | Why now | Days |
|---|---|---|---|
| A1 | Private store modes and umask in the hub, PhrourRepograph and ExploitGraph, with tests | Fixes a live exposure. Small and independent | 2 to 3 |
| A2 | Scoped API tokens, last-used and audit; use them for MCP and metrics | Removes the single global token and gives scripts a bounded credential | 3 to 4 |
| A3 | WebAuthn passkeys and TOTP fallback for admins | Closes the stolen-session gap that encryption cannot close | 4 to 6 |
| A4 | Envelope module and key-file KEK; encrypt case notes, item notes and MCP audit arguments | The core of the operator request | 5 to 7 |
| A5 | Recovery key, rotation command and a restore drill | Encryption without recovery is a data-loss feature | 2 to 3 |
| A6 | Encrypted exports and fleet artifacts, reusing the backup recipient format | Closes the plaintext export path | 2 to 3 |
| A7 | Hub-side path policy for fleet artifacts; `--drop-paths` default | Stops real paths reaching the hub by accident | 1 to 2 |

Phase A total: about 19 to 28 agent-days.

### Phase B, v0.3

| # | Work | Why now | Days |
|---|---|---|---|
| B1 | Passphrase mode with Argon2id, per sensitive case | Sensitive cases survive a powered-off theft | 3 to 5 |
| B2 | TPM 2.0 sealing with a PCR policy and a recovery path | Removes the key file from the disk | 3 to 5 |
| B3 | Blind-index search and an index rebuild | Keeps cases usable when notes are encrypted | 3 to 4 |
| B4 | MCP token enforcement with scopes and profiles, encrypted audit | The assistant phase increases MCP use | 2 to 3 |
| B5 | Signed audit checkpoints with Ed25519 plus ML-DSA-65 | Detects a full database replace | 4 to 6 |
| B6 | SQLCipher spike for a portable whole-store option | Decides the advanced laptop case with evidence | 3 to 5 |

Phase B total: about 18 to 28 agent-days.

### The first two pull requests

**PR 1, Photophore:** "Harden local stores: 0700 directories, 0600 files,
umask 077". It changes `app/db.py`, the install scripts and tests. It creates
`DATA_DIR`, `DROPS_DIR` and the database with private modes, and refuses a
store that group or other can read. Pair it with one small PR in each graph
repository using the same rules.

**PR 2, Photophore:** "Scoped admin API tokens with expiry, last-used and
audit". It adds the token table, the create and revoke pages, the verification
path for MCP and metrics, and the audit rows. It does not add a network API.
It removes the single global metrics token in favour of a scoped
`metrics:read` token.

**OPINION:** Do PR 1 first because it fixes a measured exposure today. Do PR 2
second because it lowers the value of a stolen session before the larger
encryption migration starts.

## 9. Decisions this note recommends

1. Field-level envelope encryption is the default. SQLCipher stays an
   advanced, whole-store option.
2. AES-256-GCM is the data cipher. Do not add libsodium for the hub.
3. The KEK comes from a key file or the TPM by default. A passphrase is an
   advanced per-case mode.
4. Backups, exports and recovery use hybrid X25519 plus ML-KEM-768. Keep the
   current versioned format and move to HPKE when the PQ profile is stable.
5. A recovery key is printed once and stored offline. The hub stores the DEK
   wrapped under it.
6. Admin tokens are scoped, expiring and audited. WebAuthn is the preferred
   second factor, TOTP is the fallback.
7. Graph stores get private modes first, then an optional encrypted export.
   Do not write a custom page cipher.

## 10. Sources

Repository sources, read on branch `research/local-encryption` on 2026-12-15:
`docs/STORAGE.md`, `docs/DEPLOY.md`, `docs/FLEET.md`, `docs/SECURITY.md`,
`docs/ROADMAP.md`, `docs/LIVE.md`, `docs/CASES.md`, `docs/MCP.md`,
`app/keystore.py`, `app/tls.py`, `app/auth.py`, `app/db.py`, `app/mcp.py`,
`app/tools.py`, `app/platform_store.py`, `app/routers/drop.py`,
`app/alert_channels/`, `scripts/backup.py`, `scripts/install.sh`,
`scripts/install-appliance.sh`, `sdk/photophore_sdk/node.py`,
`deploy/code-node/`, and the PhrourRepograph and ExploitGraph source trees.

External sources:

- S1. NIST FIPS 203, final, published 2024-08-13, with a potential errata
  note dated 2025-11-17. https://csrc.nist.gov/pubs/fips/203/final
- S2. NIST FIPS 204 and FIPS 205, final, published 2024-08-13.
  https://csrc.nist.gov/pubs/fips/204/final and
  https://csrc.nist.gov/pubs/fips/205/final
- S3. NIST SP 800-227, Recommendations for Key-Encapsulation Mechanisms,
  published September 2025, final 2025-09-18.
  https://csrc.nist.gov/pubs/sp/800/227/final
- S4. NIST SP 800-38D, GCM and GMAC, published November 2007, revision
  announced 2024-03-06. https://csrc.nist.gov/pubs/sp/800/38/d/final
- S5. NIST IR 8547, final 2026-10-27, as recorded in the deep-research
  `KEY-FACTS.md` row dated 2026-12-01. PQC deprecated by 2030, disallowed by
  2035.
- S6. RFC 9180, Hybrid Public Key Encryption, February 2022.
  https://www.rfc-editor.org/info/rfc9180/
- S7. IETF draft-ietf-hpke-pq-05, last updated 2026-07-06, expires
  2027-01-07. Defines ML-KEM and hybrid KEMs for HPKE, including
  MLKEM768-X25519. https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/
- S8. PyPI, `cryptography` 51.0.1, released 2026-12-03, Apache-2.0 OR
  BSD-3-Clause. https://pypi.org/project/cryptography/
- S9. Zetetic, SQLCipher releases: 4.21.0 and 5.0.0-rc, both 2026-12-01.
  https://github.com/sqlcipher/sqlcipher/releases and the licence page,
  https://www.zetetic.net/sqlcipher/license/
- S10. age v1.4.0, released 2026-12-01, post-quantum keys by default, hybrid
  ML-KEM-768 with X25519. https://github.com/FiloSottile/age/releases
- S11. libsodium, secretstream documentation, XChaCha20-Poly1305, API since
  1.0.14, read 2026-12-15.
  https://doc.libsodium.org/secret-key_cryptography/secretstream
- S12. PyPI, `webauthn` 3.0.1, released 2026-09-25, BSD-3-Clause.
  https://pypi.org/project/webauthn/
- S13. PyPI, `PyOTP` 2.12.5, released 2026-12-10, MIT.
  https://pypi.org/project/pyotp/
- S14. PyPI, `argon2-cffi` 25.1.0, released 2025-06-03, MIT.
  https://pypi.org/project/argon2-cffi/
- S15. PyPI, `tpm2-pytss`, read 2026-12-15. Licence not verified here.
  https://pypi.org/project/tpm2-pytss/
- S16. `systemd-creds(1)` and the local systemd version on the target. The
  design assumes `--with-key=tpm2`; verify the version before a release.
- S17. Deep-research `KEY-FACTS.md` row dated 2026-12-12: `pyca/cryptography`
  ships ML-KEM and ML-DSA from 48; SLH-DSA is not yet in `cryptography`;
  PyPI current is 51.0.1. DR-023 review.
- S18. Deep-research `decisions.md` D-083, decided 2026-12-12: optional
  `[sign]` extra with `cryptography>=48` in ExploitGraph and PhrourRepograph,
  required in the Photophore appliance.

## 11. What this note could not verify

- The real throughput and latency of envelope encryption, Argon2id, ML-KEM
  and SQLCipher on the target 2-core LXC. All performance numbers are
  estimates.
- Whether the installed OpenSSL and `cryptography` build expose every ML-KEM
  and ML-DSA operation the design uses, and whether X.509 certificate signing
  with ML-DSA is available in the version that ships.
- A maintained Python binding for SQLCipher. The standard library cannot open
  a SQLCipher file, and no binding was tested here.
- The exact TPM 2.0 PCR policy that survives kernel and bootloader updates on
  the target distribution. This needs a lab test with a recovery key.
- Whether HPKE with a PQ KEM is available in a maintained Python library
  today. The current backup format is a custom combiner, not HPKE.
- The licence of `tpm2-pytss`, and the licence of any future SQLCipher
  binding, before it enters `requirements.lock.txt`.
- The cost of blind-index storage on a real case corpus. The estimate is
  based on token counts, not a measurement.
- No scanner, no live hub and no graph tool ran in this work. No code was
  changed.
