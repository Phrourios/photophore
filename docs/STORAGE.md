# Storage and backups

Photophore stores what changed and what it decided, and keeps raw traffic off
your disk. A hub at about 300 events per day grew by about 2 MB in a week. Read
this page to plan disk space, set retention, and make encrypted backups.

## Retention

| Data | Kept for | Setting |
|---|---|---|
| Events | 180 days | **Event retention** on the Findings page, 1 to 3650 days |
| DNS and flow rollups | 90 days, hourly rows | Fixed |
| Live feed rows | About 2000 rows | Fixed |
| Findings, cases, alerts and the audit log | Until you delete the database | None |
| Backups | The newest 7 | `--keep` |

Decoy sessions are events and follow the event retention. The hub prunes at most
once an hour, when an admin opens a page such as the dashboard, Findings or
Fleet.

## What the hub stores

- **Findings:** one row per condition, with first and last sighting, severity,
  state and evidence links.
- **Events:** scan results, changes, inventories and decoy sessions. The hub caps
  text fields from other hosts.
- **Rollups:** hourly counts per device and DNS name, or per device and
  destination. The hub keeps the top 20 per device per hour and adds the rest to
  one `other` row.
- **Ledgers:** scanner probes and the hub's outbound calls, with the reason.

The hub does not store packets, single DNS queries or single flows. It stores no
prompts from your AI services. A decoy session is the exception: its events keep
capped text of what the visitor sent. [Telemetry](TELEMETRY.md) lists what network sensors
send.

## Backups and restore

The appliance runs `scripts/backup.py` daily from `photophore-backup.timer`. The
script copies the live database, checks the copy with `PRAGMA integrity_check`,
and encrypts it if you set a recipient key.

!!! warning "Back up these separately"
    A backup holds the database only. Copy the KEK file, `data/tls/` and
    `data/drops/` to your own encrypted store. Without the KEK, a restored
    database opens but its sensor keys do not. See
    [Key-encryption key](DEPLOY.md#key-encryption-key-kek).

### Make a key pair

```sh
python3 scripts/backup.py --keygen ~/photophore-backup-keys
```

| File | Mode | Where to keep it |
|---|---|---|
| `recipient.pub` | 0644 | On the hub, for example `/etc/photophore/backup-recipient.pub` |
| `recipient.key` | 0600 | Off the hub: a password manager, an offline disk or another machine |

You cannot restore a backup without its `recipient.key`. Keep an old key for as
long as you keep the backups made with it.

### Turn encryption on

Set the recipient in `/etc/photophore/photophore.env`:

```sh
PHOTOPHORE_BACKUP_RECIPIENT=/etc/photophore/backup-recipient.pub
```

Then run the service once:

```sh
systemctl start photophore-backup.service
```

The script now writes `photophore-<time>.db.enc`. Without a recipient, it writes
a plain copy and prints a warning. `--keep` counts both `.db` and `.db.enc` files.

### Restore

Stop the hub and the ingest app, then restore:

```sh
python3 scripts/restore.py --key ~/photophore-backup-keys/recipient.key \
  /var/lib/photophore/backups/photophore-20261212T034000000000Z.db.enc \
  --out /var/lib/photophore/photophore.db
```

The script refuses to overwrite an existing `--out` file unless you add
`--force`. It checks the database before it moves the file into place. With a
wrong key or a damaged file, it exits 1 and writes nothing.

### Monthly restore drill

Once a month, restore the newest backup to a scratch path and count the findings:

```sh
python3 scripts/restore.py --key ~/photophore-backup-keys/recipient.key \
  "$(ls -t /var/lib/photophore/backups/*.db.enc | head -1)" \
  --out /tmp/photophore-drill.db
python3 -c "import sqlite3; c=sqlite3.connect('/tmp/photophore-drill.db'); \
print(c.execute('select count(*) from findings').fetchone()[0])"
rm /tmp/photophore-drill.db
```

Record the date and the count.

### Encryption scheme

| Part | Algorithm |
|---|---|
| Key agreement | X25519 with ML-KEM-768 |
| File key | HKDF-SHA-384 |
| Content | AES-256-GCM in 1 MiB chunks |

Decryption fails on a changed byte, a truncated file or a reordered chunk. If the
installed `cryptography` package has no ML-KEM (OpenSSL older than 3.5), the
script makes X25519 keys only. The file header records the algorithms.

## Limits

The hub has no database size cap and no free-space check. Both are planned. Until
then, watch the disk with your own monitoring.

## Next steps

- [Hardware and sizing](HARDWARE.md)
- [Move a hub to another install](DEPLOY.md#move-a-hub)
