# Install and run

Use this page to run the hub from a Git checkout under your own systemd units, or
to change TLS, keys, backups and updates on any install. For a first install, the
[Quickstart](QUICKSTART.md) is shorter.

You need Python 3.12 or later on a Linux machine you control. The hub binds
loopback only. Tailscale is optional, for access from your other devices.

## Install

```sh
git clone https://github.com/Phrourios/photophore ~/projects/photophore
cd ~/projects/photophore
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.lock.txt
```

## Run as a service

1. Save this unit as `~/.config/systemd/user/photophore.service`:

        [Unit]
        Description=Photophore hub
        After=network.target

        [Service]
        Type=exec
        WorkingDirectory=%h/projects/photophore
        ExecStart=%h/projects/photophore/.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8420
        Restart=on-failure
        RestartSec=3

        [Install]
        WantedBy=default.target

2. Start it, and keep it running after you log out:

        loginctl enable-linger $USER
        systemctl --user daemon-reload
        systemctl --user enable --now photophore

## First run

1. Read the setup token from the log:

        journalctl --user -u photophore | grep 'setup token'

2. Open `http://127.0.0.1:8420/setup` and create the admin account. The password
   needs at least 15 characters.

The hub prints a new token at each start until the admin account exists, and
stores only its hash. After that, `/setup` is closed.

## Tailnet access

Tailscale Serve gives the hub an `https` address that only your tailnet can reach.

For the unit above or the Docker image, which serve plain HTTP on loopback:

```sh
tailscale serve --bg --https=8420 http://127.0.0.1:8420
```

For an installer hub, which serves TLS with its local certificate:

```sh
tailscale serve --bg --https=8420 https+insecure://127.0.0.1:8420
```

Open `https://<machine>.<tailnet>.ts.net:8420`, and check the result with
`tailscale serve status`. Set `PHOTOPHORE_TRUST_PROXY=1` in the hub's environment
so that the hub logs the real client address.

!!! warning "Keep the hub private"
    Do not bind the hub to a public interface or put it behind a public reverse
    proxy.

## Ingest app (sensors)

The ingest app receives signed events from sensors. Run it as a second process
when you add your first sensor. It shares the hub's database.

1. Save this unit as `~/.config/systemd/user/photophore-ingest.service`:

        [Unit]
        Description=Photophore ingest app
        After=network.target

        [Service]
        Type=exec
        WorkingDirectory=%h/projects/photophore
        Environment=PHOTOPHORE_INGEST_BIND=127.0.0.1
        ExecStart=%h/projects/photophore/.venv/bin/python scripts/run_ingest.py
        Restart=on-failure
        RestartSec=3

        [Install]
        WantedBy=default.target

2. Start it:

        systemctl --user daemon-reload
        systemctl --user enable --now photophore-ingest

3. Register each sensor on the Sensors page. The page shows the sensor's key once;
   put it in the sensor's config.

| Setting | Default | Meaning |
|---|---|---|
| `PHOTOPHORE_INGEST_BIND` | `127.0.0.1` | Loopback, or one private LAN address for sensors on other hosts. The app refuses `0.0.0.0`, `::` and public addresses |
| `PHOTOPHORE_INGEST_PORT` | `8421` | Port |
| `PHOTOPHORE_TLS_CERT`, `PHOTOPHORE_TLS_KEY` | Not set | Certificate and key. Set both or neither |
| `PHOTOPHORE_INGEST_ALLOW_PLAINTEXT` | Not set | `1` allows plain HTTP on a LAN address. Avoid it |

To scrape metrics with Prometheus, make a token on the Sensors page and read
`https://<bind>:8421/metrics` with it as a Bearer credential. Set
`tls_config.ca_file` to the hub CA file.

## TLS between sensors and the hub (required for remote sensors)

A sensor on another host must use TLS. Both installers create a local CA and a hub
certificate and turn TLS 1.3 on for you. On a manual install, or to add a name to
the certificate, use the steps below. On an installer hub, add
`--dir <data>/tls` after `photophore_ca.py`; on the appliance, also run it as the
`photophore` user.

1. Create the CA. Skip this if you already have one:

        .venv/bin/python scripts/photophore_ca.py init

2. Issue the hub certificate. List each name and address that sensors and browsers
   use:

        .venv/bin/python scripts/photophore_ca.py issue --name hub \
            --dns localhost --dns photophore.local \
            --ip 127.0.0.1 --ip 192.168.1.10 --days 397

3. Set these for the hub and the ingest app, with full paths, and start the hub
   with `scripts/run_hub.py`:

        PHOTOPHORE_TLS_CERT=/path/to/data/tls/hub.crt.pem
        PHOTOPHORE_TLS_KEY=/path/to/data/tls/hub.key.pem
        PHOTOPHORE_HTTPS=1

4. Set `PHOTOPHORE_INGEST_BIND` to the hub's LAN address and restart both
   services.
5. Copy `data/tls/ca.crt.pem` to each sensor and set it in the sensor config:

        [sensor]
        hub_url = "https://192.168.1.10:8421"
        ca_file = "/etc/photophore-host-sensor/hub-ca.pem"

!!! warning "Certificates expire"
    A certificate lasts 90 days unless you set `--days`, up to 397. The hub opens
    a finding 30 days before it expires. To renew, run the `issue` command again
    with `--force` and restart both services.

A sensor checks the certificate and host name against the CA file. It refuses
`http://` to another host unless you set `sensor.allow_plaintext = true`. Each
batch also carries an HMAC signature, with or without TLS.

### Post-quantum key exchange

With OpenSSL 3.5 or later on both ends, TLS uses the hybrid group X25519MLKEM768
by default. The certificate signature is ECDSA P-384, which is not post-quantum.

## Key-encryption key (KEK)

The hub encrypts sensor keys and user secrets in the database with a key in a
separate file. It creates `~/.config/photophore/hub.kek` with mode 0600 on first
start, so you have nothing to set up. On the appliance, the home folder of the
service user is `/var/lib/photophore`.

!!! warning "Back up the KEK apart from the database"
    If you lose this file, you must replace every sensor key and enter the user
    secrets again.

The hub looks for the key in this order:

| Source | Use |
|---|---|
| `$CREDENTIALS_DIRECTORY/photophore.kek` | systemd credentials: set `LoadCredential=photophore.kek:...` in the unit |
| `PHOTOPHORE_KEK_FILE` | A path you choose, such as `/etc/photophore/hub.kek` |
| `~/.config/photophore/hub.kek` | The default |

The hub does not start if group or other can read the file.

Count wrapped and plaintext values, without printing a key:

```sh
.venv/bin/python scripts/keys.py status
```

If the KEK may have leaked, stop the hub and the ingest app, then move every value
to a new key:

```sh
.venv/bin/python scripts/keys.py rewrap <old> <new>
```

Point both services at the new file with `PHOTOPHORE_KEK_FILE` and start them.

To rotate a sensor key, use the Sensors page. The old key works for 24 more hours
while you update the sensor.

## Backups

```sh
.venv/bin/python scripts/backup.py
```

The script writes a checked copy of the database to `data/backups` and keeps the
newest 7. The appliance runs it daily. A backup does not hold the KEK, the TLS
files or the encrypted files in `data/drops/`; copy those yourself. For
encryption, restore and the monthly drill, see
[Storage and backups](STORAGE.md#backups-and-restore).

## Updates

```sh
systemctl --user stop photophore photophore-ingest
cd ~/projects/photophore
git pull
.venv/bin/pip install --require-hashes -r requirements.lock.txt
systemctl --user start photophore photophore-ingest
.venv/bin/python scripts/rebuild_findings.py
```

Back up first. The rebuild applies new detection rules and does nothing if they
have not changed. The appliance installer runs it for you. If you skip it, each
admin page shows a **Findings paused** banner until you rebuild on the Findings
page.

## Move a hub

`scripts/migrate.py` moves a hub to another install with its database, KEK, TLS
files, drops and integration files. The bundle is encrypted, so make a
[key pair](STORAGE.md#make-a-key-pair) first.

On the old hub:

```sh
python3 scripts/migrate.py export --recipient recipient.pub --out hub.ppbundle
```

On the new hub, before its first start:

```sh
python3 scripts/migrate.py import hub.ppbundle --key recipient.key
```

## Scheduled watch runs

The watch checks your email addresses and domains for new exposure. Run it for one
user from cron:

```cron
17 6 * * * cd /home/you/projects/photophore && .venv/bin/python scripts/run_watch.py <username> >> data/watch-cron.log 2>&1
```

Email checks need that user's Have I Been Pwned API key, which you set on the
scorecard page. Without a key, the run skips them and says so.

## Install with an AI agent (secondary)

An agent can clone the repository, make the virtual environment and install the
pinned dependencies. Do the steps with secrets yourself: the setup token, env
files, the KEK, sensor keys and alert channel secrets. The
[Quickstart](QUICKSTART.md) has the full rule.

## Next steps

- [Connect the scanner](sensors/scanner.md)
- [Set up alert channels](ALERTS.md)
- [Learning and production](LEARNING.md)
