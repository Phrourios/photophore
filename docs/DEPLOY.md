# Deploying Photophore

## Requirements

- Python 3.12 or newer.
- A machine you control. The server binds loopback only.
- Tailscale, if you want to reach it from other devices. Tailnet only.

## Install

```sh
git clone <this repo> ~/projects/photophore   # or wherever
cd ~/projects/photophore
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.lock.txt
.venv/bin/python -m pytest tests/ -q      # should be all green
```

## Run as a service

User-level systemd unit, `~/.config/systemd/user/photophore.service`:

```ini
[Unit]
Description=Photophore privacy suite
After=network.target

[Service]
Type=exec
WorkingDirectory=%h/projects/photophore
ExecStart=%h/projects/photophore/.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8420
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

```sh
loginctl enable-linger $USER        # keep it up after you log out
systemctl --user daemon-reload
systemctl --user enable --now photophore
```

## Tailnet access

```sh
tailscale serve --bg --https=8420 tcp://127.0.0.1:8420
```

Open `https://<machine>.<tailnet>.ts.net:8420`. Check `tailscale serve status`
afterwards. Never bind the app to a public interface and never put it behind a
public reverse proxy.

## Key-encryption key (KEK)

Since 2026-12-12 the hub wraps its secrets (sensor keys, the CSRF server
secret, per-user secrets) under a key-encryption key that lives outside the
database. See docs/SECURITY.md, "Key wrapping and rotation".

- User install: the hub creates `~/.config/photophore/hub.kek` with mode
  0600 on first start. Nothing to configure. The file must not sit in the
  same folder as the database; the default keeps it in `~/.config`.
- Appliance or system install: set `PHOTOPHORE_KEK_FILE=/etc/photophore/hub.kek`
  in the service unit (or the environment), create the file once with
  `openssl rand -hex 32 | xxd -r -p > /etc/photophore/hub.kek`, then
  `chmod 600` and `chown` it to the service user. The hub refuses to start
  when the mode lets group or other in.
- systemd-creds: when the unit sets `LoadCredential=photophore.kek:...`,
  systemd provides `$CREDENTIALS_DIRECTORY/photophore.kek` and the hub
  prefers it over both paths above.
- Back up the KEK file with your encrypted backup setup, separate from
  `data/`. Without the KEK file the database opens but no secret in it does:
  a lost KEK means rotating every sensor key and resetting user secrets.
- Move a host or suspect a KEK leak? Run
  `.venv/bin/python scripts/keys.py rewrap <old> <new>`, then replace the
  file the service points at and restart. `scripts/keys.py status` counts
  wrapped and plaintext values and never prints a key.
- Rotate a sensor key from the Sensors page (admin). The old key keeps
  working for 24 hours while you update the sensor.

## First run

The setup page at `/setup` creates the admin account, once. It asks for the
setup token that the hub writes to its log at start while no admin exists:

```sh
journalctl --user -u photophore | grep 'setup token'
```

The hub keeps only a hash of the token and prints a new one at each start
until the admin account exists. Without the token, `/setup` refuses. New
passwords need at least 15 characters.

## TLS between sensors and the hub (required for remote sensors)

Plain HTTP is for the same host only (a sensor on the hub box talking to
loopback). Any sensor on another host must use TLS: a sensor refuses
`http://` to a non-loopback hub unless the config also sets
`sensor.allow_plaintext = true`, and logs a warning when it does. Both
`scripts/install.sh` and `scripts/install-appliance.sh` run
`scripts/photophore_ca.py` on the first install, issue a local certificate
and write `PHOTOPHORE_TLS_CERT`, `PHOTOPHORE_TLS_KEY` and
`PHOTOPHORE_HTTPS=1` into the env file. Both listeners then serve TLS 1.3
only. The ingest app also refuses a non-loopback bind without TLS unless
`PHOTOPHORE_INGEST_ALLOW_PLAINTEXT=1` is set as an explicit opt-out.

Manual installations, or a certificate for a new name, use the local CA:

```sh
.venv/bin/python scripts/photophore_ca.py init
.venv/bin/python scripts/photophore_ca.py issue --name hub \
    --dns photophore.local --ip 192.168.1.10
```

The second command prints the four file paths. Add the `--dns` and `--ip`
values that sensors and clients use to reach the box. The appliance
installer issues `--ip <ingest-bind> --ip 127.0.0.1 --dns localhost` plus
the host name. Certificates last 397 days at most; reissue before then
with `issue --name hub ... --force`. The CA file is `ca.crt.pem` beside
the certificate; give that file to every sensor as `sensor.ca_file`.

Start both processes with the certificate and key. Both variables must be
set together, or the process refuses to start:

```sh
export PHOTOPHORE_TLS_CERT=$PWD/data/tls/hub.crt.pem
export PHOTOPHORE_TLS_KEY=$PWD/data/tls/hub.key.pem
export PHOTOPHORE_HTTPS=1          # hub only: Secure session cookies
.venv/bin/python scripts/run_hub.py
export PHOTOPHORE_INGEST_BIND=192.168.1.10
.venv/bin/python scripts/run_ingest.py
```

Both listeners then accept TLS 1.3 only; a TLS 1.2 client is refused. The
server logs one line per TLS connection with the protocol and cipher.

Copy `data/tls/ca.crt.pem` to every sensor and point its hub URL at
`https://`:

```toml
[sensor]
hub_url = "https://192.168.1.10:8421"
ca_file = "/etc/photophore-host-sensor/hub-ca.pem"
```

Sensors verify the certificate and hostname against that CA file. They
refuse `http://` to a non-loopback hub unless the config also sets
`sensor.allow_plaintext = true`, and they log a warning when it does. The
per-batch HMAC stays in place: TLS is a second layer under it.

### Post-quantum key exchange

OpenSSL 3.5 and later offer the hybrid group X25519MLKEM768 by default, so
the handshake is post-quantum once TLS is on. Measured on 2026-12-12 on this
host (Python 3.14.8, OpenSSL 3.6.5): `openssl s_client` against
`scripts/run_ingest.py` negotiated `X25519MLKEM768`. The certificate
signature stays classical (ECDSA P-384). Python 3.14 does not expose the
negotiated group to the server, so the server logs the protocol and cipher;
`SSLSocket.group()` arrives in Python 3.15. The HMAC on every batch is the
second, symmetric authentication layer that a quantum computer cannot forge.

## Ingest app (sensors)

Sensors send signed events to a second process, apart from the hub. Run it
only when you have a sensor. It shares `data/photophore.db` with the hub.

```sh
cd ~/projects/photophore && .venv/bin/python scripts/run_ingest.py
```

- `PHOTOPHORE_INGEST_BIND`: `127.0.0.1` (default) for sensors on the same
  box, or one private LAN address for sensors on other hosts. `0.0.0.0`,
  `::` and public addresses are refused at start.
- `PHOTOPHORE_INGEST_PORT`: default `8421`.
- `PHOTOPHORE_TLS_CERT` and `PHOTOPHORE_TLS_KEY`: TLS 1.3 for the hub
  and remote sensors, see the section above. The installers set them.
  Without them the ingest port serves plain HTTP on loopback only; a
  non-loopback bind without TLS is refused unless
  `PHOTOPHORE_INGEST_ALLOW_PLAINTEXT=1` is set as an explicit opt-out.
- Register each sensor on the Sensors page (admin). The page shows the
  sensor's key once; put it in the sensor's config.
- Prometheus: make a token on the Sensors page, then scrape
  `https://<bind>:8421/metrics` with `authorization: credentials: <token>`
  (type Bearer) and `tls_config.ca_file` pointing at the hub CA file.

User unit, `~/.config/systemd/user/photophore-ingest.service`:

```ini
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
```

## Scheduled watch runs

`scripts/run_watch.py` runs the watch for one user without HTTP:

```sh
cd ~/projects/photophore && .venv/bin/python scripts/run_watch.py <username>
```

Cron example, daily at 06:17:

```cron
17 6 * * * cd /home/you/projects/photophore && .venv/bin/python scripts/run_watch.py you@example.com >> data/watch-cron.log 2>&1
```

Email checks need that user's HIBP API key (set it on the scorecard page).
Without a key the run skips email targets and says so.

## Backups

`data/` holds `photophore.db` and `drops/`. The database holds accounts, session
hashes, and your HIBP API key if you set one. Drop blobs are ciphertext, and
the secrets in the database are wrapped, but the wrap is only as strong as
the KEK file outside it (see "Key-encryption key (KEK)" above). Treat `data/`
as sensitive.

`scripts/backup.py` makes a consistent copy and checks it. Set
`PHOTOPHORE_BACKUP_RECIPIENT` to a recipient public key to encrypt each backup
to a key the hub cannot read. Generate the pair with
`python3 scripts/backup.py --keygen DIR`, keep `recipient.key` off the hub,
and restore with `scripts/restore.py --key recipient.key FILE --out PATH`.
The appliance timer runs the backup daily. See `docs/STORAGE.md` for the
commands and the monthly restore drill.

The backup holds wrapped secrets, not the KEK. Back up the KEK file apart
from the database, in your own encrypted store. A restored database without
its KEK opens, but every sensor then needs a new key.

Without a recipient the script writes a plain copy (mode 0600) and warns on
stderr. Keep your own encrypted setup (restic, age) if you prefer.

## Updates

```sh
systemctl --user stop photophore
cd ~/projects/photophore
git pull
.venv/bin/pip install --require-hashes -r requirements.lock.txt
.venv/bin/python -m pytest tests/ -q
systemctl --user start photophore
.venv/bin/python scripts/rebuild_findings.py   # only if the release changed the derivation rules
```

The appliance installer (`scripts/install-appliance.sh`) runs the rebuild
itself after an upgrade. A manual hub keeps the old findings paused until
`scripts/rebuild_findings.py` runs, or an admin presses "Rebuild findings
now" on the Findings page (every admin page shows the paused banner).

## Install with an AI agent (secondary)

The manual path above is the recommended path. An AI agent can run the
clone, the virtual environment and the pinned dependency install. It must
not handle secrets: no setup token, no `env` files, no KEK file, no sensor
keys and no alert channel secrets. Do these steps yourself. The same rule is
in [Quickstart](QUICKSTART.md#install-with-an-ai-agent-secondary).

## Tor onion (optional)

See `ONION.md`. It takes the instance off the tailnet and onto the public
Tor, which is an exposure decision the operator makes, not the software.