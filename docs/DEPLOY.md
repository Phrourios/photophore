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

## First run

The setup page at `/setup` creates the admin account, once. If the operator
bootstrapped the instance for you, the initial password lives in
`~/.config/photophore/admin-init.txt` on the server: sign in, change the password
on the dashboard, then delete that file.

Until the admin account exists, `/setup` is claimable by anyone who can reach
the instance. On a tailnet that means anyone on your tailnet. Close the window
fast.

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
- Register each sensor on the Sensors page (admin). The page shows the
  sensor's key once; put it in the sensor's config.
- Prometheus: make a token on the Sensors page, then scrape
  `http://<bind>:8421/metrics` with `authorization: credentials: <token>`
  (type Bearer).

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
hashes, and your HIBP API key if you set one. Drop blobs are ciphertext.
Treat `data/` as sensitive and back it up with your own encrypted setup
(restic, age, whatever you trust). Photophore ships no backup service.

## Updates

```sh
systemctl --user stop photophore
cd ~/projects/photophore
git pull
.venv/bin/pip install --require-hashes -r requirements.lock.txt
.venv/bin/python -m pytest tests/ -q
systemctl --user start photophore
```

## Tor onion (optional)

See `ONION.md`. It takes the instance off the tailnet and onto the public
 Tor, which is an exposure decision the operator makes, not the software.