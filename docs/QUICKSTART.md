# Quickstart: one box in 15 minutes

This guide installs the Photophore hub, the ingest app and the scanner on
one Linux machine. It uses only addresses from documentation ranges. Put
your own network in the scanner scope.

What you need:

- Linux with Python 3.12 or newer, or Podman or Docker.
- `nmap` for the scanner.
- About 2 GB of free memory as a starting point. The idle target is under
  1 GB.
- Your home network range, for example `192.168.1.0/24`.

Only scan networks you own or may assess.

## 1. Hub (5 minutes)

Clone the repo:

```sh
git clone <repo-url> ~/photophore
cd ~/photophore
```

### Option A: Docker Compose

```sh
podman compose up -d hub        # docker compose works the same way
```

### Option B: venv

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8420 --no-server-header
```

Both options bind the hub to `127.0.0.1:8420`. Open
`http://127.0.0.1:8420/setup` and create the admin account. The setup page
is claimable by anyone who can reach it, so finish it now.

## 2. Ingest app (1 minute)

The ingest app listens on `127.0.0.1:8421`. That is enough for sensors on
this box.

```sh
podman compose up -d ingest                 # Compose
python scripts/run_ingest.py                # venv, run with .venv/bin/python
```

To keep either app running after logout, use the user units in
`docs/DEPLOY.md`.

## 3. Register the scanner (3 minutes)

1. Open the Sensors page and register a sensor with kind `scanner`.
2. Put `127.0.0.1` in its allowed source list.
3. The page shows the key once. Save it as `/etc/photophore-scanner/key`
   with mode `600`.

## 4. Scanner config (3 minutes)

```sh
sudo mkdir -p /etc/photophore-scanner
sudo cp sensors/scanner/scanner.example.toml /etc/photophore-scanner/scanner.toml
sudo install -m 600 -o root -g root /path/to/key /etc/photophore-scanner/key
```

Edit the file:

- `hub_url = "http://127.0.0.1:8421"`.
- `include = ["192.168.1.0/24"]` with your own range.
- `deny` wins over `include`. Add any device you must not touch.
- Start with `top_ports = 100` and `timing = 3`.

Check the scope before the first run:

```sh
python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml scope-check 192.168.1.10
```

## 5. First run (3 minutes)

```sh
python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml run
```

The first run is the baseline. It scans, checks AI services and pushes
signed events to the ingest app. Later runs raise drift events.

Use the install steps in `sensors/scanner/README.md` to run the scanner as
a systemd timer and as a non-root user with `CAP_NET_RAW`.

## Host sensor (optional)

The scanner can run on the hub box, as above, so no second machine is
needed. A separate small container is cleaner: the scanner needs `nmap` and
raw sockets, and the hub does not. Register the scanner with the container
address in that case, and set `hub_url` to the hub's private LAN address.

## First findings

- Sensors page: the scanner shows as seen, with its last check-in.
- Events page: `scan.run` for each phase, `scan.host` for hosts found on
  the first run, and `ai.exposure` for AI services that answer without
  authentication.
- Findings page: open findings with severity, evidence and an acknowledge
  action.
- Scan ledger: every probe run, with target, ports, check and end time.

Any AI service on the LAN that answers without auth is worth a look. Move
it to loopback, add auth, or put it behind a private overlay.

## Next steps

- Add the honeypot sensor (`sensors/honeypot/README.md`) on an address
  nothing should talk to. Any session is worth a look.
- Plant one decoy key in an old `.env` file and point its base URL at the
  honeypot. A request with that key raises a high event.
- Back up `data/`. It holds accounts, keys and drop ciphertext.
