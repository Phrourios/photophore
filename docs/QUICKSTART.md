# Quickstart: one box in 15 minutes

This guide installs the Photophore hub, the ingest app and the scanner on
one Linux machine. It uses only addresses from documentation ranges. Put
your own network in the scanner scope.

What you need:

- Linux with Python 3.12 or newer and its `venv` module, or Podman or
  Docker. Debian 13, Ubuntu 24.04, Fedora 45 and Rocky Linux 10 ship 3.12
  or newer; Debian 12 ships 3.11, so use Option A there.
- `git` and `nmap`.

Install them on a fresh machine (tested 2026-12-14 on clean cloud images of
each distro):

```sh
sudo apt install git nmap python3-venv     # Debian, Ubuntu
sudo dnf install git nmap python3          # Fedora, Rocky Linux
```

- About 2 GB of free memory as a starting point. The idle target is under
  1 GB.
- Your home network range, for example `192.168.1.0/24`.

!!! warning "Scope"
    Only scan networks you own or may assess.

## 0. Look first (1 minute, optional)

To see what is open now, before you install anything:

```sh
curl -fsSLO https://photophore.dev/check.py && python3 check.py
```

It runs on Linux, macOS and Windows. See [Quick check](CHECK.md).

## 1. Hub (5 minutes)

Clone the repo:

```sh
git clone https://github.com/Phrourios/photophore.git ~/photophore
cd ~/photophore
```

### Option A: Docker Compose

Install Docker and let your user reach it (log out and in after `usermod`),
or run the compose commands with `sudo`:

```sh
sudo apt install docker.io docker-compose-v2    # Ubuntu 24.04
sudo apt install docker.io docker-compose       # Debian 13
sudo usermod -aG docker "$USER"
```

On Fedora and Rocky Linux, use Podman (`sudo dnf install podman
podman-compose`) or Docker's own repository.

```sh
docker compose -f deploy/docker/compose.published.yaml up -d
```

This pulls the published image (`ttindall/photophore:0.4.0`, amd64 and
arm64) and starts the hub and ingest. `deploy/docker/README.md` has the
options; `compose.yaml` at the repository root builds from source instead.

### Option B: installer

The installer creates a venv in the XDG data directory, writes the data
directory and two small launchers, and prints the next three commands. It
uses no sudo and it never downloads, so a first install has two steps:
download the pinned dependencies with their hashes, then run the installer.

```sh
./scripts/install.sh --port 8420    # creates the venv, then stops: dependencies missing
~/.local/share/photophore/venv/bin/pip install --require-hashes -r requirements.lock.txt
./scripts/install.sh --port 8420    # finishes and prints the next three commands
```

The first run prints the exact `pip` command for your paths.

It honours `XDG_DATA_HOME` and `XDG_CONFIG_HOME`. The default data
directory is `~/.local/share/photophore/data`; use `--data-dir` to put it
elsewhere. Running it again is safe.

For an offline host, put the wheels in `wheelhouse/` or set
`PHOTOPHORE_WHEELHOUSE=/path/to/wheels`; the installer then installs from
that directory and downloads nothing.

Start the hub with the launcher the installer printed:

```sh
~/.local/share/photophore/bin/photophore
```

`--port` and the default data directory are recorded in
`~/.config/photophore/env`; the launchers read that file. The installer
generates a local CA and hub certificate under `<data dir>/tls` and starts
the hub with TLS 1.3. Trust `ca.crt.pem` on the client before you open the
hub.

Both options bind the hub to `127.0.0.1:8420`. With Option A (Docker
Compose), open `http://127.0.0.1:8420/setup`. With Option B (installer),
trust `~/.local/share/photophore/data/tls/ca.crt.pem` and open
`https://127.0.0.1:8420/setup`. Create the admin account there. New
passwords need at least 15 characters.

The hub prints a one-time setup token in its log each time it starts while
no admin exists. Paste it into the setup page. With the installer, the token
is in the terminal where the `photophore` launcher runs; the installer makes
no systemd unit. With Compose, read it with
`docker compose -f deploy/docker/compose.published.yaml logs hub`. Only the token hash is stored, and
the token is deleted after setup. A restart before setup prints a fresh
token.

## 2. Ingest app (1 minute)

The ingest app listens on `127.0.0.1:8421`. That is enough for sensors on
this box. With the installer, it serves TLS 1.3 using the same local
certificate; use `https://127.0.0.1:8421` and give each sensor the CA file
as `sensor.ca_file`. With Docker Compose it serves plain HTTP on loopback,
so use `http://127.0.0.1:8421` there.

```sh
podman compose up -d ingest                 # Compose
~/.local/share/photophore/bin/photophore-ingest   # installer
python scripts/run_ingest.py                # checkout venv, run with .venv/bin/python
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

- `hub_url = "http://127.0.0.1:8421"` for Docker Compose. For the installer,
  use `https://127.0.0.1:8421` and set `ca_file` to the absolute path of
  `tls/ca.crt.pem` in the installer data directory.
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

The first run is the scanner's own baseline. It scans, checks AI services
and pushes signed events to the ingest app. Later runs raise drift events.

Use the install steps in `sensors/scanner/README.md` to run the scanner as
a systemd timer and as a non-root user with `CAP_NET_RAW`.

## Learning period (14 days by default)

The hub starts in learning mode. Every event and finding is stored and shown,
but only never-normal events alert: internet exposure, exposed secrets or
`.env` or `.git` files, an AI endpoint or MCP server without auth on the LAN,
a honeypot hit, a validated proof, a sensor key failure or tamper, and a
broken audit chain. Other alerts stay in the inbox as `learning only`.

While learning, every admin page shows the learning banner. Open
`/learning` for the status, the review table and the settings. Near or at the
end of the period you can extend it, end it early, or review the baseline.
Review the counts per class and each high and medium finding, choose accept as
normal, keep as a finding, or fix later for each row, then press
`Start production`. The site stays in learning until you do.

In production, a change from the baseline alerts: a new host, a new port or
service, a new listener, a version change, a new finding, a learned finding
whose severity changes, or any never-normal event. The full rules, the
never-normal table and the re-learn steps are in
[LEARNING.md](LEARNING.md).

## Prove it works (1 minute)

The smoke script starts six fake AI servers on loopback, runs the scanner's
AI checks, pushes signed events to a real ingest app and checks the hub's
findings page. It needs no nmap and no network, and it uses a temporary
data directory, so it does not touch your own data.

Run it from the checkout with the installer's venv (use the path the
installer printed when `XDG_DATA_HOME` is set):

```sh
~/.local/share/photophore/venv/bin/python scripts/smoke.py
```

Each line is one check. Exit 0 means the full exposure path works: six
services found, events signed and accepted, and six services tracked on
the findings page.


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
- Findings page: open findings with severity, evidence and a resolve or
  suppress action.
- Scan ledger: every probe run, with target, ports, check and end time.

Any AI service on the LAN that answers without auth is worth a look. Move
it to loopback, add auth, or put it behind a private overlay.

## Next steps

- Add the honeypot sensor (`sensors/honeypot/README.md`) on an address
  nothing should talk to. Any session is worth a look. Read
  [Deployment models](DEPLOYMENT-MODELS.md#who-should-not-install-the-scanner-or-the-honeypot)
  before you install it.
- Plant one decoy key in an old `.env` file and point its base URL at the
  honeypot. A request with that key raises a high event.
- Back up `data/`. It holds accounts, keys and drop ciphertext.
- Check the [sizing ladder](HARDWARE.md) before you add more sources.

## Install with an AI agent (secondary)

This section is for operators who want an agent to drive the install. The
manual path above is the recommended path. Run the commands yourself and
keep the secrets in your own hands.

!!! warning "An agent must not handle secrets"
    Do not give an AI agent the setup token, sensor keys, `env` files,
    `.env` values, alert channel secrets or private keys. An agent must not
    read the setup token from the hub log, write `/etc/photophore/*`, or
    paste a key into a file or chat. If an agent needs a command run, you
    type the secret step.

What an agent may do safely: clone the repository, create the virtual
environment, run `pip install --require-hashes -r requirements.lock.txt`,
start the hub on loopback, and run `scripts/smoke.py` against a temporary
`PHOTOPHORE_DATA` directory. It must stop before account creation and
sensor registration. You do those steps in the browser and at the terminal.
