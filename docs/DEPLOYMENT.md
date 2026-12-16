# Deployment plan

Status: proposal, 2026-12-12. This note covers how people install Photophore,
on which hardware, and in which order we build the paths.

Dated note 2026-12-12: the repository is public and release 0.2.0 is tagged.
The Docker image is published on Docker Hub. The Proxmox helper, the TrueNAS
app and the Synology package are not supported targets yet.

## Goal

One product, several install paths, one support matrix. A beta tester on
Proxmox, Docker, a Raspberry Pi 5 or plain Debian must reach the same hub,
sensors and findings with the same security rules.

## Rules every install path keeps

1. The hub binds loopback. Remote access is Tailscale, an SSH tunnel, or a
   local reverse proxy with TLS. Never a public bind.
2. The ingest app listens on one private address and accepts only the sensor
   addresses in its allow list.
3. Sensors push signed events. They hold no hub credentials and no user data.
4. Data lives in one directory that backup and upgrade both understand.
5. Install under 15 minutes, and `scripts/smoke.py` passes on the result.
6. No telemetry. Updates are explicit.

## Support matrix

| Method | Hardware | What runs | Effort | Beta |
|---|---|---|---|---|
| A. Proxmox helper script | Proxmox VE 8.x or 9.x, x86-64 | Hub and ingest in one LXC; sensors in their own LXC | One command | Planned this month; not in the catalog yet |
| B. Docker Compose | Any Linux with Docker, x86-64 or arm64 | Hub, ingest, and optional sensor containers | One compose file | First |
| C. Debian and Pi script | Raspberry Pi 5 (8 GB), N100, any Debian 13 arm64 or x86-64 | All components on one box, or the hub alone | One script, then systemd | First |
| D. Manual | Any Linux | Anything | Follow the docs | Always |

Proxmox on ARM does not exist as a supported host, so the Pi path is C.
Proxmox LXC and Pi share the same Debian base, so both use the same systemd
units.

## A. Proxmox helper script

Status: beta planned for this month. The pair is not in the community-scripts
catalog yet, so the one-command path is for testers only until the beta opens.
Use B, C or D for a production install today.

The community-scripts project changed shape in 2026. A script describes the
application, and a shared engine in `core` builds the container. New scripts
go to DevScripts first, not to the ProxmoxVE repository.

We ship two files that follow their format:

- `deploy/community-scripts/ct/photophore.sh`: application name, tags, resources, Debian 13, and the
  update function.
- `deploy/community-scripts/install/photophore-install.sh`: what runs inside the container.

Default container: Debian 13, 1 core, 512 MB RAM, 4 GB disk, unprivileged,
no root SSH. The install script:

1. Creates the `photophore` user and `/opt/photophore`, `/var/lib/photophore`
   and `/etc/photophore`.
2. Installs Python, makes a venv, and installs the release tarball and its
   dependencies.
3. Writes `/etc/photophore/photophore.env` (data dir, ports, ingest bind).
4. Installs two system services: `photophore.service` on `127.0.0.1:8420`
   and `photophore-ingest.service` on the container's LAN address, port 8421.
5. Prints the next steps: open the setup page or the SSH tunnel, register the
   first sensor, and the `update` command.

Access default: loopback only, with an SSH tunnel printed at the end. Two
opt-ins in the script menu: install Tailscale and print `tailscale serve`
steps, or install Caddy with an internal CA on the LAN. Both keep the hub on
loopback.

Sensors are separate helper scripts, because one firewall rule and one
capability set belongs to one container:

- `photophore-scanner` (needs `CAP_NET_RAW`, nmap, its scope file).
- `photophore-decoy` (LAN ports, egress rules, no capabilities).
- `photophore-host` (root, three capabilities, one AI host).

An all-in-one "sensor bundle" CT is possible later. It is weaker than one
container per role, and the beta does not need it.

Update: `update` inside the container pulls the latest release tarball,
installs dependencies, runs the schema migration, and restarts. Data stays in
`/var/lib/photophore`.

Submission: after the public repository exists, open a PR to DevScripts with
the pair, a logo and a short description. Their CI checks shellcheck and the
engine contract. The script must work with a release URL, so the repository
and first tag come first.

### LXC validation on 2026-12-12

The appliance installer was run in a fresh Debian 13 LXC: 1 core, 512 MB RAM,
4 GB disk, unprivileged, no nesting. Results:

- hub on `127.0.0.1:8420`, setup page returns 200;
- ingest on the LAN address only, root and metrics return 404 as designed;
- hub memory 41 MB, whole container 89 MB;
- one real bug found and fixed: `scripts/run_hub.py` must add the project
  root to `sys.path`, because Python puts the script's folder first.

## B. Docker Compose

One compose file for the hub and the ingest app. Sensors stay native.

| Service | Networks and rules |
|---|---|
| `hub` | Host networking so it binds the host's `127.0.0.1:8420`. Read-only root, data volume, non-root uid 10001 |
| `ingest` | Host networking so sensors' real source addresses reach the allow list. Binds one private LAN address from `PHOTOPHORE_INGEST_BIND` |

Build locally with `docker compose build`, or pull the published image
`docker.io/ttindall/photophore` by tag. The published-image file is
`deploy/docker/compose.published.yaml`; it has no build section and defaults
to tag `0.3.0`. Host networking, ports, backup and rollback are documented in
`deploy/docker/README.md`. Health checks cover the login page and the ingest
port.

Sensors do not run in this compose file. Scanner raw sockets, decoy LAN
source addresses with an egress rule, and the host sensor's host `/proc` are
all facts about the host that containers hide or complicate. Install each
sensor with its systemd unit on the box that owns the signal. This is a
deliberate limit, and it matches the security model: one process, one job,
one address.

Known limit: Docker Desktop and bridge networking rewrite source addresses,
so the ingest app cannot enforce per-sensor allow lists in that setup. Use
host networking on Linux. On a Mac or Windows host, only the UI is supported.

Registry decision, 2026-12-12: the operator chose Docker Hub under
`docker.io/ttindall/photophore`. That replaces the GHCR option in D4 below.

The current image is 0.3.0, published 2026-12-15 03:38 UTC:

```sh
sudo docker pull docker.io/ttindall/photophore:0.3.0
sudo PHOTOPHORE_TAG=0.3.0 docker compose -f deploy/docker/compose.published.yaml up -d
```

The multi-arch index digest is
`sha256:624555f36997a6ee8e6c522eade99be916d0873b74032b67e79cdc5b9fd75c4a`
(linux/amd64 and linux/arm64). SBOM and provenance attestations are attached.
The 0.3.0 image is not cosign-signed (dated note 2026-12-16: new pushes
through `scripts/publish-image.sh` are signed by default; the next release
will be signed). Use a version tag, not `latest`, for a
real deployment. The 0.1.0 and 0.2.0 digests and status notes are in
`deploy/docker/README.md`.

## C. Debian and Raspberry Pi

`scripts/install.sh` already installs the hub from a checkout without root
and without network access. The appliance variant adds:

- system services instead of user services, so the box works before login.
- `photophore.service`, `photophore-ingest.service`, and optional sensor
  units, all with the same hardening as the Proxmox path.
- ufw rules: ingest from the sensor addresses only.
- Optional Tailscale install, left unauthenticated for the user to finish.

Raspberry Pi 5, 8 GB, Debian 13 arm64: provisional 2 GB RAM and 8 GB disk for
hub plus scanner plus decoy. The idle RAM target is under 1 GB, still to be
measured. The N100 uses the same path.

## Ports and firewall

| Port | Where | Reachable from |
|---|---|---|
| 8420/tcp | Hub UI, loopback only | The box, through Tailscale, an SSH tunnel, or a local TLS proxy |
| 8421/tcp | Ingest | Only the sensor addresses in the hub's sensor allow list |
| 11434, 1234, 8000/tcp | Decoy | LAN only |
| Scanner | Outbound inside its scope | Nothing inbound |

A sensor host needs outbound to 8421 and nothing else. The decoy needs no
outbound except 8421, which its nftables file enforces.

## Alerting

Every new medium or high finding raises one alert in the console inbox. The
inbox works with no configuration. To send a copy, set one operator variable
in `/etc/photophore/photophore.env` and restart the hub and ingest services
(the value is read at process start):

```sh
PHOTOPHORE_ALERT_WEBHOOK=https://ntfy.sh/your-private-topic
```

- Only `https` is accepted, with an optional port and no userinfo. The host
  is added to the egress allow list, and every send writes a ledger row. The
  webhook path, which usually holds the token, is kept out of the ledger. An
  invalid value is disabled, not queued.
- An `ntfy` host gets plain text with a title. Any other host gets a
  generic JSON body with `text`, `severity`, `title` and `target`. For
  generic webhooks with text bodies, templates, optional HMAC signatures
  and extra channels, use `PHOTOPHORE_ALERT_CHANNELS` as described in
  [Alert channels](ALERTS.md).
- The appliance installer enables `photophore-alerts.timer`, which drains
  queued copies every two minutes. With Docker, run the same drain from a
  host timer: `docker compose run --rm hub python scripts/run_alerts.py`.
- A failed send is marked in the inbox with the reason and is not retried in
  a loop. Fix the webhook, then use "Retry failed" on the Alerts page; the
  next alerts use the fixed webhook too.
- No webhook means no outbound call: alerts stay local.

## Backups

`scripts/backup.py` writes a consistent copy of the database while the hub
runs, checks it with `PRAGMA integrity_check`, sets mode 0600, then rotates
old copies:

```sh
python3 scripts/backup.py --out /var/lib/photophore/backups --keep 7
```

The appliance installer enables `photophore-backup.timer`, which runs the
same command daily at 03:40 with a 15-minute jitter. With Docker, run it from
a host timer: `docker compose run --rm hub python scripts/backup.py`.

The copy holds the hub database only. Drop file blobs under `data/drops/`
are not included: back up that directory separately if you use Drop, and
remember the drop keys are never stored on the server.

Set `PHOTOPHORE_BACKUP_RECIPIENT` to encrypt each backup to a recipient key
the hub cannot read. The commands, the restore drill and the monthly check
are in [STORAGE.md](STORAGE.md), "Backups and restore".

## Beta program

Gate to open the beta:

- v0.1 exit tests pass: 6 of 6 seeded exposures, idle RAM measured, 7-day
  soak clean.
- Paths A, B and C each install, pass the smoke test, and upgrade without
  data loss.
- The public repository, a signed tag, and a short install page exist.

Beta shape:

- 10 to 20 testers across Proxmox, Docker and Pi.
- Feedback through GitHub issues with a template that asks for the install
  path, version and the smoke output. No remote access to testers.
- One supported release at a time, with the `update` command and a rollback
  note.

## Work order

1. Hub LXC: build and test the system units and the env layout in a real
   container on a test host.
2. Proxmox pair: write `ct/photophore.sh` and the install script, test with a
   local release tarball, then submit to DevScripts after publication.
3. Docker: validate the compose profiles on a host that has a daemon, with
   the smoke test against the container.
4. Pi: run the appliance install on Debian arm64, measure idle RAM, publish
   the measured number.
5. Docs: one page per path, each with the access option it uses.
6. Publish the repository, tag the release, then open the Proxmox PR.
   Done 2026-12-12 for the first two: the repository is public and 0.2.0
   is tagged. The Proxmox PR waits for the helper script.

## Decisions

- D1. Default remote access: Tailscale serve, an SSH tunnel, or Caddy with an
  internal CA. The plan recommends Tailscale, with the tunnel printed for
  everyone.
- D2. Sensor packaging for beta: separate helper scripts per role, or one
  bundle container. The plan recommends separate.
- D3. Beta hardware order: Proxmox and Pi first, Docker next, or all three
  together.
- D4. Image registry: GHCR under Phrourios-Labs, or local builds only for the
  beta.

Dated note 2026-12-14: the standalone stack (`deploy/standalone/`) is the
first role of the fleet design in
`research/2026-12-14-fleet-architecture.md`. It runs method B with
ExploitGraph inside the image and PhrourRepograph on the host as a local code
node. `scripts/migrate.py` moves a hub between methods B, C and an LXC with
one encrypted export and one import. Neither is a supported target until it
has run end to end on a host.
