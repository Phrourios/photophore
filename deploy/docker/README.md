# Photophore on Docker

This page covers the published Docker image and the Docker Compose path. The
image is `docker.io/ttindall/photophore`. It holds the hub and the ingest
app. Sensors are separate.

Dated note 2026-12-16: new pushes through `scripts/publish-image.sh` are
signed with cosign by default, and `scripts/release-sign.sh` signs and
verifies the checksums and annotated tag. The published 0.2.0 and 0.3.0
images listed below remain unsigned until the next release.

Status 2026-12-13 04:27 UTC: published. The image is public at
`docker.io/ttindall/photophore:0.2.0` and `:latest`. The multi-arch index
digest is
`sha256:85c13f3809311e376005d0237250fc6164fc9a0bd1d2d77a18e9b9be68a936a5`
(linux/amd64 and linux/arm64), built from tag `v0.2.0` (`baa8457`). SBOM and
provenance attestations are attached. The image is not signed with cosign
yet. A pull and an alternate-port run on 2026-12-12 answered `/login` and
`/manifest.webmanifest`, sent the CSP header and logged no traceback.

Status 2026-12-15 03:38 UTC: 0.3.0 is published as
`docker.io/ttindall/photophore:0.3.0` and `:latest`. The multi-arch index
digest is
`sha256:624555f36997a6ee8e6c522eade99be916d0873b74032b67e79cdc5b9fd75c4a`
(linux/amd64 and linux/arm64), built from tag `v0.3.0` (`ca517c4`), with SBOM
and provenance. It carries ExploitGraph 0.3.0, `migrate.py` and fleet step 1.

Status 2026-12-23: 0.4.0 is the current release, for linux/amd64 and
linux/arm64, with SBOM and provenance and ExploitGraph 0.4.0. Its index digest
is on the [release page](https://github.com/Phrourios/photophore/releases/tag/v0.4.0).
It is signed: see [Verify a release](../../docs/VERIFY.md).

The 0.1.0 image stays on Docker Hub with index digest
`sha256:3c530fffb3fc907f29fb62b4e032cb180f1edff6d9bfed087d7e1d9be95e50f3`.

## What is in the image

- The hub (`app.main:app`) on `127.0.0.1:8420`, the same loopback bind as
  every other install path.
- The ingest app (`scripts/run_ingest.py`) on `127.0.0.1:8421`, or one
  private LAN address you set.
- The runtime Python dependencies from `requirements.lock.txt`, installed
  with `pip install --require-hashes`. `pytest` and the `tests/` tree are not
  in the image.
- A fixed non-root user, uid and gid `10001:10001`, with `/data` owned by it.

The image does not hold a database, a key or a sensor. Data lives in the
`/data` volume.

## Host networking is required

Both services run with `network_mode: host`. Two product rules need it:

1. The hub must bind the host's `127.0.0.1`. A bridge network with a
   published port would need a wildcard bind inside the container, and the
   hub refuses that.
2. The ingest app checks each sensor's real source address against an allow
   list. A published port on a bridge network rewrites that source address,
   so the check cannot work.

Docker Desktop and bridge networking on a Mac or Windows host do not support
this path. Use Linux with Docker Engine.

## Pull

```sh
docker pull docker.io/ttindall/photophore:0.4.0
```

Pin a version. `latest` also exists, but a fixed version makes upgrade,
rollback and support possible.

## Run with Compose

Use `deploy/docker/compose.published.yaml`. It has no build section and runs
the pulled image.

```sh
cd /path/to/photophore
PHOTOPHORE_TAG=0.4.0 docker compose -f deploy/docker/compose.published.yaml up -d
```

The file sets a named volume `photophore_photophore-data` at `/data`, a
read-only root, `cap_drop: ALL`, `no-new-privileges`, and health checks for
the login page and the ingest port.

Reach the hub from another device through `tailscale serve` or an SSH
tunnel. Never bind it to a public address.

## Run with plain docker

The hub:

```sh
docker run -d --name photophore-hub \
  --network host \
  -v photophore_photophore-data:/data \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --restart unless-stopped \
  docker.io/ttindall/photophore:0.4.0
```

The ingest app, on loopback for sensors on this host:

```sh
docker run -d --name photophore-ingest \
  --network host \
  -v photophore_photophore-data:/data \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e PHOTOPHORE_INGEST_BIND=127.0.0.1 \
  -e PHOTOPHORE_INGEST_PORT=8421 \
  --restart unless-stopped \
  docker.io/ttindall/photophore:0.4.0 \
  python scripts/run_ingest.py
```

For sensors on other hosts, set `PHOTOPHORE_INGEST_BIND` to one private LAN
address of this host. A wildcard (`0.0.0.0`, `::`) or a public address is
refused at start. Never forward port 8421 from the internet.

A bind mount must be owned by uid 10001:

```sh
sudo chown -R 10001:10001 /srv/photophore
```

## Ports

| Port | Service | Bind |
|---|---|---|
| 8420/tcp | Hub UI | `127.0.0.1` only |
| 8421/tcp | Ingest | `127.0.0.1` or one private LAN address |

## Data, backup and restore

`/data` holds the SQLite database, the drop ciphertext and the server key.
Back it up while the hub runs with the SQLite online backup path:

```sh
docker compose -f deploy/docker/compose.published.yaml \
  exec hub python scripts/backup.py --out /data/backups --keep 7
```

Copy the result off the host. The copy holds the database only. Drop blobs
under `/data/drops/` are separate; back up that directory too if you use
Drop.

Restore: stop the services, put the database copy back as
`/data/photophore.db`, remove stale `-wal` and `-shm` files, then start the
services. Check the login page and the ingest port.

## Vulnerability lists

The hub downloads no lists by itself. This command gets the public CISA KEV,
EPSS and nuclei template lists and writes them to `/data/intel`:

```sh
docker compose -f deploy/docker/compose.published.yaml run --rm --no-deps hub \
  python scripts/update_intel.py
```

Run it once a day from the host's cron if you want fresh lists. It needs
Photophore 0.4.1 or newer. [INTELLIGENCE.md](../../docs/INTELLIGENCE.md) says
what it downloads and how to do it without internet access.

## Upgrade

1. Back up `/data`.
2. Set the new tag: `PHOTOPHORE_TAG=0.1.1` in `.env` or the environment.
3. Pull and recreate:

```sh
docker compose -f deploy/docker/compose.published.yaml pull
docker compose -f deploy/docker/compose.published.yaml up -d
```

The schema is forward-only. A failed migration stops the container; it does
not serve half a schema.

## Rollback

Set the previous tag and recreate the services:

```sh
PHOTOPHORE_TAG=0.1.0 docker compose -f deploy/docker/compose.published.yaml up -d
```

A rollback works only when the older tag expects the current schema. If the
upgrade changed the schema, restore the backup from step 1 instead. 0.2.0
wraps every stored secret on first start, so a rollback from 0.2.0 to 0.1.0
always needs the pre-upgrade backup.

## Support status

Measured on 2026-12-12 on Linux x86_64, Docker Engine 29.9.2:

| Item | Status |
|---|---|
| Image builds locally from `Containerfile` | Tested |
| Hub starts, `/login` returns 200 | Tested |
| Ingest process starts and listens | Tested |
| Runs as uid 10001, no `.git`, no `tests/` | Tested |
| Published `docker.io/ttindall/photophore` image | Public; versioned and `latest` tags; SBOM and provenance attached; 0.2.0 and 0.3.0 are not cosign-signed. New pushes through `scripts/publish-image.sh` are signed by default |
| Multi-arch `linux/amd64` and `linux/arm64` build | Not tested in this slice |
| Backup and restore drill | Not run |
| Upgrade and rollback from a previous tag | Not run |
| Docker Desktop, Mac or Windows host | Not supported |
| Sensors inside this image | Never; they run natively |

## Sensors are separate

The scanner, host sensor, honeypot and the telemetry sensors do not run in
this image. Each needs a fact about the host that a container hides or
complicates: raw sockets, real LAN source addresses and an egress rule, or
the host's `/proc`. Install each with its systemd unit on the box that owns
the signal. See `sensors/*/README.md`.

## Build and publish

Build locally:

```sh
sudo docker build -t docker.io/ttindall/photophore:0.4.0 .
```

Push both architectures from a logged-in Docker client:

```sh
sudo docker login
DOCKER="sudo -n docker" scripts/publish-image.sh --sbom --provenance
```

The script reads the pushed buildx metadata, records the image digest and
signs it with cosign. Set `PHOTOPHORE_COSIGN_KEY` to a cosign private key
file for key-based signing, or leave it unset for keyless signing. Pass
`--no-sign` only for a local test build. Use the same privilege for
`docker login` and the script, because the script reads that user's Docker
client config to confirm the login. The script refuses to run without a
Docker Hub login, takes no token on the command line and prints none.
`--dry-run` prints the buildx and signing commands and stops without a
build, push or signature. Build on a workstation, not on the hub host.
