# Photophore standalone stack

Standalone is the fast start: Photophore, ExploitGraph and PhrourRepograph on
one Linux host. It is the first role in the fleet design
(`research/2026-12-14-fleet-architecture.md`): the hub runs in the published
image, ExploitGraph runs inside it, and the host's Repograph acts as a local
code node. Moving to an LXC or a LAN Docker hub later is one export and one
import.

Status 2026-12-14: the files are written and the offline tests pass.
Dated note 2026-12-14 (later): the 0.3.0 image that carries ExploitGraph
is published as `docker.io/ttindall/photophore:0.3.0` and `:latest`
(amd64 and arm64). The stack has not run end to end on a host. The support
matrix row stays "not tested" until it has.

## What runs where

| Piece | Where | How |
|---|---|---|
| Hub UI | container `hub` | `127.0.0.1:8420` on the host (host networking) |
| Ingest | container `ingest` | `127.0.0.1:8421` or one private LAN address |
| Alert delivery | container `alerts` | `run_alerts.py` once a minute |
| ExploitGraph 0.3.0 | inside the image | vendored wheel, hash-pinned (`vendor/wheels/`) |
| PhrourRepograph | host | its own install and store; Photophore never bundles it |
| Trio sync | host | `node-sync.sh` from a user timer, every 15 minutes |
| Sensors | host or other boxes | native systemd units, as before |

Data lives in the named volume `photophore_photophore-data` at `/data`: the
database, the KEK (`/data/.config/photophore/hub.kek`), TLS files, drops and
integration files.

## Fresh install

```sh
cp deploy/standalone/.env.example deploy/standalone/.env   # edit it
docker compose -f deploy/standalone/compose.yaml --env-file deploy/standalone/.env up -d
```

Open the hub through `tailscale serve --https=443 http://127.0.0.1:8420` or
an SSH tunnel and create the admin account. Never bind it to a public address.

Then the trio sync:

```sh
cat > deploy/standalone/node-sync.env <<'EOF'
REPOGRAPH_BIN=$HOME/.local/share/phrour-repograph/venv/bin/phrour-repograph
REPOGRAPH_STORE=$HOME/.local/share/phrour-repograph/store
PHOTOPHORE_REACH_REPO=
EOF
deploy/standalone/node-sync.sh      # one run by hand first; exit 0 means all four steps passed
```

Install the timer with the two unit files in this folder (edit the
`ExecStart` path), then `systemctl --user enable --now photophore-node-sync.timer`.
The user needs Docker access. Repograph must have the `declared` command
(PhrourRepograph `main` after PR #55).

## Move a native install into the stack

A native install (venv plus systemd units) moves in with the migration
bundle. The bundle carries the database, the KEK, the TLS files, drops and
integration files, encrypted to a key pair you make first.

```sh
# 1. A key pair for the bundle. Keep recipient.key off the hub.
python3 scripts/backup.py --keygen ~/photophore-migrate-keys

# 2. Stop the native services so the export is the final state.
systemctl --user stop photophore.service photophore-ingest.service photophore-trio.timer

# 3. Export from the native install (its venv, its data folder, its KEK).
.venv/bin/python scripts/migrate.py export \
    --recipient ~/photophore-migrate-keys/recipient.pub --out ~/hub.ppbundle

# 4. Import into the volume with a one-off container, then start the stack.
#    The container runs as uid 10001 with no capabilities, so it cannot read
#    your 0600 files. Give it 0644 copies inside a private 0700 folder; the
#    file bind mounts reach them, other host users cannot.
imp=$(mktemp -d) && chmod 700 "$imp"
install -m 0644 ~/hub.ppbundle "$imp/hub.ppbundle"
install -m 0644 ~/photophore-migrate-keys/recipient.key "$imp/recipient.key"
docker compose -f deploy/standalone/compose.yaml --env-file deploy/standalone/.env run --rm --no-deps \
    -v "$imp/hub.ppbundle:/import/hub.ppbundle:ro" \
    -v "$imp/recipient.key:/import/recipient.key:ro" \
    hub python scripts/migrate.py import /import/hub.ppbundle --key /import/recipient.key
rm -rf "$imp"
docker compose -f deploy/standalone/compose.yaml --env-file deploy/standalone/.env up -d
```

Check: `/login` answers 200, a sensor batch is accepted on the ingest port,
and `node-sync.sh` exits 0. Keep the native data folder until these pass; it
is the rollback. Then disable the native units.

## Move the stack to an LXC or a LAN Docker host

The same two commands. On the old host, `docker compose exec hub python
scripts/migrate.py export ...`; copy the bundle; import on the new host as
above. Sensors keep working when the ingest address stays reachable under
the same name and the TLS files moved with the bundle. Until the local node
joins its own hub, Repograph must run on the hub host for `node-sync.sh`.

## Limits

- Not tested end to end yet (see status).
- `node-sync.sh` uses `docker compose exec` to move files. Node enrollment
  with signed pushes over the ingest gate replaces it. Dated note
  2026-12-14: step 1 (node enrollment) shipped in release 0.3.0 and step 2
  (code-node pushes) is on `master`, unreleased. The stack still uses
  `node-sync.sh`; see `docs/FLEET.md`.
- The KEK sits in the same volume as the database, as in the published
  image. A stolen volume holds both; a stolen bundle holds neither without
  the recipient key.
