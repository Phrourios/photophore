#!/usr/bin/env bash
# Standalone trio sync: the host's PhrourRepograph acts as a local code node
# for the Photophore hub container.
#
#   1. hub: Repograph integration (reads the files from step 3 of the last
#      run, raises drift events, writes observed-inventory.json)
#   2. host: Repograph imports the observed inventory
#   3. host: Repograph writes the declared inventory, a snapshot of the ping
#      map and, when PHOTOPHORE_REACH_REPO is set, a reach document; the
#      files are copied into the hub's data volume
#   4. hub: ExploitGraph integration (map-products, assess with the reach
#      document) raises vuln.match events and writes a SEF record
#
# Every hop is a file or one CLI call (docs/integrations/index.md). The hub
# never reads the host's Repograph store and Repograph never reads the hub
# database. Until node enrollment ships (research/2026-12-14-fleet-
# architecture.md), this script needs Repograph on the hub host and a user
# that may run `docker compose exec`.
#
# Settings (environment, or deploy/standalone/node-sync.env beside this file):
#   PHOTOPHORE_COMPOSE_FILE  compose file (default: compose.yaml beside this script)
#   PHOTOPHORE_ENV_FILE      env file for compose (default: .env beside it, if present)
#   REPOGRAPH_BIN            phrour-repograph executable (default: on PATH)
#   REPOGRAPH_STORE          Repograph store folder (default: ~/.local/share/phrour-repograph/store)
#   PHOTOPHORE_REACH_REPO    repository name for `reach` (default: none, step skipped)
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$here/node-sync.env" ] && . "$here/node-sync.env"

compose_file="${PHOTOPHORE_COMPOSE_FILE:-$here/compose.yaml}"
env_file="${PHOTOPHORE_ENV_FILE:-$here/.env}"
rg="${REPOGRAPH_BIN:-phrour-repograph}"
store="${REPOGRAPH_STORE:-$HOME/.local/share/phrour-repograph/store}"
reach_repo="${PHOTOPHORE_REACH_REPO:-}"
db="$store/graph.db"

dc=(docker compose -f "$compose_file")
[ -f "$env_file" ] && dc+=(--env-file "$env_file")

work="$(mktemp -d "${TMPDIR:-/tmp}/photophore-node-sync.XXXXXX")"
trap 'rm -rf "$work"' EXIT
chmod 700 "$work"

log() { printf 'node-sync: %s\n' "$*" >&2; }
status=0

hub_run() { "${dc[@]}" exec -T hub python scripts/run_integrations.py "$1"; }

# Copy one host file into the hub's data volume, atomically, mode 0600.
push() {
    local src="$1" dest="$2"
    "${dc[@]}" exec -T hub sh -c \
        'umask 077; d="$1"; mkdir -p "$(dirname "$d")" && cat > "$d.part" && mv -f "$d.part" "$d"' \
        sh "$dest" < "$src"
}

command -v "$rg" >/dev/null 2>&1 || { log "phrour-repograph not found ($rg)"; exit 2; }
[ -f "$db" ] || { log "no Repograph store at $db"; exit 2; }

# 1. Hub side of the Repograph bridge.
hub_run repograph >/dev/null || { log "repograph integration failed"; status=1; }

# 2. Observed inventory back to Repograph.
if "${dc[@]}" exec -T hub cat /data/integrations/observed-inventory.json > "$work/observed.json" 2>/dev/null \
        && [ -s "$work/observed.json" ]; then
    "$rg" --db "$db" import-observed "$work/observed.json" >/dev/null || { log "import-observed failed"; status=1; }
else
    log "no observed inventory yet (no scan has run)"
fi

# 3. Declared inventory, ping map snapshot and reach into the hub volume.
dest=/data/integrations/repograph-store
if "$rg" --db "$db" declared --out "$work/declared-inventory.json" >/dev/null; then
    push "$work/declared-inventory.json" "$dest/declared-inventory.json" || status=1
else
    log "declared failed (Repograph older than the declared command?)"; status=1
fi
if [ -f "$store/observations.db" ]; then
    # SQLite online backup: a consistent copy even while Repograph writes.
    python3 - "$store/observations.db" "$work/observations.db" <<'PY' && push "$work/observations.db" "$dest/observations.db" || status=1
import sqlite3, sys
src = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
dst = sqlite3.connect(sys.argv[2])
src.backup(dst)
dst.close()
src.close()
PY
fi
if [ -n "$reach_repo" ]; then
    if "$rg" --db "$db" reach --repo "$reach_repo" --out "$work/reach.json" >/dev/null; then
        push "$work/reach.json" /data/integrations/repograph-reach.json || status=1
    else
        log "reach failed for $reach_repo"; status=1
    fi
fi

# 4. ExploitGraph inside the hub container.
hub_run exploitgraph >/dev/null || { log "exploitgraph integration failed"; status=1; }

exit $status
