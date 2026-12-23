#!/usr/bin/env bash
# Code node sync (fleet step 2): push this machine's PhrourRepograph facts to
# a Photophore hub on the LAN, then send a heartbeat.
#
# Runs on a developer or build machine that joined the hub with
# `python3 -m photophore_sdk node join` and that an admin approved. It needs
# no Docker and no access to the hub's files: every push is a signed request
# to the hub's ingest port. Source code never leaves this machine; only the
# declared inventory and the reach documents do.
#
# Settings, from code-node.env next to this script or the environment:
#   REPOGRAPH_BIN        phrour-repograph command (default: on PATH)
#   REPOGRAPH_STORE      store folder (default ~/.local/share/phrour-repograph/store)
#   PHOTOPHORE_NODE_DIR  node config folder (default ~/.config/photophore-node)
#   PHOTOPHORE_SDK_PY    python that has photophore_sdk (default python3)
#   PHOTOPHORE_NODE_REPOS  repo names to send reach for, space-separated, as the
#                          declared inventory lists them; "all" sends every repo
#   PHOTOPHORE_DROP_PATHS  1 to replace file paths with SHA-256 tags
#
# Exit 0 when every step worked, 1 when a step failed, 2 on a setup error.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$here/code-node.env" ] && . "$here/code-node.env"

rg="${REPOGRAPH_BIN:-phrour-repograph}"
store="${REPOGRAPH_STORE:-$HOME/.local/share/phrour-repograph/store}"
node_dir="${PHOTOPHORE_NODE_DIR:-$HOME/.config/photophore-node}"
py="${PHOTOPHORE_SDK_PY:-python3}"
repos="${PHOTOPHORE_NODE_REPOS:-}"
db="$store/graph.db"

log() { printf 'code-node: %s\n' "$*" >&2; }

command -v "$rg" >/dev/null 2>&1 || { log "phrour-repograph not found ($rg)"; exit 2; }
[ -f "$db" ] || { log "no Repograph store at $db"; exit 2; }
[ -f "$node_dir/node.json" ] || { log "no node config in $node_dir; run node join first"; exit 2; }

node_name="$("$py" -c 'import json,sys; print(json.load(open(sys.argv[1]))["sensor"])' "$node_dir/node.json")" \
    || { log "cannot read $node_dir/node.json"; exit 2; }

work="$(mktemp -d "${TMPDIR:-/tmp}/photophore-code-node.XXXXXX")"
trap 'rm -rf "$work"' EXIT
chmod 700 "$work"

drop=()
[ "${PHOTOPHORE_DROP_PATHS:-0}" = "1" ] && drop=(--drop-paths)
sdk=("$py" -m photophore_sdk node)
status=0

# 1. The declared inventory: one per node, named after the node.
if "$rg" --db "$db" declared --out "$work/declared.json" >/dev/null; then
    "${sdk[@]}" push --config-dir "$node_dir" --kind declared-inventory --name "$node_name" \
        "${drop[@]}" "$work/declared.json" >/dev/null || { log "declared inventory push failed"; status=1; }
else
    log "declared failed (Repograph older than the declared command?)"; status=1
fi

# 2. The ping map, when there is one: which hosts should be on the network. The
# hub compares it with its scan. It goes before the reach documents, because many
# repos can reach the hub's rate limit.
if [ -f "$store/observations.db" ]; then
    if "$py" -m photophore_sdk.hostlist "$store/observations.db" "$work/hosts.json"; then
        "${sdk[@]}" push --config-dir "$node_dir" --kind host-list --name "$node_name" "$work/hosts.json" >/dev/null \
            || { log "host list push failed"; status=1; }
    else
        log "host list failed"; status=1
    fi
fi

# 3. One reach document per listed repo. Names can hold spaces, so read them
# one per line.
if [ "$repos" = "all" ] && [ -f "$work/declared.json" ]; then
    repo_list="$("$py" -c 'import json,sys; [print(r["repo"]) for r in json.load(open(sys.argv[1]))["repos"]]' \
        "$work/declared.json")" || { log "cannot list repos"; status=1; repo_list=""; }
else
    repo_list="$(printf '%s\n' $repos)"
fi
while IFS= read -r repo; do
    [ -n "$repo" ] || continue
    if "$rg" --db "$db" reach --repo "$repo" --out "$work/reach.json" >/dev/null </dev/null; then
        "${sdk[@]}" push --config-dir "$node_dir" --kind reach "${drop[@]}" "$work/reach.json" >/dev/null </dev/null \
            || { log "reach push failed for $repo"; status=1; }
    else
        log "reach failed for $repo"; status=1
    fi
done <<< "$repo_list"

# 4. The heartbeat, last, so the hub sees the node's tool versions.
"${sdk[@]}" heartbeat --config-dir "$node_dir" >/dev/null || { log "heartbeat failed"; status=1; }

exit $status
