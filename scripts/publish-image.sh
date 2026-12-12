#!/usr/bin/env bash
# Build and push the multi-arch Photophore image to Docker Hub.
#
#   scripts/publish-image.sh --dry-run          # print the command, do nothing
#   scripts/publish-image.sh                    # build and push <version> and latest
#   scripts/publish-image.sh --sbom --provenance 0.1.1
#
# Run `docker login` as the same user that runs this script first. The
# script reads the Docker client config only to confirm that a registry
# login exists. It never takes a token or password as an argument, and it
# never prints one.
#
# Environment:
#   DOCKER             docker command, default "docker"
#   PHOTOPHORE_IMAGE   image name, default "docker.io/trevintindall/photophore"
#   DOCKER_CONFIG      Docker client config directory, as the docker CLI reads it

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${PHOTOPHORE_IMAGE:-docker.io/trevintindall/photophore}"
DOCKER="${DOCKER:-docker}"
REGISTRY_KEYS="docker.io https://index.docker.io/v1/ registry-1.docker.io https://registry-1.docker.io"

dry_run=0
want_sbom=0
want_provenance=0
version=""

usage() {
    sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

refuse() {
    echo "publish-image: $*" >&2
    exit 2
}

for arg in "$@"; do
    case "$arg" in
        --dry-run) dry_run=1 ;;
        --sbom) want_sbom=1 ;;
        --provenance) want_provenance=1 ;;
        -h|--help) usage; exit 0 ;;
        --token|--token=*|--password|--password=*|--password-stdin)
            refuse "credentials are not accepted here; run docker login first" ;;
        -*)
            refuse "unknown flag $arg" ;;
        *)
            [ -z "$version" ] || refuse "give at most one version"
            version="$arg"
            ;;
    esac
done

if [ -z "$version" ]; then
    version="$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$ROOT/app/version.py")"
fi
[ -n "$version" ] || refuse "cannot read the version from app/version.py; pass one"
case "$version" in
    *[!0-9A-Za-z.+-]*|.*|*.) refuse "invalid version $version" ;;
esac

IFS=' ' read -r -a docker_cmd <<< "$DOCKER"
[ "${#docker_cmd[@]}" -gt 0 ] || refuse "docker not found; set DOCKER"
command -v "${docker_cmd[0]}" >/dev/null 2>&1 || refuse "${docker_cmd[0]} not found; set DOCKER"

# Login check: the Docker config must carry a Docker Hub entry, or a
# credential helper. This reads only the keys, never a value. When DOCKER
# starts with sudo, read the root config the login wrote.
parse_cfg() {
    python3 - "$1" "$REGISTRY_KEYS" <<'PY'
import json, sys

cfg, keys = sys.argv[1], sys.argv[2].split()
try:
    data = json.load(open(cfg, encoding="utf-8"))
except (OSError, ValueError):
    sys.exit(1)
if data.get("credsStore") or data.get("credHelpers"):
    sys.exit(0)
auths = data.get("auths") or {}
if set(auths) & set(keys):
    sys.exit(0)
sys.exit(1)
PY
}

logged_in() {
    case "$DOCKER" in
        sudo*)
            local cfg
            cfg="$(sudo -n sh -c 'printf %s "${DOCKER_CONFIG:-$HOME/.docker}/config.json"' 2>/dev/null)" || return 1
            sudo -n test -f "$cfg" || return 1
            sudo -n python3 - "$cfg" "$REGISTRY_KEYS" <<'PY'
import json, sys

cfg, keys = sys.argv[1], sys.argv[2].split()
try:
    data = json.load(open(cfg, encoding="utf-8"))
except (OSError, ValueError):
    sys.exit(1)
if data.get("credsStore") or data.get("credHelpers"):
    sys.exit(0)
auths = data.get("auths") or {}
if set(auths) & set(keys):
    sys.exit(0)
sys.exit(1)
PY
            ;;
        *)
            local cfg="${DOCKER_CONFIG:-$HOME/.docker}/config.json"
            [ -f "$cfg" ] || return 1
            parse_cfg "$cfg"
            ;;
    esac
}

if [ "$dry_run" -eq 0 ] && ! logged_in; then
    refuse "no Docker Hub login found; run docker login first, or use --dry-run"
fi

git_ref="unknown"
if command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --short HEAD >/dev/null 2>&1; then
    git_ref="$(git -C "$ROOT" rev-parse --short HEAD)"
    if [ -n "$(git -C "$ROOT" status --porcelain)" ]; then
        echo "publish-image: warning: working tree has uncommitted changes" >&2
    fi
fi
build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cmd=("${docker_cmd[@]}" buildx build
    --file "$ROOT/Containerfile"
    --platform linux/amd64,linux/arm64
    --build-arg "VERSION=$version"
    --build-arg "VCS_REF=$git_ref"
    --build-arg "BUILD_DATE=$build_date"
    --tag "$IMAGE:$version"
    --tag "$IMAGE:latest")
if [ "$want_sbom" -eq 1 ]; then
    cmd+=(--sbom=true)
fi
if [ "$want_provenance" -eq 1 ]; then
    cmd+=(--provenance=mode=max)
fi
cmd+=(--push "$ROOT")

printf 'publish-image: %s\n' "$IMAGE:$version"
printf 'plan:'
printf ' %q' "${cmd[@]}"
printf '\n'

if [ "$dry_run" -eq 1 ]; then
    echo "publish-image: dry run, nothing built or pushed"
    exit 0
fi

"${docker_cmd[@]}" buildx version >/dev/null 2>&1 || refuse "docker buildx is not available"
"${cmd[@]}"
echo "publish-image: pushed $IMAGE:$version and $IMAGE:latest"
