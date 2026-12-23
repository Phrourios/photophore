#!/usr/bin/env bash
# Build and push the multi-arch Photophore image to Docker Hub.
#
#   scripts/publish-image.sh --dry-run          # print the command, do nothing
#   scripts/publish-image.sh                    # build, push and sign <version>, and latest
#                                               unless it is a prerelease
#   scripts/publish-image.sh --sbom --provenance 0.1.1
#
# Run `docker login` as the same user that runs this script first. The
# script reads the Docker client config only to confirm that a registry
# login exists. It never takes a token or password as an argument, and it
# never prints one.
#
# The pushed image digest is signed with cosign. Set PHOTOPHORE_COSIGN_KEY
# to a cosign private key file for key-based signing, or leave it unset for
# keyless signing. Pass --no-sign only for a local test build.
#
# Environment:
#   DOCKER             docker command, default "docker"
#   COSIGN             cosign command, default "cosign"
#   PHOTOPHORE_COSIGN_KEY  cosign private key path (name only, never printed)
#   PHOTOPHORE_IMAGE   image name, default "docker.io/ttindall/photophore"
#   DOCKER_CONFIG      Docker client config directory, as the docker CLI reads it

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${PHOTOPHORE_IMAGE:-docker.io/ttindall/photophore}"
DOCKER="${DOCKER:-docker}"
REGISTRY_KEYS="docker.io https://index.docker.io/v1/ registry-1.docker.io https://registry-1.docker.io"

dry_run=0
want_sbom=0
want_provenance=0
want_sign=1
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
        --sign) want_sign=1 ;;
        --no-sign) want_sign=0 ;;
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

cosign_key="${PHOTOPHORE_COSIGN_KEY:-}"
COSIGN="${COSIGN:-cosign}"
IFS=' ' read -r -a cosign_cmd <<< "$COSIGN"
if [ "$want_sign" -eq 1 ] && [ "$dry_run" -eq 0 ]; then
    if [ "${#cosign_cmd[@]}" -eq 0 ] || ! command -v "${cosign_cmd[0]}" >/dev/null 2>&1; then
        refuse "cosign not found; install cosign, set COSIGN, or pass --no-sign for a dev build"
    fi
    if [ -n "$cosign_key" ] && [ ! -r "$cosign_key" ]; then
        refuse "PHOTOPHORE_COSIGN_KEY file is not readable"
    fi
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
    --tag "$IMAGE:$version")
tags="$IMAGE:$version"
# A prerelease (0.4.0rc3, 0.4.0-beta1) never moves "latest".
case "$version" in
    *[a-zA-Z]*) ;;
    *) cmd+=(--tag "$IMAGE:latest"); tags="$tags and $IMAGE:latest" ;;
esac
if [ "$want_sbom" -eq 1 ]; then
    cmd+=(--sbom=true)
fi
if [ "$want_provenance" -eq 1 ]; then
    cmd+=(--provenance=mode=max)
fi
meta="$(mktemp)"
trap 'rm -f "$meta"' EXIT
cmd+=(--metadata-file "$meta" --push "$ROOT")

printf 'publish-image: %s\n' "$IMAGE:$version"
printf 'plan:'
printf ' %q' "${cmd[@]}"
printf '\n'
if [ "$want_sign" -eq 1 ]; then
    if [ -n "$cosign_key" ]; then
        printf 'sign: %q sign --yes --key %q %q\n' "${cosign_cmd[*]}" "$cosign_key" "$IMAGE@<digest>"
    else
        printf 'sign: %q sign --yes %q\n' "${cosign_cmd[*]}" "$IMAGE@<digest>"
    fi
fi

if [ "$dry_run" -eq 1 ]; then
    echo "publish-image: dry run, nothing built or pushed"
    exit 0
fi

"${docker_cmd[@]}" buildx version >/dev/null 2>&1 || refuse "docker buildx is not available"
"${cmd[@]}"
digest="$(python3 - "$meta" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except (OSError, ValueError):
    sys.exit(0)
value = data.get("containerimage.digest")
if not value:
    descriptor = data.get("containerimage.descriptor") or {}
    value = descriptor.get("digest") if isinstance(descriptor, dict) else None
print(value or "")
PY
)"
case "$digest" in
    sha256:*) ;;
    *) refuse "pushed image digest is missing from buildx metadata" ;;
esac

if [ "$want_sign" -eq 1 ]; then
    ref="$IMAGE@$digest"
    if [ -n "$cosign_key" ]; then
        "${cosign_cmd[@]}" sign --yes --key "$cosign_key" "$ref"
    else
        "${cosign_cmd[@]}" sign --yes "$ref"
    fi
    echo "publish-image: signed $ref"
fi
echo "publish-image: pushed $tags ($digest)"
