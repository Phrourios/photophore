#!/usr/bin/env bash
# Sign or verify a Photophore release.
#
# Sign mode:
#   scripts/release-sign.sh --version X.Y.Z --digest sha256:<64hex> \
#       --dir dist [--artifact FILE ...] --tag \
#       --cosign-key cosign.key --cosign-pub cosign.pub \
#       [--gpg-key KEYID] [--image docker.io/ttindall/photophore]
#
# Verify mode (downloaded artifacts):
#   scripts/release-sign.sh --verify-only --version X.Y.Z \
#       --digest sha256:<64hex> --dir dist --tag \
#       --cosign-key cosign.key --cosign-pub cosign.pub
#
# Keyless signing uses --keyless plus --certificate-identity and
# --certificate-oidc-issuer. No key value, token or passphrase is printed.
# The sign mode writes image-digest.txt, SHA256SUMS and SHA256SUMS.asc in
# the release directory, signs the image digest with cosign, signs an
# annotated git tag when --tag is given, and verifies each result.

set -euo pipefail

IMAGE="${PHOTOPHORE_IMAGE:-docker.io/ttindall/photophore}"
COSIGN="${COSIGN:-cosign}"
VERSION=""
DIGEST=""
OUT="dist"
VERIFY_ONLY=0
MAKE_TAG=0
GPG_KEY="${PHOTOPHORE_GPG_KEY:-}"
COSIGN_KEY="${PHOTOPHORE_COSIGN_KEY:-}"
COSIGN_PUB="${PHOTOPHORE_COSIGN_PUB:-}"
KEYLESS=0
IDENTITY=""
ISSUER=""
ARTIFACTS=()

usage() {
    sed -n '2,23p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

die() {
    echo "release-sign: $*" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION=${2:?}; shift 2 ;;
        --digest) DIGEST=${2:?}; shift 2 ;;
        --dir) OUT=${2:?}; shift 2 ;;
        --artifact) ARTIFACTS+=("${2:?}"); shift 2 ;;
        --image) IMAGE=${2:?}; shift 2 ;;
        --gpg-key) GPG_KEY=${2:?}; shift 2 ;;
        --cosign-key) COSIGN_KEY=${2:?}; shift 2 ;;
        --cosign-pub) COSIGN_PUB=${2:?}; shift 2 ;;
        --keyless) KEYLESS=1; shift ;;
        --certificate-identity) IDENTITY=${2:?}; shift 2 ;;
        --certificate-oidc-issuer) ISSUER=${2:?}; shift 2 ;;
        --tag) MAKE_TAG=1; shift ;;
        --verify-only) VERIFY_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

[ -n "$VERSION" ] || die "--version is required"
case "$VERSION" in
    *[!0-9A-Za-z.+-]*|.*|*.) die "invalid version $VERSION" ;;
esac
case "$DIGEST" in
    sha256:*) ;;
    *) die "--digest must be sha256:<64 hex characters>" ;;
esac
case "${DIGEST#sha256:}" in
    *[!0-9a-f]*|"") die "--digest must be sha256:<64 hex characters>" ;;
esac
[ "${#DIGEST}" -eq 71 ] || die "--digest must be sha256:<64 hex characters>"
[ -d "$OUT" ] || die "release directory not found: $OUT"

verify_cosign() {
    local ref="$1"
    if [ "$KEYLESS" -eq 1 ]; then
        [ -n "$IDENTITY" ] && [ -n "$ISSUER" ] \
            || die "--keyless needs --certificate-identity and --certificate-oidc-issuer"
        "$COSIGN" verify --certificate-identity "$IDENTITY" \
            --certificate-oidc-issuer "$ISSUER" "$ref"
    else
        [ -n "$COSIGN_KEY" ] && [ -n "$COSIGN_PUB" ] \
            || die "key-based signing needs --cosign-key and --cosign-pub, or use --keyless"
        [ -r "$COSIGN_KEY" ] || die "cosign key file is not readable"
        [ -r "$COSIGN_PUB" ] || die "cosign public key file is not readable"
        "$COSIGN" verify --key "$COSIGN_PUB" "$ref"
    fi
}

sign_cosign() {
    local ref="$1"
    if [ "$KEYLESS" -eq 1 ]; then
        "$COSIGN" sign --yes "$ref"
    else
        "$COSIGN" sign --yes --key "$COSIGN_KEY" "$ref"
    fi
}

verify_artifacts() {
    local ref="$IMAGE@$DIGEST"
    [ -f "$OUT/image-digest.txt" ] || die "missing $OUT/image-digest.txt"
    [ "$(tr -d '\r\n' < "$OUT/image-digest.txt")" = "$ref" ] \
        || die "image-digest.txt does not match $ref"
    [ -f "$OUT/SHA256SUMS" ] || die "missing $OUT/SHA256SUMS"
    [ -f "$OUT/SHA256SUMS.asc" ] || die "missing $OUT/SHA256SUMS.asc"
    (cd "$OUT" && sha256sum -c SHA256SUMS)
    gpg --batch --verify "$OUT/SHA256SUMS.asc" "$OUT/SHA256SUMS"
    if [ "$MAKE_TAG" -eq 1 ]; then
        git tag -v "v$VERSION"
    fi
    verify_cosign "$ref"
}

if [ "$VERIFY_ONLY" -eq 1 ]; then
    verify_artifacts
    echo "release-sign: verified $IMAGE@$DIGEST and $OUT/SHA256SUMS"
    exit 0
fi

command -v "$COSIGN" >/dev/null 2>&1 || die "cosign not found; install cosign or set COSIGN"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum not found"
command -v gpg >/dev/null 2>&1 || die "gpg not found"

if [ "$MAKE_TAG" -eq 1 ]; then
    git rev-parse --git-dir >/dev/null 2>&1 || die "--tag needs a git checkout"
fi

if [ "${#ARTIFACTS[@]}" -eq 0 ]; then
    while IFS= read -r path; do
        name="$(basename "$path")"
        case "$name" in
            SHA256SUMS|SHA256SUMS.asc|image-digest.txt) continue ;;
            *) ARTIFACTS+=("$path") ;;
        esac
    done < <(find "$OUT" -maxdepth 1 -type f | sort)
fi

names=()
for artifact in "${ARTIFACTS[@]}"; do
    name="$(basename "$artifact")"
    if [ -f "$OUT/$name" ]; then
        artifact="$OUT/$name"
    fi
    [ -f "$artifact" ] || die "artifact not found: $name"
    [ "$(cd "$(dirname "$artifact")" && pwd -P)" = "$(cd "$OUT" && pwd -P)" ] \
        || die "artifact must be in $OUT: $artifact"
    names+=("$name")
done

ref="$IMAGE@$DIGEST"
printf '%s\n' "$ref" > "$OUT/image-digest.txt"
(
    cd "$OUT"
    sha256sum image-digest.txt "${names[@]}" > SHA256SUMS
)
if [ -n "$GPG_KEY" ]; then
    gpg --yes --armor --detach-sign --local-user "$GPG_KEY" \
        --output "$OUT/SHA256SUMS.asc" "$OUT/SHA256SUMS"
else
    gpg --yes --armor --detach-sign --output "$OUT/SHA256SUMS.asc" "$OUT/SHA256SUMS"
fi

sign_cosign "$ref"

if [ "$MAKE_TAG" -eq 1 ]; then
    tag="v$VERSION"
    if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
        git tag -v "$tag"
    else
        if [ -n "$GPG_KEY" ]; then
            git tag -s -a -u "$GPG_KEY" -m "Photophore $VERSION" "$tag"
        else
            git tag -s -a -m "Photophore $VERSION" "$tag"
        fi
        git tag -v "$tag"
    fi
fi

verify_artifacts
echo "release-sign: signed and verified $ref and $OUT/SHA256SUMS"
