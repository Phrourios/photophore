#!/usr/bin/env bash
# Regenerate the hub and site icons from the one brand SVG.
# Source: docs/brand/favicon.svg. Run from anywhere; paths resolve from the repo root.
# Needs rsvg-convert and ImageMagick 7 (magick).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SVG="$ROOT/docs/brand/favicon.svg"
OUT="$ROOT/static/icons"
SITE="$ROOT/web/assets"
BASE="#050d1a"

mkdir -p "$OUT" "$SITE"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if [ ! -f "$SVG" ]; then
  echo "missing source art: $SVG" >&2
  exit 1
fi

render() {
  rsvg-convert -w "$1" -h "$1" -o "$2" "$SVG"
}

# The vector favicon ships as-is so browsers that prefer SVG get the same mark.
cp "$SVG" "$OUT/favicon.svg"

# Multi-size ICO: 16, 32 and 48 pixels.
for size in 16 32 48; do
  render "$size" "$tmp/favicon-$size.png"
done
magick "$tmp/favicon-16.png" "$tmp/favicon-32.png" "$tmp/favicon-48.png" "$OUT/favicon.ico"

# Full-bleed icon: the mark scaled into the 80 percent safe zone (the maskable
# spec keeps content inside a circle of 80 percent of the canvas) on the base
# color, so Android and iOS can mask the icon without cropping the mark.
full_bleed() {
  local size="$1" dest="$2" art
  art=$(( size * 62 / 100 ))
  render "$size" "$tmp/art-$size.png"
  magick -size "${size}x${size}" "xc:$BASE" \
    \( "$tmp/art-$size.png" -resize "${art}x${art}" \) -gravity center -composite \
    -strip "$dest"
}

render 192 "$OUT/icon-192.png"
render 512 "$OUT/icon-512.png"
full_bleed 512 "$OUT/icon-maskable-512.png"
full_bleed 180 "$OUT/apple-touch-icon.png"

# The public site already links favicon.svg. iOS needs a PNG touch icon.
cp "$OUT/apple-touch-icon.png" "$SITE/apple-touch-icon.png"

# One shared icon for the community-scripts catalog tile.
cp "$OUT/icon-512.png" "$ROOT/deploy/community-scripts/photophore.png"

echo "icons written to $OUT, $SITE and deploy/community-scripts"
