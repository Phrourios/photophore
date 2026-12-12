#!/usr/bin/env bash
# Build the Photophore documentation site into site/.
# Creates .venv-docs/ on the first run and installs the pinned theme.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$ROOT/.venv-docs"
PIN="mkdocs-material==9.8.2"

if [ ! -x "$VENV/bin/python" ]; then
  echo "docs: creating $VENV"
  python3 -m venv "$VENV"
fi

if ! "$VENV/bin/python" -c "import material" >/dev/null 2>&1; then
  echo "docs: installing $PIN (network needed once)"
  "$VENV/bin/pip" install --disable-pip-version-check "$PIN"
fi

cd "$ROOT"
# Non-strict: existing docs link to files outside docs_dir. The warnings are
# printed and do not stop the build.
"$VENV/bin/mkdocs" build --clean
echo "docs: built $ROOT/site/index.html"
