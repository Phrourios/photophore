#!/usr/bin/env bash
# Install the Photophore hub from this checkout into a private venv.
#
#   ./scripts/install.sh [--data-dir DIR] [--port PORT]
#
# The installer never uses sudo and never downloads. It reuses an existing
# venv, and dependencies must already be present: either importable from the
# interpreter (the venv sees system site packages), or as wheels in
# ./wheelhouse or in the directory named by PHOTOPHORE_WHEELHOUSE. Running it
# again is safe: paths, the env file and the launchers are rewritten in place.
#
# XDG paths are honoured:
#   install root  ${XDG_DATA_HOME:-$HOME/.local/share}/photophore
#   data dir      <install root>/data, unless --data-dir is given
#   env file      ${XDG_CONFIG_HOME:-$HOME/.config}/photophore/env
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/install.sh [--data-dir DIR] [--port PORT]

  --data-dir DIR   where the database and drops live (default: XDG data dir)
  --port PORT      loopback port for the hub (default: 8420)
  -h, --help       show this help

The installer creates a venv, writes a launcher and prints the next three
commands. It does not use sudo and does not download anything.
EOF
}

die() {
    printf 'install: %s\n' "$*" >&2
    exit 1
}

if [ "$(id -u)" -eq 0 ]; then
    die "do not run as root; run as the user who will own the hub"
fi

DATA_DIR=""
PORT=8420
while [ $# -gt 0 ]; do
    case "$1" in
        --data-dir)
            [ $# -ge 2 ] || die "--data-dir needs a directory"
            DATA_DIR=$2
            shift 2
            ;;
        --data-dir=*)
            DATA_DIR=${1#*=}
            shift
            ;;
        --port)
            [ $# -ge 2 ] || die "--port needs a number"
            PORT=$2
            shift 2
            ;;
        --port=*)
            PORT=${1#*=}
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1 (see --help)"
            ;;
    esac
done

case "$PORT" in
    ''|*[!0-9]*) die "--port must be a whole number" ;;
esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "--port must be 1 to 65535"

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
[ -f "$ROOT/app/main.py" ] || die "$ROOT does not look like a Photophore checkout"

case "$DATA_DIR" in
    "~/"*) DATA_DIR=$HOME/${DATA_DIR#~/} ;;
esac

XDG_DATA_HOME=${XDG_DATA_HOME:-$HOME/.local/share}
XDG_CONFIG_HOME=${XDG_CONFIG_HOME:-$HOME/.config}
PREFIX=$XDG_DATA_HOME/photophore
VENV=$PREFIX/venv
BIN_DIR=$PREFIX/bin
CONF_DIR=$XDG_CONFIG_HOME/photophore
ENV_FILE=$CONF_DIR/env
DATA_DIR=${DATA_DIR:-${PHOTOPHORE_DATA:-$PREFIX/data}}

PY=${PYTHON:-python3}
command -v "$PY" >/dev/null 2>&1 || die "python3 was not found"
"$PY" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' \
    || die "Python 3.12 or newer is needed; $PY is $("$PY" -c 'import sys; print("%d.%d" % sys.version_info[:2])').
Install a newer python3 (Debian 13, Ubuntu 24.04, Fedora and Rocky 10 ship one),
set PYTHON=/path/to/python3.12, or use Docker Compose instead:
docs/QUICKSTART.md, Docker Compose tab."

mkdir -p "$PREFIX" "$DATA_DIR" "$CONF_DIR" "$BIN_DIR"

if [ ! -x "$VENV/bin/python" ]; then
    echo "Creating venv at $VENV"
    # system site packages let an offline host reuse modules it already has.
    "$PY" -m venv --system-site-packages "$VENV" \
        || die "$PY could not create a venv. On Debian and Ubuntu install the venv
module first: sudo apt install python3-venv. Then run this installer again."
fi

missing=""
check_modules() {
    local mod
    missing=""
    for mod in fastapi uvicorn jinja2 httpx bcrypt cryptography multipart; do
        "$VENV/bin/python" -c "import $mod" >/dev/null 2>&1 || missing="$missing $mod"
    done
}
check_modules

if [ -n "$missing" ]; then
    WHEELS=${PHOTOPHORE_WHEELHOUSE:-$ROOT/wheelhouse}
    if [ -d "$WHEELS" ]; then
        echo "Installing dependencies from $WHEELS (offline)."
        "$VENV/bin/python" -m pip install --disable-pip-version-check --no-index \
            --find-links "$WHEELS" -r "$ROOT/requirements.txt"
        check_modules
    fi
fi

if [ -n "$missing" ]; then
    die "the venv is missing:$missing
This installer never downloads. A first install needs one pip step, which
downloads the pinned dependencies and checks their hashes:

  $VENV/bin/pip install --require-hashes -r $ROOT/requirements.lock.txt

Then run this installer again. For an offline host, put the wheels in
$ROOT/wheelhouse or set PHOTOPHORE_WHEELHOUSE to a wheel directory."
fi

umask 077
TLS_DIR="$DATA_DIR/tls"
if [ ! -f "$TLS_DIR/ca.key.pem" ] || [ ! -f "$TLS_DIR/ca.crt.pem" ]; then
    "$VENV/bin/python" "$ROOT/scripts/photophore_ca.py" --dir "$TLS_DIR" init >/dev/null
fi
if [ ! -f "$TLS_DIR/hub.key.pem" ] || [ ! -f "$TLS_DIR/hub.crt.pem" ]; then
    issue_args=(--name hub --ip 127.0.0.1 --dns localhost)
    host_name="$(hostname 2>/dev/null || true)"
    case "$host_name" in
        ''|*[!A-Za-z0-9.-]*) ;;
        *) issue_args+=(--dns "$host_name") ;;
    esac
    "$VENV/bin/python" "$ROOT/scripts/photophore_ca.py" --dir "$TLS_DIR" issue "${issue_args[@]}" >/dev/null
fi
chmod 700 "$TLS_DIR"

cat > "$ENV_FILE" <<EOF
# Generated by $ROOT/scripts/install.sh. Re-run the installer to update it.
PHOTOPHORE_DATA=$DATA_DIR
PHOTOPHORE_PORT=$PORT
PHOTOPHORE_TLS_CERT=$TLS_DIR/hub.crt.pem
PHOTOPHORE_TLS_KEY=$TLS_DIR/hub.key.pem
PHOTOPHORE_HTTPS=1
EOF
chmod 600 "$ENV_FILE"

write_launcher() {
    local name=$1
    shift
    cat > "$BIN_DIR/$name" <<EOF
#!/usr/bin/env bash
# Generated by $ROOT/scripts/install.sh.
set -euo pipefail
set -a
. "$ENV_FILE"
set +a
cd "$ROOT"
exec "$VENV/bin/python" $*
EOF
    chmod 755 "$BIN_DIR/$name"
}

write_launcher photophore scripts/run_hub.py
write_launcher photophore-ingest scripts/run_ingest.py

cat <<EOF
Photophore is installed.

  checkout: $ROOT
  venv:     $VENV
  data:     $DATA_DIR
  env:      $ENV_FILE
  hub port: $PORT (127.0.0.1 only, TLS 1.3)
  CA:       $TLS_DIR/ca.crt.pem

Trust the local CA on this machine or the client that opens the hub.
A sensor on the same host uses https://127.0.0.1:8421 with sensor.ca_file
set to the CA path. For a sensor on another host, bind the ingest app to one
private LAN address and reissue the certificate with that --ip value
(docs/DEPLOY.md).

Next three commands:
  $BIN_DIR/photophore
  $BIN_DIR/photophore-ingest
  xdg-open https://127.0.0.1:$PORT/setup
EOF
