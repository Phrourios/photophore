#!/usr/bin/env bash
# Install Photophore as a system appliance: venv, user, config and two
# systemd services. For a Proxmox LXC, a Raspberry Pi or a plain Debian box.
#
#   sudo ./scripts/install-appliance.sh --ingest-bind 192.168.1.10
#
# Options:
#   --ingest-bind ADDR  LAN address sensors reach (required on first run)
#   --ingest-port PORT  default 8421
#   --port PORT         hub UI port on loopback, default 8420
#   --data DIR          default /var/lib/photophore
#   --source DIR        source tree to install, default the parent of this script
#   --offline WHEELS    install Python packages only from this wheel directory
#
# Re-running upgrades the code and keeps the data and the env file.
set -euo pipefail

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
say() { printf '== %s\n' "$*"; }

[ "$(id -u)" -eq 0 ] || die "run as root: sudo $0 --ingest-bind <address>"

INGEST_BIND=""
INGEST_PORT=8421
PORT=8420
DATA_DIR=/var/lib/photophore
SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WHEELS=""
SET_KEYS=""   # env keys given as flags on this run

while [ $# -gt 0 ]; do
  case "$1" in
    --ingest-bind) INGEST_BIND=${2:?}; SET_KEYS+=" PHOTOPHORE_INGEST_BIND"; shift 2 ;;
    --ingest-port) INGEST_PORT=${2:?}; SET_KEYS+=" PHOTOPHORE_INGEST_PORT"; shift 2 ;;
    --port) PORT=${2:?}; SET_KEYS+=" PHOTOPHORE_PORT"; shift 2 ;;
    --data) DATA_DIR=${2:?}; SET_KEYS+=" PHOTOPHORE_DATA"; shift 2 ;;
    --source) SOURCE=${2:?}; shift 2 ;;
    --offline) WHEELS=${2:?}; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[ -f "$SOURCE/requirements.txt" ] || die "$SOURCE does not look like the Photophore source"
command -v python3 >/dev/null || die "python3 is missing"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' \
  || die "Python 3.12 or newer is required"

# The ingest app refuses wildcard and public binds. Fail early with a clear
# message instead of a service that exits on start.
validate_bind() {
  python3 - "$1" <<'PY'
import ipaddress, sys
try:
    addr = ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit("not an IP address")
if not addr.is_private or addr.is_loopback:
    sys.exit("must be a private LAN address")
PY
}

if [ -f /etc/photophore/photophore.env ]; then
  # An upgrade keeps the values from the first install unless a flag is given.
  # shellcheck disable=SC1091
  . /etc/photophore/photophore.env
  case " $SET_KEYS " in *" PHOTOPHORE_INGEST_BIND "*) ;; *) INGEST_BIND=${PHOTOPHORE_INGEST_BIND:-$INGEST_BIND} ;; esac
  case " $SET_KEYS " in *" PHOTOPHORE_INGEST_PORT "*) ;; *) INGEST_PORT=${PHOTOPHORE_INGEST_PORT:-$INGEST_PORT} ;; esac
  case " $SET_KEYS " in *" PHOTOPHORE_PORT "*) ;; *) PORT=${PHOTOPHORE_PORT:-$PORT} ;; esac
  case " $SET_KEYS " in *" PHOTOPHORE_DATA "*) ;; *) DATA_DIR=${PHOTOPHORE_DATA:-$DATA_DIR} ;; esac
fi
[ -n "$INGEST_BIND" ] || die "first run needs --ingest-bind <LAN address>"
validate_bind "$INGEST_BIND" || die "--ingest-bind is not a private LAN address: $INGEST_BIND"
case "$INGEST_PORT" in *[!0-9]*) die "--ingest-port must be a number" ;; esac
case "$PORT" in *[!0-9]*) die "--port must be a number" ;; esac
case "$DATA_DIR" in /*) ;; *) die "--data must be an absolute path" ;; esac

say "packages"
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends python3-venv ca-certificates
else
  say "apt-get not found; make sure python3-venv is installed"
fi

say "user and directories"
id photophore >/dev/null 2>&1 || useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin photophore
install -d -m 0750 -o photophore -g photophore "$DATA_DIR"
install -d -m 0755 /opt/photophore
# root:photophore so the services can read photophore.env (0640) and the
# integration configs in this folder.
install -d -m 0750 -o root -g photophore /etc/photophore

say "source into /opt/photophore"
tar -C "$SOURCE" \
  --exclude=.git --exclude=.venv --exclude=data --exclude=__pycache__ \
  --exclude='*.pyc' --exclude=wheelhouse --exclude=research_notes \
  -cf - . | tar -C /opt/photophore -xf -
chown -R root:root /opt/photophore

say "virtualenv"
[ -x /opt/photophore/.venv/bin/python ] || python3 -m venv /opt/photophore/.venv
if [ -n "$WHEELS" ]; then
  /opt/photophore/.venv/bin/pip install --disable-pip-version-check -q \
    --no-index --find-links "$WHEELS" -r /opt/photophore/requirements.txt
else
  /opt/photophore/.venv/bin/pip install --disable-pip-version-check -q -r /opt/photophore/requirements.txt
fi

say "tls"
TLS_DIR="$DATA_DIR/tls"
if [ -n "${PHOTOPHORE_TLS_CERT:-}" ] || [ -n "${PHOTOPHORE_TLS_KEY:-}" ]; then
  [ -n "${PHOTOPHORE_TLS_CERT:-}" ] && [ -n "${PHOTOPHORE_TLS_KEY:-}" ] || \
    die "/etc/photophore/photophore.env sets only one of PHOTOPHORE_TLS_CERT and PHOTOPHORE_TLS_KEY; set both or neither"
  TLS_CERT_FILE=$PHOTOPHORE_TLS_CERT
  TLS_KEY_FILE=$PHOTOPHORE_TLS_KEY
  say "keeping configured TLS certificate paths"
else
  TLS_CERT_FILE="$TLS_DIR/hub.crt.pem"
  TLS_KEY_FILE="$TLS_DIR/hub.key.pem"
  install -d -m 0750 -o photophore -g photophore "$TLS_DIR"
  run_ca() {
    if command -v runuser >/dev/null 2>&1; then
      runuser -u photophore -- env PYTHONDONTWRITEBYTECODE=1 PHOTOPHORE_DATA="$DATA_DIR" \
        /opt/photophore/.venv/bin/python /opt/photophore/scripts/photophore_ca.py --dir "$TLS_DIR" "$@"
    else
      env PYTHONDONTWRITEBYTECODE=1 PHOTOPHORE_DATA="$DATA_DIR" \
        /opt/photophore/.venv/bin/python /opt/photophore/scripts/photophore_ca.py --dir "$TLS_DIR" "$@"
    fi
  }
  if [ ! -f "$TLS_DIR/ca.key.pem" ] || [ ! -f "$TLS_DIR/ca.crt.pem" ]; then
    run_ca init >/dev/null
  fi
  if [ ! -f "$TLS_DIR/hub.key.pem" ] || [ ! -f "$TLS_DIR/hub.crt.pem" ]; then
    issue_args=(--name hub --ip "$INGEST_BIND" --ip 127.0.0.1 --dns localhost)
    host_name="$(hostname 2>/dev/null || true)"
    case "$host_name" in
      ''|*[!A-Za-z0-9.-]*) ;;
      *) issue_args+=(--dns "$host_name") ;;
    esac
    run_ca issue "${issue_args[@]}" >/dev/null
  fi
  chown -R photophore:photophore "$TLS_DIR"
  chmod 0750 "$TLS_DIR"
  say "local CA and hub certificate ready in $TLS_DIR"
fi
CA_FILE="$(dirname "$TLS_CERT_FILE")/ca.crt.pem"

say "configuration"
umask 027
ENV_FILE=/etc/photophore/photophore.env
if [ ! -f "$ENV_FILE" ]; then
  cat > "$ENV_FILE" <<EOF
# Written by install-appliance.sh. Edit, then restart the services.
PHOTOPHORE_DATA=$DATA_DIR
PHOTOPHORE_PORT=$PORT
PHOTOPHORE_INGEST_BIND=$INGEST_BIND
PHOTOPHORE_INGEST_PORT=$INGEST_PORT
PHOTOPHORE_TLS_CERT=$TLS_CERT_FILE
PHOTOPHORE_TLS_KEY=$TLS_KEY_FILE
PHOTOPHORE_HTTPS=1
EOF
else
  # An upgrade keeps the file: webhook and other lines stay. Only keys given
  # as flags or missing TLS lines are added.
  set_env_key() {
    local key=$1 value=$2 tmp
    tmp=$(mktemp /etc/photophore/.env.XXXXXX)
    awk -v k="$key" -v v="$value" 'BEGIN{done=0} $0 ~ "^"k"=" {print k"="v; done=1; next} {print} END{if(!done) print k"="v}' "$ENV_FILE" > "$tmp"
    mv "$tmp" "$ENV_FILE"
  }
  for key in $SET_KEYS; do
    case $key in
      PHOTOPHORE_DATA) set_env_key "$key" "$DATA_DIR" ;;
      PHOTOPHORE_PORT) set_env_key "$key" "$PORT" ;;
      PHOTOPHORE_INGEST_BIND) set_env_key "$key" "$INGEST_BIND" ;;
      PHOTOPHORE_INGEST_PORT) set_env_key "$key" "$INGEST_PORT" ;;
    esac
  done
  [ -n "${PHOTOPHORE_TLS_CERT:-}" ] || set_env_key PHOTOPHORE_TLS_CERT "$TLS_CERT_FILE"
  [ -n "${PHOTOPHORE_TLS_KEY:-}" ] || set_env_key PHOTOPHORE_TLS_KEY "$TLS_KEY_FILE"
  [ -n "${PHOTOPHORE_HTTPS:-}" ] || set_env_key PHOTOPHORE_HTTPS 1
  say "kept $ENV_FILE${SET_KEYS:+ (updated:$SET_KEYS)}"
fi
chown root:photophore /etc/photophore/photophore.env
chmod 0640 /etc/photophore/photophore.env

say "services"
install -m 0644 /opt/photophore/deploy/appliance/photophore.service /etc/systemd/system/
install -m 0644 /opt/photophore/deploy/appliance/photophore-ingest.service /etc/systemd/system/
install -m 0644 /opt/photophore/deploy/appliance/photophore-alerts.service /etc/systemd/system/
install -m 0644 /opt/photophore/deploy/appliance/photophore-alerts.timer /etc/systemd/system/
install -m 0644 /opt/photophore/deploy/appliance/photophore-backup.service /etc/systemd/system/
install -m 0644 /opt/photophore/deploy/appliance/photophore-backup.timer /etc/systemd/system/
install -m 0644 /opt/photophore/deploy/appliance/photophore-integrations.service /etc/systemd/system/
install -m 0644 /opt/photophore/deploy/appliance/photophore-integrations.timer /etc/systemd/system/
# Installed, not enabled: it is the only unit that downloads public lists.
install -m 0644 /opt/photophore/deploy/appliance/photophore-intel.service /etc/systemd/system/
install -m 0644 /opt/photophore/deploy/appliance/photophore-intel.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now photophore.service photophore-ingest.service >/dev/null
# On an upgrade the services are already running the old code, and enable
# --now does not restart them. Restart, so the new code and its migrations run.
systemctl try-restart photophore.service photophore-ingest.service
systemctl enable --now photophore-alerts.timer photophore-backup.timer photophore-integrations.timer >/dev/null
sleep 2
systemctl is-active --quiet photophore.service || die "photophore.service did not start; see journalctl -u photophore"
systemctl is-active --quiet photophore-ingest.service || die "photophore-ingest.service did not start; see journalctl -u photophore-ingest"

# An upgrade that changes the derivation rules stops the fold until an admin
# rebuilds. The installer upgrade is that admin action: rebuild here so an
# unattended hub does not sit paused. Safe on a fresh install (rules current).
say "findings"
if [ -f "$DATA_DIR/photophore.db" ] && command -v runuser >/dev/null 2>&1; then
  runuser -u photophore -m -- /usr/bin/env PHOTOPHORE_DATA="$DATA_DIR" PYTHONDONTWRITEBYTECODE=1 \
    /opt/photophore/.venv/bin/python /opt/photophore/scripts/rebuild_findings.py ||
    say "findings rebuild did not run; open the Findings page and rebuild"
else
  say "skipped findings rebuild (no database or runuser)"
fi

cat <<EOF

Photophore is running.
  setup:   https://127.0.0.1:$PORT/setup
  ingest:  https://$INGEST_BIND:$INGEST_PORT  (sensors only)
  CA:      $CA_FILE  (copy to each sensor as sensor.ca_file)
  data:    $DATA_DIR
  config:  /etc/photophore/photophore.env

Both listeners use TLS 1.3. Trust the local CA on any client that opens the
hub, and give the CA file to every sensor. A sensor on another host uses
https:// with sensor.ca_file.

Open the setup page through one of these, never a public bind:
  ssh -N -L $PORT:127.0.0.1:$PORT <user>@<this-box>
  tailscale serve --bg --https=$PORT https+insecure://127.0.0.1:$PORT

For a tailnet name, reissue the hub certificate with that DNS name:
  /opt/photophore/.venv/bin/python /opt/photophore/scripts/photophore_ca.py \\
    --dir $TLS_DIR issue --name hub --dns <name> --ip $INGEST_BIND --ip 127.0.0.1 --force

Next: register a sensor on the Sensors page, then install it on its own host.
EOF
