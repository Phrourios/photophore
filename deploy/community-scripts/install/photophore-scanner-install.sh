#!/usr/bin/env bash

# Copyright (c) 2026 Phrourios
# License: MIT | https://github.com/community-scripts/ProxmoxVE/raw/main/LICENSE
# Source: https://github.com/Phrourios/photophore

source /dev/stdin <<<"$FUNCTIONS_FILE_PATH"
color
verb_ip6
catch_errors
setting_up_container
network_check
update_os

msg_info "Installing dependencies"
$STD apt install -y ca-certificates curl nmap python3 tar
msg_ok "Installed dependencies"

RELEASE_URL="${PHOTOPHORE_RELEASE_URL:-https://github.com/Phrourios/photophore/archive/refs/tags/v0.3.0.tar.gz}"
PHOTOPHORE_SHA256="${PHOTOPHORE_SHA256:-}"
WORK_DIR="$(mktemp -d /tmp/photophore-scanner-install.XXXXXX)"

msg_info "Downloading Photophore release"
if ! curl -fsSL --retry 3 --retry-delay 1 --connect-timeout 10 "$RELEASE_URL" -o "$WORK_DIR/release.tar.gz"; then
  msg_error "Failed to download $RELEASE_URL"
  exit 1
fi
msg_ok "Downloaded Photophore release"

if [[ -n "$PHOTOPHORE_SHA256" ]]; then
  msg_info "Verifying checksum"
  if ! printf '%s  %s\n' "$PHOTOPHORE_SHA256" "$WORK_DIR/release.tar.gz" | sha256sum -c --status -; then
    msg_error "Checksum mismatch for $RELEASE_URL; expected $PHOTOPHORE_SHA256"
    exit 1
  fi
  msg_ok "Verified checksum"
fi

msg_info "Extracting Photophore release"
mkdir -p "$WORK_DIR/src"
if ! tar -xzf "$WORK_DIR/release.tar.gz" -C "$WORK_DIR/src" --strip-components=1; then
  msg_error "Failed to extract $RELEASE_URL"
  exit 1
fi
if [[ ! -d "$WORK_DIR/src/sensors/scanner/photophore_scanner" ]]; then
  msg_error "Release archive has no sensors/scanner/photophore_scanner"
  exit 1
fi
msg_ok "Extracted Photophore release"

msg_info "Creating scanner user and directories"
id photophore >/dev/null 2>&1 || useradd --system --home /var/lib/photophore-scanner --shell /usr/sbin/nologin photophore
install -d -m 0755 /opt/photophore-scanner
install -d -m 0750 -o root -g photophore /etc/photophore-scanner
install -d -m 0750 -o photophore -g photophore /var/lib/photophore-scanner
msg_ok "Created scanner user and directories"

msg_info "Installing scanner package"
cp -a "$WORK_DIR/src/sensors/scanner/photophore_scanner" /opt/photophore-scanner/
cp -a "$WORK_DIR/src/sensors/scanner/checks" /opt/photophore-scanner/
chown -R root:root /opt/photophore-scanner
find /opt/photophore-scanner -type d -name __pycache__ -prune -exec rm -rf {} +
install -m 0644 "$WORK_DIR/src/sensors/scanner/deploy/photophore-scanner.service" /etc/systemd/system/
install -m 0644 "$WORK_DIR/src/sensors/scanner/deploy/photophore-scanner.timer" /etc/systemd/system/
msg_ok "Installed scanner package"

msg_info "Writing scanner config"
cat <<'EOF' >/etc/photophore-scanner/scanner.toml
# Photophore scanner config, written by the Proxmox helper script.
# Edit it before the first run. No key is shipped with this container.

[sensor]
name = "scanner-1"                          # as registered on the hub's Sensors page
# Plain HTTP is for sensors on the hub host only. For a remote sensor use
# https:// with ca_file, or keep this line with allow_plaintext = true.
hub_url = "http://192.168.1.10:8421"        # the hub's ingest address, not the hub UI
allow_plaintext = true                      # the appliance hub serves plain HTTP until TLS is set up;
                                            # then use https, set ca_file and remove this line
key_file = "/etc/photophore-scanner/key"    # paste the key the Sensors page showed once; mode 600
state_dir = "/var/lib/photophore-scanner"

[scope]
# The scanner touches nothing outside include. deny wins over include.
include = ["192.168.1.0/24"]
deny = ["192.168.1.184"]

[scan]
top_ports = 1000        # most common TCP ports, plus extra_ports
extra_ports = [1234, 3000, 5000, 5001, 7860, 8000, 8080, 8188, 8888, 9090, 11434]
timing = 3              # nmap -T, 1 to 4
max_rate = 300          # packets per second, 10 to 2000
privileged = true       # SYN scan with CAP_NET_RAW; false = connect scan
EOF
chown root:photophore /etc/photophore-scanner/scanner.toml
chmod 0640 /etc/photophore-scanner/scanner.toml
systemctl daemon-reload
msg_ok "Wrote scanner config"
rm -rf "$WORK_DIR"

motd_ssh
customize
cleanup_lxc

echo -e "${INFO}${YW}The scanner is installed but not started, because it has no key yet.${CL}"
echo -e "${INFO}${YW}Next steps:${CL}"
echo -e "${TAB}${BGN}1. On the hub, open Sensors and register this scanner with ${LOCAL_IP} as its source.${CL}"
echo -e "${TAB}${BGN}2. Copy the key shown once, then on this container:${CL}"
echo -e "${TAB}${BGN}   install -m 600 -o photophore -g photophore /root/scanner.key /etc/photophore-scanner/key${CL}"
echo -e "${TAB}${BGN}3. Edit /etc/photophore-scanner/scanner.toml: set hub_url (https:// for a remote hub), the scope, and the key.${CL}"
echo -e "${TAB}${BGN}4. systemctl enable --now photophore-scanner.timer${CL}"
