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
$STD apt install -y ca-certificates curl tar
msg_ok "Installed dependencies"

RELEASE_URL="${PHOTOPHORE_RELEASE_URL:-https://github.com/Phrourios/photophore/archive/refs/tags/v0.3.0.tar.gz}"
PHOTOPHORE_SHA256="${PHOTOPHORE_SHA256:-}"
WORK_DIR="$(mktemp -d /tmp/photophore-install.XXXXXX)"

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
if [[ ! -f "$WORK_DIR/src/scripts/install-appliance.sh" ]]; then
  msg_error "Release archive has no scripts/install-appliance.sh"
  exit 1
fi
msg_ok "Extracted Photophore release"

msg_info "Installing Photophore appliance"
if ! bash "$WORK_DIR/src/scripts/install-appliance.sh" --ingest-bind "$LOCAL_IP"; then
  msg_error "scripts/install-appliance.sh failed; see its output above"
  exit 1
fi
msg_ok "Installed Photophore appliance"
rm -rf "$WORK_DIR"

motd_ssh
customize
cleanup_lxc
