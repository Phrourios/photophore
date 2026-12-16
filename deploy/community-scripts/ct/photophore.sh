#!/usr/bin/env bash
_cs_boot="${COMMUNITY_SCRIPTS_CORE_DIR:-$(dirname "${BASH_SOURCE[0]}")/../../core}/core/build.func"
source "$_cs_boot" 2>/dev/null || source <(curl -fsSL "${COMMUNITY_SCRIPTS_CORE_URL:-https://raw.githubusercontent.com/community-scripts/core/main}/core/build.func")
# Copyright (c) 2026 Phrourios
# License: MIT | https://github.com/community-scripts/ProxmoxVE/raw/main/LICENSE
# Source: https://github.com/Phrourios/photophore

APP="Photophore"
var_tags="${var_tags:-security;monitoring}"
var_cpu="${var_cpu:-1}"
var_ram="${var_ram:-512}"
var_disk="${var_disk:-4}"
var_os="${var_os:-debian}"
var_version="${var_version:-13}"
var_arm64="${var_arm64:-no}"
var_unprivileged="${var_unprivileged:-1}"

header_info "$APP"
variables
color
catch_errors

function update_script() {
  header_info
  check_container_storage
  check_container_resources
  if [[ ! -d /opt/photophore ]]; then
    msg_error "No ${APP} Installation Found!"
    exit
  fi

  if check_for_gh_release "photophore" "Phrourios/photophore"; then
    fetch_and_deploy_gh_release "photophore" "Phrourios/photophore" "tarball" "latest" "/tmp/photophore-src"
    if [[ ! -d /tmp/photophore-src ]]; then
      msg_ok "Photophore is already at the latest release"
      exit
    fi

    msg_info "Stopping Photophore services"
    systemctl stop photophore-ingest photophore 2>/dev/null || true
    msg_ok "Stopped Photophore services"

    msg_info "Updating Photophore"
    if ! (cd /tmp/photophore-src && $STD bash scripts/install-appliance.sh); then
      msg_error "Update failed; see journalctl -u photophore and /etc/photophore/photophore.env"
      exit 1
    fi
    rm -rf /tmp/photophore-src
    msg_ok "Updated Photophore"

    msg_ok "Updated successfully!"
  fi
  exit
}

start
build_container
description

msg_ok "Completed successfully!\n"
echo -e "${CREATING}${GN}${APP} setup has been successfully initialized!${CL}"
echo -e "${INFO}${YW}The hub listens on loopback only. Open the setup page through an SSH tunnel:${CL}"
echo -e "${TAB}${BGN}ssh -N -L 8420:127.0.0.1:8420 root@${IP}${CL}"
echo -e "${INFO}${YW}Then visit https://127.0.0.1:8420/setup after trusting the hub CA:${CL}"
echo -e "${TAB}${BGN}pct exec ${CTID} -- cat /var/lib/photophore/tls/ca.crt.pem > photophore-ca.crt.pem${CL}"
echo -e "${INFO}${YW}Read the next steps from the installer output, or run: pct exec ${CTID} -- journalctl -u photophore -n 20${CL}"
