#!/usr/bin/env bash
_cs_boot="${COMMUNITY_SCRIPTS_CORE_DIR:-$(dirname "${BASH_SOURCE[0]}")/../../core}/core/build.func"
source "$_cs_boot" 2>/dev/null || source <(curl -fsSL "${COMMUNITY_SCRIPTS_CORE_URL:-https://raw.githubusercontent.com/community-scripts/core/main}/core/build.func")
# Copyright (c) 2026 Phrourios
# License: MIT | https://github.com/community-scripts/ProxmoxVE/raw/main/LICENSE
# Source: https://github.com/Phrourios/photophore

APP="Photophore-Scanner"
var_tags="${var_tags:-security;networking}"
var_cpu="${var_cpu:-1}"
var_ram="${var_ram:-256}"
var_disk="${var_disk:-2}"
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
  if [[ ! -d /opt/photophore-scanner ]]; then
    msg_error "No ${APP} Installation Found!"
    exit
  fi

  if check_for_gh_release "photophore-scanner" "Phrourios/photophore"; then
    fetch_and_deploy_gh_release "photophore-scanner" "Phrourios/photophore" "tarball" "latest" "/tmp/photophore-scanner-src"
    if [[ ! -d /tmp/photophore-scanner-src ]]; then
      msg_ok "Photophore scanner is already at the latest release"
      exit
    fi

    msg_info "Stopping Photophore scanner timer"
    systemctl stop photophore-scanner.timer photophore-scanner.service 2>/dev/null || true
    msg_ok "Stopped Photophore scanner timer"

    msg_info "Updating Photophore scanner"
    if ! rm -rf /opt/photophore-scanner/photophore_scanner /opt/photophore-scanner/checks; then
      msg_error "Could not remove the old scanner package in /opt/photophore-scanner"
      exit 1
    fi
    cp -a /tmp/photophore-scanner-src/sensors/scanner/photophore_scanner /opt/photophore-scanner/
    cp -a /tmp/photophore-scanner-src/sensors/scanner/checks /opt/photophore-scanner/
    install -m 0644 /tmp/photophore-scanner-src/sensors/scanner/deploy/photophore-scanner.service /etc/systemd/system/
    install -m 0644 /tmp/photophore-scanner-src/sensors/scanner/deploy/photophore-scanner.timer /etc/systemd/system/
    chown -R root:root /opt/photophore-scanner
    systemctl daemon-reload
    rm -rf /tmp/photophore-scanner-src
    msg_ok "Updated Photophore scanner"

    if systemctl is-enabled --quiet photophore-scanner.timer 2>/dev/null; then
      systemctl start photophore-scanner.timer
      msg_ok "Started Photophore scanner timer"
    fi
    msg_ok "Updated successfully!"
  fi
  exit
}

start
build_container
description

msg_ok "Completed successfully!\n"
echo -e "${CREATING}${GN}${APP} setup has been successfully initialized!${CL}"
echo -e "${INFO}${YW}The scanner is installed but not started, because it has no key yet.${CL}"
echo -e "${INFO}${YW}Next steps:${CL}"
echo -e "${TAB}${BGN}1. On the hub, open Sensors and register this scanner with ${IP} as its source.${CL}"
echo -e "${TAB}${BGN}2. Copy the key shown once, then on this container:${CL}"
echo -e "${TAB}${BGN}   install -m 600 -o photophore -g photophore /root/scanner.key /etc/photophore-scanner/key${CL}"
echo -e "${TAB}${BGN}3. Edit /etc/photophore-scanner/scanner.toml: set hub_url and check the scope.${CL}"
echo -e "${TAB}${BGN}4. systemctl enable --now photophore-scanner.timer${CL}"
