#!/usr/bin/env bash
#
# Uninstall the SuperPower Agent on Linux or macOS. Removal requires a one-time UNINSTALL CODE
# generated in the Master GUI (Agents -> Decommission) for THIS agent.
#
# The agent proves its identity to the Master with its mTLS certificate and asks
# the Master to authorize removal; the Master verifies the code (single-use,
# scoped, expiring), marks the agent decommissioned, and audits it. Fail-closed:
# if the code is wrong or the Master is unreachable, the agent is NOT removed.
# See docs/34.
#
# NOTE: root can always forcibly delete software; this control makes unauthorized
# removal require Master authorization and produces an audit trail.
#
# Usage:
#   sudo ./uninstall-agent.sh
#       (you will be prompted for the UNINSTALL CODE)
#   sudo ./uninstall-agent.sh --code 2210-UNX9-TKLM
#
set -euo pipefail

CODE=""
SERVICE="superpower-agent"
BIN="/usr/local/bin/superpower-agent"
STATE_DIR="/etc/superpower"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --code) CODE="$2"; shift 2 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
[[ -x "$BIN" ]] || { echo "SuperPower Agent not found at $BIN." >&2; exit 1; }

if [[ -z "$CODE" ]]; then
  read -r -p "Enter the UNINSTALL CODE from the Master GUI (Agents -> Decommission): " CODE
fi
[[ -n "$CODE" ]] || { echo "An UNINSTALL CODE is required." >&2; exit 2; }

# 1. Ask the Master to authorize removal (verifies the code; exit 0 == authorized).
echo "Requesting uninstall authorization from the Master ..."
if ! "$BIN" uninstall --code "$CODE"; then
  echo "Uninstall NOT authorized. The agent will remain installed." >&2
  exit 1
fi

# 2. Authorized -> stop and remove the service.
echo "Authorized. Removing service '$SERVICE' ..."
if [[ "$(uname -s)" == "Darwin" ]]; then
  launchctl bootout system/com.superpower.agent 2>/dev/null || true
  rm -f /Library/LaunchDaemons/com.superpower.agent.plist
else
  systemctl disable --now "$SERVICE" 2>/dev/null || true
  rm -f "/etc/systemd/system/${SERVICE}.service"
  systemctl daemon-reload || true
fi

# 3. Remove state + binary.
echo "Removing files ..."
rm -rf "$STATE_DIR"
rm -f "$BIN"

echo "SuperPower Agent uninstalled."
