#!/usr/bin/env bash
#
# Install the SuperPower Agent as a systemd service on Linux.
# Enrollment requires a one-time INSTALL CODE generated in the Master GUI
# (Agents -> Enroll). Requires: root, outbound TCP/443 to the Master. No inbound
# rules. Single static binary — no Python/runtime on the host. See docs/27, docs/34.
#
# Usage:
#   sudo ./install-agent.sh --server https://master.example.com
#       (you will be prompted for the INSTALL CODE)
#   sudo ./install-agent.sh --server https://master.example.com --code 8F3K-Q2TP-77AZ
#
set -euo pipefail

SERVER=""
CODE=""
SERVICE="superpower-agent"
BIN_DST="/usr/local/bin/superpower-agent"
STATE_DIR="/etc/superpower"
RUN_USER="superpower"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --code)   CODE="$2";   shift 2 ;;
    --bin)    BIN_SRC="$2"; shift 2 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
[[ -n "$SERVER" ]] || { echo "--server is required." >&2; exit 2; }

# Locate the binary: --bin, else arch-matched artifact next to this script,
# else download it from the Master's /download endpoint.
ARCH_BIN="superpower-agent-linux-amd64"
case "$(uname -m)" in
  x86_64|amd64)  ARCH_BIN="superpower-agent-linux-amd64" ;;
  aarch64|arm64) ARCH_BIN="superpower-agent-linux-arm64" ;;
  *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac
if [[ -z "${BIN_SRC:-}" ]]; then
  BIN_SRC="${SCRIPT_DIR}/${ARCH_BIN}"
  [[ -f "$BIN_SRC" ]] || BIN_SRC="${SCRIPT_DIR}/superpower-agent"
fi
if [[ ! -f "$BIN_SRC" ]]; then
  echo "Agent binary not found locally; downloading from ${SERVER}/download/${ARCH_BIN} ..."
  BIN_SRC="$(mktemp)"
  curl -fL "${SERVER}/download/${ARCH_BIN}" -o "$BIN_SRC" \
    || { echo "could not download agent binary from the Master." >&2; exit 1; }
fi

# Prompt for the install code if not supplied.
if [[ -z "$CODE" ]]; then
  read -r -p "Enter the INSTALL CODE from the Master GUI (Agents -> Enroll): " CODE
fi
[[ -n "$CODE" ]] || { echo "An INSTALL CODE is required." >&2; exit 2; }

echo "Installing SuperPower Agent ..."
install -m 0755 "$BIN_SRC" "$BIN_DST"

# Dedicated unprivileged service account + locked-down state dir.
id -u "$RUN_USER" >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin "$RUN_USER"
install -d -o "$RUN_USER" -g "$RUN_USER" -m 0700 "$STATE_DIR"

# Enroll: exchange the INSTALL CODE for an mTLS certificate (verified by the Master).
echo "Enrolling with $SERVER ..."
sudo -u "$RUN_USER" "$BIN_DST" enroll --server "$SERVER" --code "$CODE"

# Secure the issued cert/key.
chmod 0600 "$STATE_DIR"/agent.key 2>/dev/null || true
chown -R "$RUN_USER":"$RUN_USER" "$STATE_DIR"

# Install + start the systemd unit (download from the Master if not bundled locally).
UNIT_SRC="${SCRIPT_DIR}/../systemd/superpower-agent.service"
[[ -f "$UNIT_SRC" ]] || UNIT_SRC="${SCRIPT_DIR}/superpower-agent.service"
if [[ ! -f "$UNIT_SRC" ]]; then
  echo "systemd unit not found locally; downloading from the Master ..."
  UNIT_SRC="$(mktemp)"
  curl -fL "${SERVER}/installers/systemd/superpower-agent.service" -o "$UNIT_SRC" \
    || { echo "could not download the systemd unit from the Master." >&2; exit 1; }
fi
install -m 0644 "$UNIT_SRC" "/etc/systemd/system/${SERVICE}.service"
systemctl daemon-reload
systemctl enable --now "$SERVICE"

echo
echo "Done. Service status:"
systemctl --no-pager --full status "$SERVICE" | head -n 6 || true
"$BIN_DST" status || true
