#!/usr/bin/env bash
# =============================================================================
# Zero Protocol Node Installer for Linux — installs from a pre-built GitHub
# Release binary. Does NOT require git, a Rust toolchain, or repository
# source access — only the compiled `zero` binary and its checksum, both
# published as public release assets.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/<owner>/<repo>/main/install.sh \
#     | sudo bash -s -- --role guard|mix|exit [--version vX.Y.Z] [--bind 0.0.0.0:PORT]
# =============================================================================
set -euo pipefail

GITHUB_REPO="muhammedimrans/Distributed-autonomous-network-intelligence"
VERSION="latest"
NODE_ROLE=""
BIND_ADDR=""
INSTALL_DIR="/usr/local/bin"
ENV_DIR="/etc/zero_protocol"
ENV_FILE="${ENV_DIR}/env"
SERVICE_USER="zero"
SERVICE_HOME="/home/zero"

# 1. Parse arguments
while [[ $# -gt 0 ]]; do
  case $1 in
    --role|--type)
      NODE_ROLE="$2"
      shift 2
      ;;
    --version)
      VERSION="$2"
      shift 2
      ;;
    --bind)
      BIND_ADDR="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1"
      echo "Usage: sudo bash install.sh --role guard|mix|exit [--version vX.Y.Z] [--bind 0.0.0.0:PORT]"
      exit 1
      ;;
  esac
done

if [[ "$NODE_ROLE" != "guard" && "$NODE_ROLE" != "mix" && "$NODE_ROLE" != "exit" ]]; then
  echo "Error: --role must be one of: guard, mix, exit" >&2
  echo "Usage: sudo bash install.sh --role guard|mix|exit [--version vX.Y.Z] [--bind 0.0.0.0:PORT]" >&2
  exit 1
fi

case "$NODE_ROLE" in
  guard) DEFAULT_PORT=9001 ;;
  mix)   DEFAULT_PORT=9002 ;;
  exit)  DEFAULT_PORT=9004 ;;
esac
BIND_ADDR="${BIND_ADDR:-0.0.0.0:${DEFAULT_PORT}}"

echo "================================================================="
echo "   Zero Protocol Node Installer"
echo "   Role: ${NODE_ROLE}   Bind: ${BIND_ADDR}   Version: ${VERSION}"
echo "================================================================="

# 2. Check root privileges
if [ "$(id -u)" -ne 0 ]; then
  echo "Error: this script must be run as root (sudo)." >&2
  exit 1
fi

# 3. Detect architecture
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64)  RELEASE_ARCH="x86_64" ;;
  aarch64|arm64) RELEASE_ARCH="aarch64" ;;
  *)
    echo "Unsupported CPU architecture: $ARCH" >&2
    exit 1
    ;;
esac
echo "[1/8] Detected platform: Linux ($RELEASE_ARCH)"

# 4. Resolve the release tag and asset URLs (GitHub Releases API — no git needed)
echo "[2/8] Resolving release..."
if [ "$VERSION" = "latest" ]; then
  RELEASE_JSON=$(curl -fsSL "https://api.github.com/repos/${GITHUB_REPO}/releases/latest")
else
  RELEASE_JSON=$(curl -fsSL "https://api.github.com/repos/${GITHUB_REPO}/releases/tags/${VERSION}")
fi
TAG=$(printf '%s' "$RELEASE_JSON" | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')
if [ -z "$TAG" ]; then
  echo "Failed to resolve a release tag from GitHub (repo: ${GITHUB_REPO}, version: ${VERSION})." >&2
  echo "Check that a tagged release has been published (the release.yml workflow" >&2
  echo "publishes one on every 'v*' tag push) and that this host has network access to api.github.com." >&2
  exit 1
fi

ASSET_NAME="zero-${TAG}-linux-${RELEASE_ARCH}.tar.gz"
DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/releases/download/${TAG}/${ASSET_NAME}"
CHECKSUM_URL="https://github.com/${GITHUB_REPO}/releases/download/${TAG}/SHA256SUMS.txt"

# 5. Download and verify the binary
echo "[3/8] Downloading ${ASSET_NAME} (${TAG})..."
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

if ! curl -fsSL "$DOWNLOAD_URL" -o "$TMP_DIR/${ASSET_NAME}"; then
  echo "Failed to download ${DOWNLOAD_URL}" >&2
  exit 1
fi
if ! curl -fsSL "$CHECKSUM_URL" -o "$TMP_DIR/SHA256SUMS.txt"; then
  echo "Failed to download SHA256SUMS.txt from the release — refusing to install an unverified binary." >&2
  exit 1
fi

echo "[4/8] Verifying checksum..."
( cd "$TMP_DIR" && grep "$ASSET_NAME" SHA256SUMS.txt | sha256sum -c - )

tar -xzf "$TMP_DIR/${ASSET_NAME}" -C "$TMP_DIR"

# 6. Install the binary
echo "[5/8] Installing to ${INSTALL_DIR}/zero..."
install -m 755 "$TMP_DIR/bin/zero" "${INSTALL_DIR}/zero"

# 7. Create the service user (the systemd unit `zero node install` generates
# hardcodes User=zero — it does not create this user itself)
echo "[6/8] Creating service user (${SERVICE_USER})..."
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$SERVICE_HOME" --create-home \
    --shell /usr/sbin/nologin "$SERVICE_USER"
fi

mkdir -p "$ENV_DIR"
chmod 700 "$ENV_DIR"

# 8. Key-at-rest passphrase — set here so identity keys are never written in
# plaintext. The same value must end up in $ENV_FILE regardless of where it
# came from, since that's what the long-running systemd service reads
# (EnvironmentFile=-/etc/zero_protocol/env) on every future restart — a
# passphrase known only to this one-off install run would leave the service
# unable to decrypt its own keys after the next reboot.
if [ ! -f "$ENV_FILE" ] || ! grep -q '^ZERO_KEY_PASSPHRASE=' "$ENV_FILE" 2>/dev/null; then
  if [ -n "${ZERO_KEY_PASSPHRASE:-}" ]; then
    PASSPHRASE_TO_PERSIST="$ZERO_KEY_PASSPHRASE"
  else
    PASSPHRASE_TO_PERSIST=$(head -c 32 /dev/urandom | base64 | tr -d '=+/\n')
    echo
    echo "  A key-encryption passphrase was generated and saved to ${ENV_FILE} (mode 600)."
    echo "  Back this file up securely — losing it means losing access to this node's identity."
    echo
  fi
  echo "ZERO_KEY_PASSPHRASE=\"${PASSPHRASE_TO_PERSIST}\"" >> "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  chown root:root "$ENV_FILE"
fi
ZERO_KEY_PASSPHRASE=$(grep '^ZERO_KEY_PASSPHRASE=' "$ENV_FILE" | cut -d'"' -f2)
export ZERO_KEY_PASSPHRASE

# 9. Run the real installer as the service user, so ~/.zero_protocol resolves
# to the service account's home directory and matches the systemd unit's
# User=zero (zero node install itself generates identity keys, writes
# node.toml, and creates+enables the systemd unit and timers).
echo "[7/8] Running 'zero node install --type ${NODE_ROLE} --bind ${BIND_ADDR}'..."
chown -R "${SERVICE_USER}:${SERVICE_USER}" "$SERVICE_HOME"
sudo -u "$SERVICE_USER" -H env ZERO_KEY_PASSPHRASE="$ZERO_KEY_PASSPHRASE" \
  "${INSTALL_DIR}/zero" node install --type "$NODE_ROLE" --bind "$BIND_ADDR"

# 10. Start the service (zero node install already ran systemctl enable)
echo "[8/8] Starting zero-${NODE_ROLE}.service..."
systemctl daemon-reload
systemctl start "zero-${NODE_ROLE}.service"

echo "================================================================="
echo "   Installation Complete"
echo "   Role:        ${NODE_ROLE}"
echo "   Bind:        ${BIND_ADDR}"
echo "   Service:     zero-${NODE_ROLE}.service  ($(systemctl is-active "zero-${NODE_ROLE}.service" 2>/dev/null || echo unknown))"
echo "   Config:      ${SERVICE_HOME}/.zero_protocol/node.toml"
echo "   Logs:        journalctl -u zero-${NODE_ROLE}.service -f"
echo "================================================================="
echo
echo "Remember to open UDP port ${BIND_ADDR##*:} on your firewall (ufw/firewalld/iptables) —"
echo "this script does not modify firewall rules for you."
