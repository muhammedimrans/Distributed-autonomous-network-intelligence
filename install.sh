#!/usr/bin/env bash
# =============================================================================
# Zero Protocol Node Official 1-Line Installer for Linux
# Supports: Ubuntu, Debian, RHEL, CentOS, Rocky Linux, Arch Linux
# =============================================================================
set -euo pipefail

GITHUB_REPO="your-org/zero-protocol-releases"  # Update to your release repository
VERSION="latest"
NODE_ROLE="mix" # Available options: mix, guard, exit
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/zero-node"
DATA_DIR="/var/lib/zero-node"
USER_NAME="zero-node"

# 1. Parse Arguments
while [[ $# -gt 0 ]]; do
  case $1 in
    --role)
      NODE_ROLE="$2"
      shift 2
      ;;
    --version)
      VERSION="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1"
      echo "Usage: curl -fsSL https://get.zeroprotocol.net/install.sh | sudo bash -s -- [--role mix|guard|exit] [--version v3.0.0]"
      exit 1
      ;;
  esac
done

echo "================================================================="
echo "   Zero Protocol v3.0 Node Automated Installer"
echo "   Target Role: $NODE_ROLE"
echo "================================================================="

# 2. Check root privileges
if [ "$(id -u)" -ne 0 ]; then
  echo "Error: This script must be run as root or with sudo." >&2
  exit 1
fi

# 3. Detect Architecture
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64)
    RELEASE_ARCH="x86_64"
    ;;
  aarch64|arm64)
    RELEASE_ARCH="aarch64"
    ;;
  *)
    echo "Unsupported CPU architecture: $ARCH" >&2
    exit 1
    ;;
esac

echo "[1/6] Detected platform: Linux ($RELEASE_ARCH)"

# 4. Resolve download URL
if [ "$VERSION" = "latest" ]; then
  DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/releases/latest/download/zero-node-latest-linux-${RELEASE_ARCH}.tar.gz"
else
  DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}/zero-node-${VERSION}-linux-${RELEASE_ARCH}.tar.gz"
fi

# 5. Download and Extract Binary
echo "[2/6] Downloading binary from $DOWNLOAD_URL..."
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

if ! curl -fsSL "$DOWNLOAD_URL" -o "$TMP_DIR/zero-node.tar.gz"; then
  echo "Failed to download binary. Please check repository URL or release tag." >&2
  exit 1
fi

tar -xzf "$TMP_DIR/zero-node.tar.gz" -C "$TMP_DIR"

# 6. Install Binary
echo "[3/6] Installing executable to $INSTALL_DIR/zero-node..."
install -m 755 "$TMP_DIR/bin/zero-node" "$INSTALL_DIR/zero-node"

# 7. Create System User and Directories
echo "[4/6] Creating service user ($USER_NAME) and directories..."
if ! id -u "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$USER_NAME"
fi

mkdir -p "$CONFIG_DIR" "$DATA_DIR/keys"
chown -R "$USER_NAME:$USER_NAME" "$CONFIG_DIR" "$DATA_DIR"
chmod 700 "$CONFIG_DIR" "$DATA_DIR"

# 8. Generate Default Configuration if not present
if [ ! -f "$CONFIG_DIR/node.toml" ]; then
  echo "[5/6] Generating default configuration for role: $NODE_ROLE..."
  
  case "$NODE_ROLE" in
    guard) DEFAULT_PORT=9001 ;;
    mix)   DEFAULT_PORT=9002 ;;
    exit)  DEFAULT_PORT=9004 ;;
    *)     DEFAULT_PORT=9002 ;;
  esac

  cat <<EOF > "$CONFIG_DIR/node.toml"
# Zero Protocol Node Configuration
[identity]
role = "${NODE_ROLE}"
bind_addr = "0.0.0.0:${DEFAULT_PORT}"
key_dir = "${DATA_DIR}/keys"

[consensus]
dirauth_endpoints = [
  "198.51.100.10:8000",
  "203.0.113.20:8000",
  "192.0.2.30:8000"
]

[privacy]
default_level = 3
constant_rate_padding = true

[transport]
udp_enabled = true
quic_enabled = true
tls_cover_enabled = true
EOF
  chown "$USER_NAME:$USER_NAME" "$CONFIG_DIR/node.toml"
  chmod 600 "$CONFIG_DIR/node.toml"
fi

# 9. Create and Enable Systemd Service
echo "[6/6] Configuring systemd service (zero-node.service)..."
cat <<EOF > /etc/systemd/system/zero-node.service
[Unit]
Description=Zero Protocol Onion Routing & Mix Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${USER_NAME}
Group=${USER_NAME}
ExecStart=${INSTALL_DIR}/zero-node --config ${CONFIG_DIR}/node.toml
Restart=always
RestartSec=5s
LimitNOFILE=65536
LimitNPROC=32768
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR}
ReadOnlyPaths=${CONFIG_DIR}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable zero-node
systemctl restart zero-node

echo "================================================================="
echo "   Installation Successful!"
echo "   Node Status: $(systemctl is-active zero-node)"
echo "   Check Logs:  journalctl -u zero-node -f"
echo "   Config File: $CONFIG_DIR/node.toml"
echo "================================================================="
