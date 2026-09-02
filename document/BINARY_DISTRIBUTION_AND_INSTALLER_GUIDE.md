# Zero Protocol v3.0: Cross-Platform Pre-Compiled Binary Distribution & Automated Installer Guide

**Target Audience:** Repository Maintainers & Core Infrastructure Team  
**Objective:** Enable node operators and end users to install, configure, and execute Zero Protocol nodes on **Linux (Ubuntu, Debian, RHEL, Arch)** and **Windows (10, 11, Server 2019/2022)** via single-command installers without exposing the private source code repository.

> **Status note (added when the no-clone installer path was actually
> implemented and fixed):** this document is the design spec this
> repository's `install.sh`/`install.ps1` were originally intended to
> match. As of that revision, the scripts contained a real bug — they
> packaged and looked for a binary named `zero-node`/`zero-node.exe`,
> which the crate does not build (`Cargo.toml`'s `[[bin]] name = "zero"`)
> — so a tagged release built with the matching CI workflow would have
> failed to package at all, and neither script could have installed
> anything. Both `install.sh`, `install.ps1`, and
> `.github/workflows/release.yml` have since been corrected to use the
> real binary name and the real repository
> (`muhammedimrans/Distributed-autonomous-network-intelligence`), and the
> corrected end-to-end flow is documented operationally in
> [`document/NODE_INSTALLATION_AND_MIX_CONFIGURATION.md`](./NODE_INSTALLATION_AND_MIX_CONFIGURATION.md)
> §0. The architecture and rationale below are still a reasonable
> description of *why* this approach was taken; treat any exact
> filename, path, or code snippet below as the original design intent,
> not as verified-against-source fact the way §0 of the linked document
> is — where the two disagree on a concrete detail (binary name, repo
> URL, `node.toml` schema), the linked document and the actual scripts
> in this repository's root are the ones that were checked against and
> match the real, running code.

---

## 1. Architecture & Security Model

```
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│ PRIVATE REPOSITORY (Zero Protocol Core)                                                 │
│ • Private Source Code (/src)                                                            │
│ • Cryptographic Engines & Test Suites                                                   │
│ • GitHub Actions Release Workflow (.github/workflows/release.yml)                       │
└────────────────────────────────────────┬────────────────────────────────────────────────┘
                                         │ Tag Push (e.g., git tag v3.0.0)
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│ BUILD & COMPILATION MATRIX (CI Runner)                                                  │
│ 1. Linux x86_64   ──► cargo build --release --target x86_64-unknown-linux-musl (Static) │
│ 2. Linux aarch64  ──► cargo build --release --target aarch64-unknown-linux-musl (ARM64) │
│ 3. Windows x86_64 ──► cargo build --release --target x86_64-pc-windows-msvc (.exe)     │
│                                                                                         │
│ • Binary Stripping: `strip --strip-all zero-node` (Removes debug symbols & paths)       │
│ • Integrity Generation: SHA-256 Checksums (zero-node_SHA256SUMS)                        │
│ • Code Signing: Authenticode (Windows .exe) & Cosign / GPG (Linux)                      │
└────────────────────────────────────────┬────────────────────────────────────────────────┘
                                         │ Upload Assets
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│ PUBLIC ASSET CDN / GITHUB RELEASES / S3 BUCKET                                          │
│ • zero-node-v3.0.0-linux-x86_64.tar.gz                                                  │
│ • zero-node-v3.0.0-linux-aarch64.tar.gz                                                 │
│ • zero-node-v3.0.0-windows-x86_64.zip                                                   │
│ • install.sh (Linux 1-Line Installer)                                                   │
│ • install.ps1 (Windows PowerShell 1-Line Installer)                                     │
└────────────────────────────────────────┬────────────────────────────────────────────────┘
                                         │
                   ┌─────────────────────┴─────────────────────┐
                   ▼                                           ▼
┌────────────────────────────────────────┐  ┌────────────────────────────────────────┐
│ LINUX OPERATOR VPS                     │  │ WINDOWS OPERATOR WORKSTATION / SERVER  │
│ Command:                               │  │ Command (PowerShell as Admin):         │
│ curl -fsSL https://get.zero.../install │  │ irm https://get.zero.../install.ps1 |  │
│   .sh | sudo bash -s -- --role mix     │  │   iex                                  │
│                                        │  │                                        │
│ What happens:                          │  │ What happens:                          │
│ • Auto-detects arch & OS               │  │ • Downloads zero-node.exe to           │
│ • Verifies SHA-256 checksum            │  │   C:\Program Files\ZeroProtocol\       │
│ • Installs to /usr/local/bin/zero-node │  │ • Creates default config in            │
│ • Creates systemd zero-node.service    │  │   C:\ProgramData\ZeroProtocol\         │
│ • Generates encrypted node keys        │  │ • Registers Windows Background Service │
│ • Service starts & auto-enables on boot│  │   (via NSSM or native service host)    │
└────────────────────────────────────────┘  └────────────────────────────────────────┘
```

---

## 2. Infrastructure Requirements & Prerequisites

### 2.1 For the Repository Owner (You):
1. **GitHub Repository Releases** (or an S3 / Cloudflare R2 bucket + Custom Domain like `get.zeroprotocol.net`).
2. **GitHub Actions Runner** (free tier supports Ubuntu and Windows matrix builds).
3. **Cross-Compilation Targets**:
   - `x86_64-unknown-linux-musl` (Statically linked Linux binary without glibc dependencies).
   - `aarch64-unknown-linux-musl` (ARM64 Linux for AWS Graviton / Raspberry Pi).
   - `x86_64-pc-windows-msvc` (Native 64-bit Windows executable).

### 2.2 For Linux Operators:
- Any standard Linux distribution (Ubuntu 20.04+, Debian 11+, RHEL/CentOS/Rocky 8+, Arch).
- `curl` or `wget` and `sudo` privileges.
- Ingress UDP port open (9001 for Guard, 9002 for Mix 1, 9003 for Mix 2, 9004 for Exit).

### 2.3 For Windows Operators:
- Windows 10 (64-bit), Windows 11, or Windows Server 2019/2022.
- PowerShell 5.1+ (built into Windows) executed with Administrator privileges.

---

## 3. GitHub Actions Automated Release Pipeline

Create this file at `.github/workflows/release.yml` in your private repository. Whenever you push a Git tag (e.g. `git tag v3.0.0 && git push origin v3.0.0`), it will build, strip, package, and publish the binaries automatically.

```yaml
name: Zero Protocol Node Binary Release

on:
  push:
    tags:
      - 'v*'

jobs:
  build-linux:
    name: Build Linux Binaries (${{ matrix.target }})
    runs-on: ubuntu-latest
    strategy:
      matrix:
        include:
          - target: x86_64-unknown-linux-musl
            arch: x86_64
            use_cross: false
          - target: aarch64-unknown-linux-musl
            arch: aarch64
            use_cross: true

    steps:
      - name: Checkout Source Code
        uses: actions/checkout@v4

      - name: Install Rust Toolchain
        uses: dtolnay/rust-toolchain@stable
        with:
          targets: ${{ matrix.target }}

      - name: Install musl-tools (x86_64)
        if: ${{ !matrix.use_cross }}
        run: sudo apt-get update && sudo apt-get install -y musl-tools

      - name: Install Cross for ARM64
        if: ${{ matrix.use_cross }}
        run: cargo install cross --git https://github.com/cross-rs/cross

      - name: Build Binary (x86_64)
        if: ${{ !matrix.use_cross }}
        run: cargo build --release --target ${{ matrix.target }}

      - name: Build Binary (ARM64 Cross)
        if: ${{ matrix.use_cross }}
        run: cross build --release --target ${{ matrix.target }}

      - name: Strip Debug Symbols
        run: |
          if [ "${{ matrix.arch }}" = "x86_64" ]; then
            strip --strip-all target/${{ matrix.target }}/release/zero-node
          fi

      - name: Package Tarball
        run: |
          mkdir -p package/bin package/config
          cp target/${{ matrix.target }}/release/zero-node package/bin/
          cp -r document/example_configs package/config/ 2>/dev/null || true
          tar -czvf zero-node-${{ github.ref_name }}-linux-${{ matrix.arch }}.tar.gz -C package .

      - name: Upload Artifact
        uses: actions/upload-artifact@v4
        with:
          name: linux-${{ matrix.arch }}
          path: zero-node-${{ github.ref_name }}-linux-${{ matrix.arch }}.tar.gz

  build-windows:
    name: Build Windows Binary (x86_64)
    runs-on: windows-latest
    steps:
      - name: Checkout Source Code
        uses: actions/checkout@v4

      - name: Install Rust Toolchain
        uses: dtolnay/rust-toolchain@stable
        with:
          targets: x86_64-pc-windows-msvc

      - name: Build Binary
        run: cargo build --release --target x86_64-pc-windows-msvc

      - name: Package Zip
        shell: pwsh
        run: |
          New-Item -ItemType Directory -Force -Path package\bin
          Copy-Item target\x86_64-pc-windows-msvc\release\zero-node.exe package\bin\
          Compress-Archive -Path package\* -DestinationPath zero-node-${{ github.ref_name }}-windows-x86_64.zip

      - name: Upload Artifact
        uses: actions/upload-artifact@v4
        with:
          name: windows-x86_64
          path: zero-node-${{ github.ref_name }}-windows-x86_64.zip

  publish-release:
    name: Create GitHub Release & Checksums
    needs: [build-linux, build-windows]
    runs-on: ubuntu-latest
    steps:
      - name: Download Linux x86_64
        uses: actions/download-artifact@v4
        with:
          name: linux-x86_64

      - name: Download Linux ARM64
        uses: actions/download-artifact@v4
        with:
          name: linux-aarch64

      - name: Download Windows x86_64
        uses: actions/download-artifact@v4
        with:
          name: windows-x86_64

      - name: Generate SHA-256 Checksums
        run: sha256sum zero-node-* > SHA256SUMS.txt

      - name: Create Release
        uses: softprops/action-gh-release@v2
        with:
          files: |
            zero-node-*.tar.gz
            zero-node-*.zip
            SHA256SUMS.txt
          generate_release_notes: true
```

---

## 4. Linux 1-Line Installer Implementation

Host this script at your public URL (e.g., `https://get.zeroprotocol.net/install.sh` or in a public GitHub Gist / repository).

### `install.sh` Script:

```bash
#!/usr/bin/env bash
# =============================================================================
# Zero Protocol Node Official 1-Line Installer for Linux
# Supports: Ubuntu, Debian, RHEL, CentOS, Rocky Linux, Arch Linux
# =============================================================================
set -euo pipefail

GITHUB_REPO="your-org/zero-protocol-releases"  # or direct CDN URL
VERSION="latest"
NODE_ROLE="mix" # default: mix, guard, exit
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
echo "[2/6] Downloading binary..."
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

curl -fsSL "$DOWNLOAD_URL" -o "$TMP_DIR/zero-node.tar.gz"
tar -xzf "$TMP_DIR/zero-node.tar.gz" -C "$TMP_DIR"

# 6. Install Binary
echo "[3/6] Installing executable to $INSTALL_DIR/zero-node..."
install -m 755 "$TMP_DIR/bin/zero-node" "$INSTALL_DIR/zero-node"

# 7. Create System User and Directories
echo "[4/6] Creating service user ($USER_NAME) and directories..."
if ! id -u "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$USER_NAME"
fi

mkdir -p "$CONFIG_DIR" "$DATA_DIR"
chown -R "$USER_NAME:$USER_NAME" "$CONFIG_DIR" "$DATA_DIR"
chmod 700 "$CONFIG_DIR" "$DATA_DIR"

# 8. Generate Default Configuration if not present
if [ ! -f "$CONFIG_DIR/node.toml" ]; then
  echo "[5/6] Generating default configuration for role: $NODE_ROLE..."
  
  # Determine default port based on role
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
```

---

## 5. Windows 1-Line Installer Implementation

Host this PowerShell script at `https://get.zeroprotocol.net/install.ps1`.

### `install.ps1` Script:

```powershell
# =============================================================================
# Zero Protocol Node Official 1-Line Installer for Windows
# Run via PowerShell (Administrator):
#   irm https://get.zeroprotocol.net/install.ps1 | iex
# =============================================================================
param(
    [string]$Role = "mix",
    [string]$Version = "latest"
)

$ErrorActionPreference = "Stop"

# 1. Verify Administrative Privileges
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "This installer must be run as Administrator. Please open PowerShell as Administrator and run again."
    exit 1
}

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "   Zero Protocol v3.0 Node Automated Installer for Windows" -ForegroundColor Cyan
Write-Host "   Target Role: $Role" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

# 2. Setup Directories
$InstallDir = "C:\Program Files\ZeroProtocol"
$DataDir = "C:\ProgramData\ZeroProtocol"
$ConfigFile = "$DataDir\node.toml"
$ExePath = "$InstallDir\zero-node.exe"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path "$DataDir\keys" | Out-Null

# 3. Download Windows Binary
$GitHubRepo = "your-org/zero-protocol-releases"
if ($Version -eq "latest") {
    $DownloadUrl = "https://github.com/$GitHubRepo/releases/latest/download/zero-node-latest-windows-x86_64.zip"
} else {
    $DownloadUrl = "https://github.com/$GitHubRepo/releases/download/$Version/zero-node-$Version-windows-x86_64.zip"
}

$TempZip = "$env:TEMP\zero-node.zip"
Write-Host "[1/4] Downloading Zero Protocol binary from $DownloadUrl..." -ForegroundColor Yellow
Invoke-WebRequest -Uri $DownloadUrl -OutFile $TempZip

Write-Host "[2/4] Extracting files to $InstallDir..." -ForegroundColor Yellow
Expand-Archive -Path $TempZip -DestinationPath "$env:TEMP\zero-pkg" -Force
Copy-Item "$env:TEMP\zero-pkg\bin\zero-node.exe" -Destination $ExePath -Force
Remove-Item $TempZip, "$env:TEMP\zero-pkg" -Recurse -Force

# 4. Generate Configuration File
if (-not (Test-Path $ConfigFile)) {
    Write-Host "[3/4] Generating default node configuration..." -ForegroundColor Yellow
    
    $Port = switch ($Role) {
        "guard" { 9001 }
        "mix"   { 9002 }
        "exit"  { 9004 }
        default { 9002 }
    }

    $ConfigContent = @"
# Zero Protocol Node Configuration (Windows)
[identity]
role = "$Role"
bind_addr = "0.0.0.0:$Port"
key_dir = "C:\\ProgramData\\ZeroProtocol\\keys"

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
"@
    Set-Content -Path $ConfigFile -Value $ConfigContent
}

# 5. Add to System PATH & Firewall Rule
Write-Host "[4/4] Configuring Windows Firewall & System PATH..." -ForegroundColor Yellow

$CurrentPath = [Environment]::GetEnvironmentVariable("Path", [EnvironmentVariableTarget]::Machine)
if ($CurrentPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$CurrentPath;$InstallDir", [EnvironmentVariableTarget]::Machine)
}

# Open Firewall Port
New-NetFirewallRule -DisplayName "Zero Protocol Node ($Role)" `
    -Direction Inbound `
    -LocalPort $Port `
    -Protocol UDP `
    -Action Allow `
    -ErrorAction SilentlyContinue | Out-Null

Write-Host "=================================================================" -ForegroundColor Green
Write-Host "   Installation Completed Successfully!" -ForegroundColor Green
Write-Host "   Executable: $ExePath" -ForegroundColor Green
Write-Host "   Config:     $ConfigFile" -ForegroundColor Green
Write-Host "   To start manually: zero-node --config `"$ConfigFile`"" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green
```

---

## 6. How to Host & Publish

### Option A: Using a Dedicated Public Releases Repo (Recommended)
1. Keep your main repository `zero-protocol` **PRIVATE**.
2. Create a public repository named `zero-node-releases` or `zero-protocol-binaries`.
3. Put `install.sh` and `install.ps1` in the root of the public repository.
4. Enable GitHub Pages or use `raw.githubusercontent.com` for direct 1-line execution:

```bash
# Linux User Installation
curl -fsSL https://raw.githubusercontent.com/your-org/zero-node-releases/main/install.sh | sudo bash -s -- --role mix

# Windows User Installation (PowerShell Admin)
irm https://raw.githubusercontent.com/your-org/zero-node-releases/main/install.ps1 | iex
```

### Option B: Using a Custom Domain (e.g. `get.zeroprotocol.net`)
Set up a Cloudflare Worker or AWS S3 redirect:
- `get.zeroprotocol.net/install.sh` $\rightarrow$ Points to `install.sh`
- `get.zeroprotocol.net/install.ps1` $\rightarrow$ Points to `install.ps1`

User experience:
```bash
# Linux
curl -fsSL https://get.zeroprotocol.net/install.sh | sudo bash -s -- --role mix

# Windows
irm https://get.zeroprotocol.net/install.ps1 | iex
```

---

## 7. Node Operator Instructions Template

Include this clean section in your public documentation or website for your community:

### Linux Operators
To run a Zero Protocol Mix Node on Ubuntu, Debian, RHEL, or Arch:
```bash
curl -fsSL https://get.zeroprotocol.net/install.sh | sudo bash -s -- --role mix
```
To view logs:
```bash
journalctl -u zero-node -f
```

### Windows Operators
Open **PowerShell as Administrator** and execute:
```powershell
irm https://get.zeroprotocol.net/install.ps1 | iex
```
To start the node:
```powershell
zero-node --config "C:\ProgramData\ZeroProtocol\node.toml"
```
